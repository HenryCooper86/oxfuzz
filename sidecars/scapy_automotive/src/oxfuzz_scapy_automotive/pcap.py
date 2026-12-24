"""Bounded offline PCAP decoding with an injectable decoder boundary."""

from __future__ import annotations

from collections.abc import Mapping
from decimal import Decimal, InvalidOperation
from pathlib import Path
from typing import Any, Protocol

from .constants import SCHEMA_VERSION
from .errors import SidecarError, validation_error
from .hashing import bounded_file_sha256, canonical_sha256


# Scapy's CAN flag bits, in the order error, remote, extended.
_CAN_ERROR = 0x1
_CAN_REMOTE = 0x2
_CAN_EXTENDED = 0x4
_STANDARD_CAN_ID_MAX = 0x7FF

# Protocols that exist on one kind of bus only; the rest run on either.
_REQUIRED_BUS = {
    "can": "can",
    "can_fd": "can",
    "iso_tp": "can",
    "some_ip": "ip",
    "some_ip_sd": "ip",
    "do_ip": "ip",
    "bmw_hsfz": "ip",
}
_BUS_NAMES = {"can": "CAN", "ip": "UDP or TCP"}


class PcapDecoder(Protocol):
    def decode(self, path: Path, max_events: int) -> list[dict[str, Any]]: ...


def _json_safe(value: Any) -> Any:
    if value is None or isinstance(value, str | bool | int | float):
        return value
    if isinstance(value, bytes):
        return value.hex()
    if isinstance(value, list | tuple):
        return [_json_safe(item) for item in value]
    if isinstance(value, Mapping):
        return {
            str(key): _json_safe(item)
            for key, item in sorted(value.items(), key=lambda item: str(item[0]))
        }
    return str(value)


class ScapyPcapDecoder:
    """A Scapy decoder that only opens a caller-provided PCAP file."""

    def decode(self, path: Path, max_events: int) -> list[dict[str, Any]]:
        try:
            from scapy.error import Scapy_Exception
            from scapy.layers.can import CAN, CANFD

            # Importing a layer registers its link type; without these every
            # packet of every capture is undecoded bytes.
            from scapy.layers.inet import TCP, UDP
            from scapy.layers.inet6 import IPv6  # noqa: F401
            from scapy.layers.l2 import Ether  # noqa: F401
            from scapy.utils import PcapReader
        except ImportError as error:
            raise SidecarError(
                "dependency_unavailable",
                "Scapy is required for offline PCAP decoding",
                field="runtime.scapy",
            ) from error

        packets: list[dict[str, Any]] = []
        try:
            with PcapReader(str(path)) as reader:
                for sequence, packet in enumerate(reader):
                    layer_names: list[str] = []
                    layer_fields: dict[str, Any] = {}
                    for layer_class in packet.layers():
                        layer = packet.getlayer(layer_class)
                        layer_name = str(getattr(layer, "name", layer_class.__name__))
                        layer_names.append(layer_name)
                        layer_fields[layer_name] = _json_safe(getattr(layer, "fields", {}))
                    try:
                        timestamp_ns = int(Decimal(str(packet.time)) * Decimal(1_000_000_000))
                    except (InvalidOperation, ValueError):
                        timestamp_ns = 0
                    record: dict[str, Any] = {
                        "sequence": sequence,
                        "timestamp_ns": timestamp_ns,
                        "layers": layer_names,
                        "raw_hex": bytes(packet).hex(),
                        "fields": layer_fields,
                    }
                    if isinstance(packet, CAN | CANFD):
                        flags = int(packet.flags)
                        record["bus"] = "can"
                        record["payload_hex"] = bytes(packet.data).hex()
                        layer_fields["identifier"] = int(packet.identifier)
                        layer_fields["extended"] = bool(flags & _CAN_EXTENDED)
                        layer_fields["fd"] = isinstance(packet, CANFD)
                        if flags & _CAN_ERROR:
                            layer_fields["frame"] = "error"
                        elif flags & _CAN_REMOTE:
                            layer_fields["frame"] = "remote"
                    else:
                        for transport in (UDP, TCP):
                            if packet.haslayer(transport):
                                record["bus"] = "ip"
                                record["payload_hex"] = bytes(packet[transport].payload).hex()
                                break
                    packets.append(record)
                    if len(packets) > max_events:
                        break
        except SidecarError:
            raise
        except Scapy_Exception as error:
            # Scapy's own type for a file that is not PCAP or PCAPNG, such as a
            # candump text log; it is not an OSError.
            raise SidecarError(
                "pcap_decode_error",
                "The capture is not a PCAP or PCAPNG file; convert a text log "
                "(candump, ASC) to PCAP, or use CAN log analysis for text logs",
                field="path",
                details={"reason": str(error)},
            ) from error
        except (OSError, ValueError) as error:
            raise SidecarError(
                "pcap_decode_error",
                "Scapy could not decode the offline capture",
                field="path",
                details={"reason": str(error)},
            ) from error
        return packets


def _positive_integer(value: Any, field: str) -> int:
    if isinstance(value, bool) or not isinstance(value, int) or value <= 0:
        raise validation_error("limit must be a positive integer", field=field)
    return value


def decode_pcap(
    path_value: str | Path, limits_value: Any, *, decoder: PcapDecoder | None = None
) -> dict[str, Any]:
    path = Path(path_value)
    if path.is_symlink() or not path.is_file():
        raise validation_error("path must identify a regular, non-symlink file", field="path")
    if not isinstance(limits_value, Mapping):
        raise validation_error("limits must be an object", field="limits")
    unknown = sorted(set(limits_value) - {"max_events", "max_file_bytes"})
    if unknown:
        raise validation_error(
            "PCAP limits contain unknown fields",
            field="limits",
            details={"unknown_fields": unknown},
        )
    max_events = _positive_integer(limits_value.get("max_events"), "limits.max_events")
    # The size the request declares for the capture, which the artifact store
    # verified. The operation's payload budget bounds what may be transmitted,
    # not how large a capture may be.
    max_file_bytes = _positive_integer(limits_value.get("max_file_bytes"), "limits.max_file_bytes")
    capture_sha256 = bounded_file_sha256(path, max_file_bytes)
    selected_decoder = decoder or ScapyPcapDecoder()
    packets = selected_decoder.decode(path, max_events)
    if not isinstance(packets, list) or len(packets) > max_events:
        raise SidecarError(
            "limit_exceeded",
            "decoded capture exceeds max_events",
            field="limits.max_events",
            details={"maximum_events": max_events},
        )
    if not all(isinstance(packet, Mapping) for packet in packets):
        raise SidecarError(
            "decoder_contract_error",
            "PCAP decoder returned an invalid packet record",
            retryable=False,
        )
    result = {
        "schema_version": SCHEMA_VERSION,
        "capture_sha256": capture_sha256,
        "packet_count": len(packets),
        "packets": [dict(packet) for packet in packets],
    }
    result["artifact_sha256"] = canonical_sha256(result)
    return result


def capture_events(protocol: str, packets: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """Turn decoded packets into transcript events of `protocol`.

    A capture without one packet of the bus `protocol` needs is refused: its
    events would carry a protocol label that nothing in the capture supports.
    """
    required = _REQUIRED_BUS.get(protocol)
    buses = {packet["bus"] for packet in packets if "bus" in packet}
    if required is not None and buses and required not in buses:
        raise SidecarError(
            "pcap_decode_error",
            f"the capture holds no {_BUS_NAMES[required]} traffic, which {protocol} needs",
            field="payload.capture",
        )
    first_timestamp = packets[0].get("timestamp_ns", 0)
    if isinstance(first_timestamp, bool) or not isinstance(first_timestamp, int):
        first_timestamp = 0
    events: list[dict[str, Any]] = []
    for sequence, packet in enumerate(packets):
        payload_hex = packet.get("payload_hex", packet.get("raw_hex"))
        if not isinstance(payload_hex, str):
            raise SidecarError(
                "decoder_contract_error",
                "decoded packet is missing a hexadecimal payload",
                field=f"packets[{sequence}]",
            )
        try:
            payload_hex = bytes.fromhex(payload_hex).hex()
        except ValueError as error:
            raise SidecarError(
                "decoder_contract_error",
                "decoded packet payload is not hexadecimal",
                field=f"packets[{sequence}]",
            ) from error
        timestamp = packet.get("timestamp_ns", first_timestamp)
        if isinstance(timestamp, bool) or not isinstance(timestamp, int):
            timestamp = first_timestamp
        events.append(
            {
                "sequence": sequence,
                "protocol": protocol,
                "direction": "receive",
                "offset_micros": max(0, timestamp - first_timestamp) // 1_000,
                "payload_hex": payload_hex,
                "metadata": _event_metadata(packet),
            }
        )
    return events


def _event_metadata(packet: Mapping[str, Any]) -> dict[str, str]:
    metadata: dict[str, str] = {}
    layers = packet.get("layers", [])
    if isinstance(layers, list) and layers:
        metadata["layers"] = ",".join(str(layer) for layer in layers)
    fields = packet.get("fields")
    if not isinstance(fields, Mapping):
        return metadata
    frame = fields.get("frame")
    if frame in {"error", "remote"}:
        metadata["frame"] = str(frame)
    identifier = fields.get("identifier")
    # An error frame's identifier field holds error flags, not an id.
    if frame != "error" and isinstance(identifier, int) and not isinstance(identifier, bool):
        metadata["arbitration_id"] = str(identifier)
        # Above 0x7FF the id itself is proof; below, only the flag is.
        if fields.get("extended") is True and identifier <= _STANDARD_CAN_ID_MAX:
            metadata["is_extended_id"] = "true"
    if fields.get("fd") is True:
        metadata["is_fd"] = "true"
    return metadata
