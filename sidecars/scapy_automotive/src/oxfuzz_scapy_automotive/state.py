"""Protocol-scoped state novelty signatures."""

from __future__ import annotations

import json
from collections.abc import Mapping
from typing import Any

from .constants import PROTOCOLS
from .errors import validation_error
from .hashing import rust_state_sha256

_VOLATILE_KEYS = frozenset(
    {
        "timestamp",
        "timestamp_ns",
        "offset_micros",
        "latency_micros",
        "duration_micros",
        "duration_ms",
    }
)


def _stable_value(value: Any, field: str) -> Any:
    if value is None or isinstance(value, str | bool | int):
        return value
    if isinstance(value, float):
        raise validation_error("floating point observations are not stable", field=field)
    if isinstance(value, list):
        return [_stable_value(item, f"{field}[{index}]") for index, item in enumerate(value)]
    if isinstance(value, Mapping):
        if not all(isinstance(key, str) for key in value):
            raise validation_error("observation keys must be strings", field=field)
        return {
            key: _stable_value(item, f"{field}.{key}")
            for key, item in sorted(value.items())
            if key not in _VOLATILE_KEYS
        }
    raise validation_error("observation is not JSON-compatible", field=field)


def state_signature(observation_value: Any) -> dict[str, Any]:
    if not isinstance(observation_value, Mapping):
        raise validation_error("observation must be an object", field="observation")
    protocol = observation_value.get("protocol")
    if not isinstance(protocol, str) or protocol not in PROTOCOLS:
        raise validation_error("unsupported automotive protocol", field="observation.protocol")
    observations: dict[str, str] = {}
    for key, value in sorted(observation_value.items()):
        if key == "protocol" or key in _VOLATILE_KEYS:
            continue
        stable = _stable_value(value, f"observation.{key}")
        if isinstance(stable, str):
            observations[key] = stable
        elif stable is None:
            observations[key] = "null"
        elif isinstance(stable, bool):
            observations[key] = "true" if stable else "false"
        elif isinstance(stable, int):
            observations[key] = str(stable)
        else:
            observations[key] = json.dumps(
                stable, ensure_ascii=True, separators=(",", ":"), sort_keys=True
            )
    if not observations:
        raise validation_error(
            "observation must contain at least one stable state field", field="observation"
        )
    digest = rust_state_sha256(protocol, observations)
    return {
        "protocol": protocol,
        "digest": digest,
        "observations": observations,
    }


class _IsoTpReceiver:
    """Reassemble one normally addressed ISO-TP stream (ISO 15765-2)."""

    def __init__(self) -> None:
        self._reset()

    def _reset(self) -> None:
        self._expected = 0
        self._buffer = bytearray()
        self._sequence = 1

    def push(self, frame: bytes) -> bytes | None:
        """The payload `frame` completes, or None; a malformed frame resets."""
        kind = frame[0] >> 4
        if kind == 0x0:
            return self._single(frame)
        if kind == 0x1:
            self._first(frame)
            return None
        if kind == 0x2:
            return self._consecutive(frame)
        return None  # flow control does not touch reassembly

    def _single(self, frame: bytes) -> bytes | None:
        self._reset()
        length, start = frame[0] & 0x0F, 1
        if length == 0 and len(frame) > 8:  # CAN FD escape
            length, start = frame[1], 2
        payload = frame[start : start + length]
        return payload if length and len(payload) == length else None

    def _first(self, frame: bytes) -> None:
        self._reset()
        if len(frame) < 8:
            return
        length, start = ((frame[0] & 0x0F) << 8) | frame[1], 2
        if length == 0:  # 32-bit length escape
            length, start = int.from_bytes(frame[2:6], "big"), 6
        payload = frame[start:]
        if length > len(payload):
            self._expected = length
            self._buffer.extend(payload)

    def _consecutive(self, frame: bytes) -> bytes | None:
        if not self._expected:
            return None
        if frame[0] & 0x0F != self._sequence:
            self._reset()
            return None
        self._sequence = (self._sequence + 1) & 0x0F
        self._buffer.extend(frame[1:])
        if len(self._buffer) < self._expected:
            return None
        payload = bytes(self._buffer[: self._expected])
        self._reset()
        return payload


_HIGH_RANGE_SERVICES = range(0x83, 0x88)


def _uds_state(payload: bytes) -> dict[str, str]:
    """Classify a complete UDS message, as `hf_automotive::analysis` does."""
    service, detail = payload[0], payload[1] if len(payload) > 1 else None
    kind = "other"
    if service == 0x7F and len(payload) > 2:
        kind, service, detail = "negative_response", payload[1], payload[2]
    elif 0x40 <= service < 0x7F:
        kind, service = "positive_response", service - 0x40
    elif service < 0x40 or service in _HIGH_RANGE_SERVICES:
        kind = "request"
    elif service - 0x40 in _HIGH_RANGE_SERVICES:
        kind, service = "positive_response", service - 0x40
    else:
        detail = None
    state = {"kind": kind, "service": f"0x{service:02x}"}
    if detail is not None:
        state["detail"] = f"0x{detail:02x}"
    return state


def uds_state_signatures(protocol: str, events: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """The distinct UDS states in `events`, in order of first appearance.

    Only UDS over CAN has a state model here; other protocols yield none rather
    than signatures made of raw bytes.
    """
    if protocol != "uds":
        return []
    receivers: dict[tuple[str, str], _IsoTpReceiver] = {}
    signatures: dict[str, dict[str, Any]] = {}
    for event in events:
        metadata = event["metadata"]
        identifier = metadata.get("arbitration_id")
        frame = bytes.fromhex(event["payload_hex"])
        if identifier is None or "frame" in metadata or not frame:
            continue
        stream = (str(identifier), str(metadata.get("is_extended_id", "")))
        payload = receivers.setdefault(stream, _IsoTpReceiver()).push(frame)
        if payload is None:
            continue
        observation = {
            "protocol": protocol,
            "arbitration_id": f"0x{int(identifier):x}",
            **_uds_state(payload),
        }
        if stream[1]:
            observation["extended"] = "true"
        signature = state_signature(observation)
        signatures.setdefault(signature["digest"], signature)
    return list(signatures.values())
