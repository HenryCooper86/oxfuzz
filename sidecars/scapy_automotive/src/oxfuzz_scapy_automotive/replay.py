"""Pure replay planning and explicitly injected transport execution."""

from __future__ import annotations

import math
import time
from collections.abc import Callable, Mapping
from typing import Any, Protocol

from .constants import PROTOCOLS, SCHEMA_VERSION
from .errors import SidecarError, validation_error
from .hashing import canonical_sha256, rust_transcript_sha256
from .validation import DANGEROUS_UDS_SERVICES, validate_operation_config

_REQUEST_KEYS = frozenset({"protocol", "mode", "deterministic_seed", "events"})
_EVENT_KEYS = frozenset(
    {"sequence", "protocol", "direction", "offset_micros", "payload_hex", "metadata"}
)
_PLAN_KEYS = frozenset(
    {
        "schema_version",
        "protocol",
        "mode",
        "deterministic_seed",
        "steps",
        "artifact_sha256",
    }
)
_STEP_KEYS = frozenset({"sequence", "delay_micros", "action", "message"})
_MESSAGE_KEYS = frozenset({"protocol", "payload_hex", "metadata"})
_MAX_REPLAY_DELAY_SECONDS = 5.0


class Transport(Protocol):
    """Transport boundary supplied by the sandbox runtime, never by this package."""

    def send(self, message: dict[str, object]) -> None: ...

    def receive(self, expected: dict[str, object]) -> bytes: ...

    def sniff(self, max_events: int) -> list[dict[str, object]]: ...

    def probe(self, request_id: int, response_id: int, payload: bytes) -> bytes | None: ...


class UnavailableTransport:
    """Fail-closed default proving that the sidecar never chooses an interface."""

    def send(self, message: dict[str, object]) -> None:
        del message
        raise SidecarError(
            "transport_unavailable",
            "no transport was injected by the sandbox runtime",
            retryable=False,
        )

    def receive(self, expected: dict[str, object]) -> bytes:
        del expected
        raise SidecarError(
            "transport_unavailable",
            "no transport was injected by the sandbox runtime",
            retryable=False,
        )

    def sniff(self, max_events: int) -> list[dict[str, object]]:
        del max_events
        raise SidecarError(
            "transport_unavailable",
            "no transport was injected by the sandbox runtime",
            retryable=False,
        )

    def probe(self, request_id: int, response_id: int, payload: bytes) -> bytes | None:
        del request_id, response_id, payload
        raise SidecarError(
            "transport_unavailable",
            "no transport was injected by the sandbox runtime",
            retryable=False,
        )


def physical_replay_scope_sha256(plan_value: Any, config_value: Any) -> str:
    """Hash the exact service-approved physical replay scope."""
    plan = _mapping(plan_value, "plan")
    config = validate_operation_config(config_value)
    if config["mode"] != "physical_bench":
        raise validation_error(
            "approval scope is defined only for physical bench mode", field="mode"
        )
    return canonical_sha256(
        {
            "interface": config["interface"],
            "plan": plan,
            "limits": config["limits"],
            "arbitration_ids": sorted(config["arbitration_id_allowlist"]),
            "uds_services": sorted(config["service_allowlist"]),
            "allow_dangerous_services": config["allow_dangerous_services"],
            "sidecar_image_sha256": config["sidecar_image_sha256"],
        }
    )


def _mapping(value: Any, field: str) -> Mapping[str, Any]:
    if not isinstance(value, Mapping) or not all(isinstance(key, str) for key in value):
        raise validation_error("value must be an object with string keys", field=field)
    return value


def _strict_keys(value: Mapping[str, Any], allowed: frozenset[str], field: str) -> None:
    unknown = sorted(set(value) - allowed)
    if unknown:
        raise validation_error(
            "object contains unknown fields", field=field, details={"unknown_fields": unknown}
        )


def _integer(value: Any, field: str, maximum: int) -> int:
    if isinstance(value, bool) or not isinstance(value, int) or not 0 <= value <= maximum:
        raise validation_error(
            "value must be a non-negative bounded integer",
            field=field,
            details={"maximum": maximum},
        )
    return value


def _payload_hex(value: Any, field: str) -> str:
    if not isinstance(value, str) or not value or len(value) % 2:
        raise validation_error("payload must be non-empty even-length hexadecimal", field=field)
    try:
        return bytes.fromhex(value).hex()
    except ValueError as error:
        raise validation_error("payload must be hexadecimal", field=field) from error


def _metadata(value: Any, field: str) -> dict[str, object]:
    metadata = _mapping(value, field)
    normalized: dict[str, object] = {}
    for key, item in sorted(metadata.items()):
        if item is None or isinstance(item, str | bool | int):
            normalized[key] = item
        else:
            raise validation_error(
                "metadata values must be scalar JSON values", field=f"{field}.{key}"
            )
    return normalized


def build_replay_plan(request_value: Any) -> dict[str, Any]:
    request = _mapping(request_value, "request")
    _strict_keys(request, _REQUEST_KEYS, "request")
    missing = sorted(_REQUEST_KEYS - set(request))
    if missing:
        raise validation_error(
            "replay request is incomplete", field="request", details={"missing_fields": missing}
        )
    protocol = request["protocol"]
    if not isinstance(protocol, str) or protocol not in PROTOCOLS:
        raise validation_error("unsupported automotive protocol", field="protocol")
    mode = request["mode"]
    if mode not in {"virtual_can", "physical_bench"}:
        raise validation_error("replay mode must be virtual_can or physical_bench", field="mode")
    seed = _integer(request["deterministic_seed"], "deterministic_seed", 2**64 - 1)
    if not isinstance(request["events"], list) or not request["events"]:
        raise validation_error("events must be a non-empty array", field="events")

    events: list[dict[str, Any]] = []
    for index, raw_event in enumerate(request["events"]):
        field = f"events[{index}]"
        event = _mapping(raw_event, field)
        _strict_keys(event, _EVENT_KEYS, field)
        if set(event) != _EVENT_KEYS:
            raise validation_error("transcript event is incomplete", field=field)
        event_protocol = event["protocol"]
        if event_protocol != protocol:
            raise validation_error(
                "event protocol differs from replay protocol", field=f"{field}.protocol"
            )
        direction = event["direction"]
        if direction not in {"transmit", "receive"}:
            raise validation_error("event direction is unsupported", field=f"{field}.direction")
        events.append(
            {
                "sequence": _integer(event["sequence"], f"{field}.sequence", 2**64 - 1),
                "protocol": protocol,
                "direction": direction,
                "offset_micros": _integer(
                    event["offset_micros"], f"{field}.offset_micros", 2**64 - 1
                ),
                "payload_hex": _payload_hex(event["payload_hex"], f"{field}.payload_hex"),
                "metadata": _metadata(event["metadata"], f"{field}.metadata"),
            }
        )
    events.sort(key=lambda event: event["sequence"])
    sequences = [event["sequence"] for event in events]
    if len(set(sequences)) != len(sequences):
        raise validation_error("transcript event sequences must be unique", field="events")
    offsets = [event["offset_micros"] for event in events]
    if offsets != sorted(offsets):
        raise validation_error("event offsets must increase with sequence", field="events")

    steps: list[dict[str, Any]] = []
    previous_offset = 0
    for sequence, event in enumerate(events):
        offset = event["offset_micros"]
        steps.append(
            {
                "sequence": sequence,
                "delay_micros": offset - previous_offset,
                "action": "send" if event["direction"] == "transmit" else "expect_response",
                "message": {
                    "protocol": protocol,
                    "payload_hex": event["payload_hex"],
                    "metadata": event["metadata"],
                },
            }
        )
        previous_offset = offset

    plan = {
        "schema_version": SCHEMA_VERSION,
        "protocol": protocol,
        "mode": mode,
        "deterministic_seed": seed,
        "steps": steps,
    }
    plan["artifact_sha256"] = canonical_sha256(plan)
    return plan


def _validated_plan(plan_value: Any) -> dict[str, Any]:
    plan = _mapping(plan_value, "plan")
    _strict_keys(plan, _PLAN_KEYS, "plan")
    if set(plan) != _PLAN_KEYS:
        raise validation_error("replay plan is incomplete", field="plan")
    if plan["schema_version"] != SCHEMA_VERSION:
        raise validation_error("unsupported replay plan schema", field="plan.schema_version")
    protocol = plan["protocol"]
    mode = plan["mode"]
    if protocol not in PROTOCOLS or mode not in {"virtual_can", "physical_bench"}:
        raise validation_error("replay plan protocol or mode is unsupported", field="plan")
    seed = _integer(plan["deterministic_seed"], "plan.deterministic_seed", 2**64 - 1)
    if not isinstance(plan["steps"], list) or not plan["steps"]:
        raise validation_error("replay steps must be a non-empty array", field="plan.steps")
    steps: list[dict[str, Any]] = []
    for index, raw_step in enumerate(plan["steps"]):
        field = f"plan.steps[{index}]"
        step = _mapping(raw_step, field)
        _strict_keys(step, _STEP_KEYS, field)
        if set(step) != _STEP_KEYS or step["sequence"] != index:
            raise validation_error("replay step sequence is invalid", field=field)
        action = step["action"]
        if action not in {"send", "expect_response"}:
            raise validation_error("replay action is unsupported", field=f"{field}.action")
        message = _mapping(step["message"], f"{field}.message")
        _strict_keys(message, _MESSAGE_KEYS, f"{field}.message")
        if set(message) != _MESSAGE_KEYS or message["protocol"] != protocol:
            raise validation_error(
                "replay message is incomplete or inconsistent", field=f"{field}.message"
            )
        steps.append(
            {
                "sequence": index,
                "delay_micros": _integer(step["delay_micros"], f"{field}.delay_micros", 2**64 - 1),
                "action": action,
                "message": {
                    "protocol": protocol,
                    "payload_hex": _payload_hex(
                        message["payload_hex"], f"{field}.message.payload_hex"
                    ),
                    "metadata": _metadata(message["metadata"], f"{field}.message.metadata"),
                },
            }
        )
    normalized = {
        "schema_version": SCHEMA_VERSION,
        "protocol": protocol,
        "mode": mode,
        "deterministic_seed": seed,
        "steps": steps,
    }
    expected_hash = canonical_sha256(normalized)
    if plan["artifact_sha256"] != expected_hash:
        raise SidecarError(
            "artifact_hash_mismatch",
            "replay plan hash does not match its contents",
            field="plan.artifact_sha256",
        )
    normalized["artifact_sha256"] = expected_hash
    return normalized


def _wire_uds_services(payload_hex: str) -> set[int]:
    """Every service a transmitted frame may put on the wire.

    Byte 0 of an ISO-TP single frame is the PCI (0x0L, length 1..7); the service
    follows it. A first frame (0x1L) and a CAN FD single frame (0x00) carry it
    after a longer header, but the same bytes may instead be an unframed request,
    so both readings count and all of them must be allowed. Derived from the wire
    bytes, never a metadata field, and independent of the protocol label, so the
    allowlist/denylist cannot be evaded by mislabelling the protocol or by hiding
    the service behind the framing. Mirrors Rust `wire_uds_services`.
    """
    data = bytes.fromhex(payload_hex)
    if not data:
        return set()
    first = data[0]
    if first & 0xF0 == 0x00 and 1 <= (first & 0x0F) <= 7:
        return {data[1]} if len(data) > 1 else set()
    services = {first}
    if first == 0x00 or first & 0xF0 == 0x10:
        positions = [2, 6] if data[:2] == b"\x10\x00" else [2]
        services.update(data[position] for position in positions if len(data) > position)
    return services


def _uds_message_start(payload: bytes) -> bytes | None:
    """The first bytes of the UDS message `payload` starts, or None when it
    continues one or is not a message."""
    if not payload:
        return None
    kind, low = payload[0] >> 4, payload[0] & 0x0F
    if kind == 0x0:
        start, length = (1, low) if low else (2, payload[1] if len(payload) > 8 else 0)
        message = payload[start : start + length]
        return message if length and len(message) == length else None
    if kind == 0x1 and len(payload) >= 8:
        return payload[2:] if low or payload[1] else payload[6:]
    return None


def infer_uds_directions(events: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """Give captured UDS frames the direction they had on their bus.

    A capture records every frame as received. An arbitration id is a tester only
    if it carries a request that a later message on another id answers, by
    service; the answering id is an ECU. Frames of any other id, and of an id seen
    on both sides, are left out. Events that already record a transmission are
    returned unchanged.
    """
    if any(event["direction"] == "transmit" for event in events):
        return events

    def node(event: dict[str, Any]) -> tuple[str, str] | None:
        metadata = event["metadata"]
        if "arbitration_id" not in metadata or "frame" in metadata:
            return None
        return str(metadata["arbitration_id"]), str(metadata.get("is_extended_id", ""))

    requested: dict[tuple[str, str], int] = {}
    testers: set[tuple[str, str]] = set()
    ecus: set[tuple[str, str]] = set()
    for event in events:
        source = node(event)
        message = _uds_message_start(bytes.fromhex(event["payload_hex"]))
        if source is None or not message:
            continue
        service = message[0]
        if service < 0x40:
            requested[source] = service
            continue
        if service == 0x7F:
            answered = message[1] if len(message) > 1 else None
        else:
            answered = service - 0x40
        for tester, request in requested.items():
            if tester != source and request == answered:
                testers.add(tester)
                ecus.add(source)
    both = testers & ecus
    testers -= both
    ecus -= both

    inferred: list[dict[str, Any]] = []
    for event in events:
        source = node(event)
        if source in testers or source in ecus:
            direction = "transmit" if source in testers else "receive"
            inferred.append({**event, "direction": direction})
    start = inferred[0]["offset_micros"] if inferred else 0
    return [
        {**event, "sequence": sequence, "offset_micros": event["offset_micros"] - start}
        for sequence, event in enumerate(inferred)
    ]


def first_uds_request(events: list[Any]) -> bytes | None:
    """The UDS message of the first event that starts a request, framing
    removed, or None when no event does."""
    for event in events:
        payload_hex = event.get("payload_hex") if isinstance(event, Mapping) else None
        if not isinstance(payload_hex, str):
            continue
        try:
            message = _uds_message_start(bytes.fromhex(payload_hex))
        except ValueError:
            continue
        if message and message[0] < 0x40:
            return message
    return None


def _validate_message_allowlists(
    config: dict[str, Any], message: dict[str, Any], *, validate_request_service: bool
) -> None:
    arbitration_id = message["metadata"].get("arbitration_id")
    if (
        isinstance(arbitration_id, bool)
        or not isinstance(arbitration_id, int)
        or arbitration_id not in config["arbitration_id_allowlist"]
    ):
        raise SidecarError(
            "arbitration_id_not_allowed",
            "replay arbitration ID is absent from the allowlist",
            field="plan.steps.message.metadata.arbitration_id",
        )
    # Enforce the service allowlist and dangerous-service denylist on every
    # transmitted frame regardless of protocol label (defense in depth alongside
    # the Rust preflight), using the framing-aware wire service.
    if validate_request_service:
        services = _wire_uds_services(message["payload_hex"])
        if not services:
            raise SidecarError(
                "service_not_allowed",
                "transmitted frame has no decodable service byte",
                field="plan.steps.message.payload_hex",
            )
        for service in sorted(services):
            if service not in config["service_allowlist"]:
                raise SidecarError(
                    "service_not_allowed",
                    "transmit service is absent from the allowlist",
                    field="plan.steps.message.payload_hex",
                    details={"service": service},
                )
            if service in DANGEROUS_UDS_SERVICES and not config["allow_dangerous_services"]:
                raise SidecarError(
                    "dangerous_service_denied",
                    "transmit service is denied by the dangerous-service policy",
                    field="plan.steps.message.payload_hex",
                    details={"service": service},
                )


def execute_replay_plan(
    config_value: Any,
    plan_value: Any,
    transport: Transport,
    *,
    sleeper: Callable[[float], None] | None = None,
) -> dict[str, Any]:
    config = validate_operation_config(config_value)
    plan = _validated_plan(plan_value)
    if config["mode"] != plan["mode"] or config["protocol"] != plan["protocol"]:
        raise validation_error("replay config and plan are inconsistent", field="plan")
    limits = config["limits"]
    if len(plan["steps"]) > limits["max_events"]:
        raise SidecarError(
            "limit_exceeded",
            "replay plan exceeds max_events",
            field="limits.max_events",
        )
    payload_bytes = sum(
        len(bytes.fromhex(step["message"]["payload_hex"])) for step in plan["steps"]
    )
    if payload_bytes > limits["max_payload_bytes"]:
        raise SidecarError(
            "limit_exceeded",
            "replay plan exceeds max_payload_bytes",
            field="limits.max_payload_bytes",
        )
    duration_micros = sum(step["delay_micros"] for step in plan["steps"])
    if duration_micros > limits["max_duration_ms"] * 1_000:
        raise SidecarError(
            "limit_exceeded",
            "replay plan exceeds max_duration_ms",
            field="limits.max_duration_ms",
        )
    rate_window_seconds = max(1, math.ceil(duration_micros / 1_000_000))
    if len(plan["steps"]) > limits["max_rate_per_second"] * rate_window_seconds:
        raise SidecarError(
            "limit_exceeded",
            "replay plan exceeds max_rate_per_second",
            field="limits.max_rate_per_second",
        )
    # Peak-rate guard (mirrors Rust `ReplayRequest::validate`): the average check
    # above does not bound a burst -- a plan can front-load zero-delay steps and
    # pad the tail. No 1-second sliding window over cumulative fire time may hold
    # more than max_rate_per_second steps.
    fire_times: list[int] = []
    fire = 0
    for step in plan["steps"]:
        fire += step["delay_micros"]
        fire_times.append(fire)
    window_start = 0
    for index, now in enumerate(fire_times):
        if now >= 1_000_000:
            lower = now - 1_000_000
            while fire_times[window_start] <= lower:
                window_start += 1
        if index - window_start + 1 > limits["max_rate_per_second"]:
            raise SidecarError(
                "limit_exceeded",
                "replay plan exceeds the peak rate window",
                field="limits.max_rate_per_second",
            )
    for step in plan["steps"]:
        delay_seconds = step["delay_micros"] / 1_000_000
        if delay_seconds > _MAX_REPLAY_DELAY_SECONDS:
            raise SidecarError(
                "limit_exceeded",
                "replay step delay exceeds the bounded sleep interval",
                field="plan.steps.delay_micros",
                details={"maximum_seconds": _MAX_REPLAY_DELAY_SECONDS},
            )
        _validate_message_allowlists(
            config,
            step["message"],
            validate_request_service=step["action"] == "send",
        )
    transport_preflight = getattr(transport, "preflight", None)
    if transport_preflight is not None:
        if not callable(transport_preflight):
            raise SidecarError(
                "transport_error",
                "transport preflight hook is not callable",
                retryable=False,
            )
        for step in plan["steps"]:
            transport_preflight(step["message"])

    transcript: list[dict[str, Any]] = []
    offset_micros = 0
    selected_sleeper = time.sleep if sleeper is None else sleeper
    for step in plan["steps"]:
        delay_seconds = step["delay_micros"] / 1_000_000
        if delay_seconds:
            selected_sleeper(delay_seconds)
        offset_micros += step["delay_micros"]
        message = step["message"]
        if step["action"] == "send":
            transport.send(message)
            actual_payload = message["payload_hex"]
            direction = "transmit"
        else:
            received = transport.receive(message)
            if not isinstance(received, bytes):
                raise SidecarError(
                    "transport_error", "transport receive result must be bytes", retryable=False
                )
            actual_payload = received.hex()
            direction = "receive"
        transcript.append(
            {
                "sequence": step["sequence"],
                "protocol": plan["protocol"],
                "direction": direction,
                "offset_micros": offset_micros,
                "payload_hex": actual_payload,
                "metadata": {key: str(value) for key, value in sorted(message["metadata"].items())},
            }
        )
    return {
        "schema_version": SCHEMA_VERSION,
        "protocol": plan["protocol"],
        "mode": plan["mode"],
        "planned_events": len(plan["steps"]),
        "executed_events": len(transcript),
        "completed": True,
        "events": transcript,
        "transcript_sha256": rust_transcript_sha256(transcript),
    }
