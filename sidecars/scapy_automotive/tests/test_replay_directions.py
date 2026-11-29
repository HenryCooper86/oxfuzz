"""Plans built from a UDS capture send its requests and expect its responses."""

import json
import tempfile
import unittest
from pathlib import Path
from typing import Any

from test_wire_operations import operation_limits, stage

from oxfuzz_scapy_automotive.artifacts import FilesystemArtifactStore
from oxfuzz_scapy_automotive.contract import process_request
from oxfuzz_scapy_automotive.hashing import rust_transcript_bytes
from oxfuzz_scapy_automotive.replay import _wire_uds_services, infer_uds_directions

TRANSCRIPT = "application/vnd.oxfuzz.automotive-transcript+json"


def event(sequence: int, identifier: int | None, payload: str, **metadata: str) -> dict[str, Any]:
    if identifier is not None:
        metadata["arbitration_id"] = str(identifier)
    return {
        "sequence": sequence,
        "protocol": "uds",
        "direction": "receive",
        "offset_micros": 1_000 * (sequence + 1),
        "payload_hex": payload,
        "metadata": metadata,
    }


def capture(*frames: tuple[int, str]) -> list[dict[str, Any]]:
    return [event(index, identifier, payload) for index, (identifier, payload) in enumerate(frames)]


def directions(events: list[dict[str, Any]]) -> list[tuple[str, str]]:
    return [
        (item["direction"], item["metadata"]["arbitration_id"])
        for item in infer_uds_directions(events)
    ]


TESTER, ECU, ENGINE = 0x7E0, 0x7E8, 0x0C9
SENT, EXPECTED = ("transmit", str(TESTER)), ("receive", str(ECU))


class InferenceTests(unittest.TestCase):
    def test_a_request_is_sent_and_its_response_expected(self) -> None:
        events = capture((TESTER, "0210030000000000"), (ECU, "065003003201f400"))
        self.assertEqual(directions(events), [SENT, EXPECTED])

    def test_a_negative_response_pairs_by_the_service_it_rejects(self) -> None:
        events = capture((TESTER, "0322f190"), (ECU, "037f2231"))
        self.assertEqual(directions(events), [SENT, EXPECTED])

    def test_unrelated_traffic_is_left_out_and_time_starts_at_the_first_step(self) -> None:
        events = capture(
            (ENGINE, "8021c0071b101000"),
            (TESTER, "023e00"),
            (ENGINE, "8021d0071b101000"),
            (ECU, "027e00"),
        )
        inferred = infer_uds_directions(events)
        self.assertEqual(directions(events), [SENT, EXPECTED])
        self.assertEqual([item["offset_micros"] for item in inferred], [0, 2_000])
        self.assertEqual([item["sequence"] for item in inferred], [0, 1])

    def test_segmented_messages_keep_every_frame_and_flow_control(self) -> None:
        events = capture(
            (TESTER, "0322f190"),
            (ECU, "101462f190574241"),
            (TESTER, "300000"),
            (ECU, "2133333333333333"),
            (TESTER, "100a2204f190f18c"),
            (ECU, "300000"),
            (TESTER, "21f1901234"),
        )
        self.assertEqual(
            directions(events), [SENT, EXPECTED, SENT, EXPECTED, SENT, EXPECTED, SENT]
        )

    def test_a_functional_request_pairs_with_every_responder(self) -> None:
        events = capture((0x7DF, "023e00"), (0x7E8, "027e00"), (0x7E9, "027e00"))
        self.assertEqual(
            directions(events),
            [("transmit", str(0x7DF)), ("receive", str(0x7E8)), ("receive", str(0x7E9))],
        )

    def test_a_request_without_its_response_is_not_a_tester(self) -> None:
        # Byte 1 of ordinary traffic often looks like a service.
        self.assertEqual(infer_uds_directions(capture((ENGINE, "0210030000000000"))), [])
        mismatched = capture((TESTER, "021003"), (ECU, "027e00"))
        self.assertEqual(infer_uds_directions(mismatched), [])

    def test_a_response_seen_before_any_request_pairs_with_nothing(self) -> None:
        self.assertEqual(infer_uds_directions(capture((ECU, "027e00"), (TESTER, "023e00"))), [])

    def test_an_id_on_both_sides_is_ambiguous_and_never_sent(self) -> None:
        events = capture(
            (TESTER, "023e00"), (ECU, "027e00"), (ECU, "023e00"), (TESTER, "027e00")
        )
        self.assertEqual(infer_uds_directions(events), [])

    def test_error_and_remote_frames_are_ignored(self) -> None:
        events = [
            event(0, None, "0000000000000000", frame="error"),
            event(1, TESTER, "023e00", frame="remote"),
            event(2, ECU, "027e00"),
        ]
        self.assertEqual(infer_uds_directions(events), [])

    def test_extended_and_standard_ids_are_different_nodes(self) -> None:
        events = [
            event(0, 0x010, "023e00"),
            event(1, 0x011, "027e00", is_extended_id="true"),
            event(2, 0x011, "023e00"),
        ]
        self.assertEqual(directions(events), [("transmit", "16"), ("receive", "17")])

    def test_directions_already_recorded_are_kept(self) -> None:
        events = capture((TESTER, "023e00"), (ENGINE, "01"))
        events[0]["direction"] = "transmit"
        self.assertEqual(infer_uds_directions(events), events)


class PlanTests(unittest.TestCase):
    def plan(self, protocol: str, mode: str, events: list[dict[str, Any]]) -> dict[str, Any]:
        for item in events:
            item["protocol"] = protocol
        with tempfile.TemporaryDirectory() as directory:
            inputs, outputs = Path(directory) / "in", Path(directory) / "out"
            inputs.mkdir()
            outputs.mkdir()
            source = stage(inputs, "transcript.json", rust_transcript_bytes(events), TRANSCRIPT)
            return process_request(
                {
                    "schema_version": 1,
                    "request_id": "plan",
                    "operation": "build_replay_plan",
                    "payload": {
                        "protocol": protocol,
                        "source": source,
                        "target_mode": mode,
                        "deterministic_seed": 0,
                        "limits": operation_limits(),
                    },
                },
                artifact_store=FilesystemArtifactStore(inputs, outputs),
            )

    def actions(self, response: dict[str, Any]) -> list[str]:
        self.assertTrue(response["ok"], json.dumps(response))
        return [step["action"] for step in response["result"]["data"]["steps"]]

    def test_a_virtual_uds_plan_sends_and_expects(self) -> None:
        events = capture((TESTER, "023e00"), (ENGINE, "01"), (ECU, "027e00"))
        self.assertEqual(
            self.actions(self.plan("uds", "virtual_can", events)), ["send", "expect_response"]
        )

    def test_a_physical_plan_from_a_capture_still_transmits_nothing(self) -> None:
        events = capture((TESTER, "023e00"), (ECU, "027e00"))
        self.assertEqual(
            self.actions(self.plan("uds", "physical_bench", events)), ["expect_response"] * 2
        )

    def test_other_protocols_are_unchanged(self) -> None:
        events = capture((TESTER, "023e00"), (ECU, "027e00"))
        self.assertEqual(
            self.actions(self.plan("can", "virtual_can", events)), ["expect_response"] * 2
        )

    def test_a_capture_without_an_exchange_is_refused_with_the_reason(self) -> None:
        response = self.plan("uds", "virtual_can", capture((ENGINE, "01"), (ENGINE, "02")))
        self.assertFalse(response["ok"])
        self.assertIn("no UDS request", response["error"]["message"])


class DangerousServiceTests(unittest.TestCase):
    def test_a_single_frame_hides_nothing(self) -> None:
        self.assertEqual(_wire_uds_services("0211"), {0x11})
        self.assertEqual(_wire_uds_services("221234"), {0x22})
        self.assertEqual(_wire_uds_services("11"), {0x11})
        self.assertEqual(_wire_uds_services("03"), set())

    def test_a_first_frame_shows_the_service_it_starts(self) -> None:
        # 0x10 here is a length byte, not a session request.
        self.assertIn(0x2E, _wire_uds_services("10142ef190574241"))
        self.assertIn(0x36, _wire_uds_services("1000000010003601"))

    def test_a_can_fd_single_frame_shows_its_service(self) -> None:
        self.assertIn(0x27, _wire_uds_services("000927010000000000000000"))


if __name__ == "__main__":
    unittest.main()
