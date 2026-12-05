"""Real captures decode to their own frames, and UDS traffic yields states."""

import struct
import tempfile
import unittest
from pathlib import Path
from typing import Any

from oxfuzz_scapy_automotive.errors import SidecarError
from oxfuzz_scapy_automotive.pcap import capture_events, decode_pcap
from oxfuzz_scapy_automotive.state import _IsoTpReceiver, uds_state_signatures

LIMITS = {"max_events": 64, "max_payload_bytes": 64 * 1_024}


def can_frame(identifier: int, data: bytes, flags: int = 0) -> bytes:
    """A SocketCAN frame as tcpdump stores it, padded to eight data bytes."""
    return struct.pack(">IB3x", identifier | flags, len(data)) + data.ljust(8, b"\0")


def udp_packet(port: int, payload: bytes) -> bytes:
    udp = struct.pack(">HHHH", port, port, 8 + len(payload), 0) + payload
    addresses = (b"\n\0\0\1", b"\n\0\0\2")
    ip = struct.pack(">BBHHHBBH4s4s", 0x45, 0, 20 + len(udp), 1, 0, 64, 17, 0, *addresses)
    return bytes(12) + b"\x08\x00" + ip + udp


def write_pcap(path: Path, link_type: int, packets: list[bytes]) -> None:
    out = struct.pack("<IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0, 65_535, link_type)
    for index, packet in enumerate(packets):
        out += struct.pack("<IIII", 1_700_000_000, index * 1_000, len(packet), len(packet))
        out += packet
    path.write_bytes(out)


class CaptureTests(unittest.TestCase):
    def events(self, protocol: str, link_type: int, packets: list[bytes]) -> list[dict[str, Any]]:
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "capture.pcap"
            write_pcap(path, link_type, packets)
            return capture_events(protocol, decode_pcap(path, LIMITS)["packets"])

    def test_socketcan_frames_keep_their_id_and_only_their_data(self) -> None:
        events = self.events(
            "can",
            227,
            [
                can_frame(0x0C9, b"\x80\x21"),
                can_frame(0x18DAF110, b"\x02\x3e\x00", 0x8000_0000),
                can_frame(0x010, b"\x01", 0x8000_0000),
            ],
        )
        self.assertEqual([event["payload_hex"] for event in events], ["8021", "023e00", "01"])
        self.assertEqual(
            [event["metadata"]["arbitration_id"] for event in events],
            [str(0x0C9), str(0x18DAF110), str(0x010)],
        )
        self.assertNotIn("is_extended_id", events[0]["metadata"])
        # Nothing but this flag tells extended 0x010 from standard 0x010.
        self.assertEqual(events[2]["metadata"]["is_extended_id"], "true")

    def test_can_fd_frames_are_decoded(self) -> None:
        frame = struct.pack(">IBB2x", 0x1A0, 12, 4) + bytes(range(12)).ljust(64, b"\0")
        events = self.events("can_fd", 227, [frame])
        self.assertEqual(events[0]["payload_hex"], bytes(range(12)).hex())
        self.assertEqual(events[0]["metadata"]["is_fd"], "true")

    def test_error_and_remote_frames_are_marked_and_carry_no_usable_payload(self) -> None:
        events = self.events(
            "can",
            227,
            [
                can_frame(0x080, bytes(8), 0x2000_0000),
                can_frame(0x200, b"", 0x4000_0000),
                can_frame(0x123, b"\x01"),
            ],
        )
        self.assertEqual(
            [event["metadata"].get("frame") for event in events], ["error", "remote", None]
        )
        self.assertNotIn("arbitration_id", events[0]["metadata"])

    def test_an_ip_protocol_event_is_the_datagram_payload(self) -> None:
        message = bytes.fromhex("12340421 0000000c 00010002 01010000 deadbeef".replace(" ", ""))
        events = self.events("some_ip", 1, [udp_packet(30_490, message)])
        self.assertEqual(events[0]["payload_hex"], message.hex())
        self.assertIn("UDP", events[0]["metadata"]["layers"])

    def test_a_capture_of_another_bus_is_refused_instead_of_relabelled(self) -> None:
        for protocol, link_type, packet in (
            ("some_ip", 227, can_frame(0x123, b"\x01")),
            ("do_ip", 227, can_frame(0x123, b"\x01")),
            ("can", 1, udp_packet(13_400, b"\x02\xfd")),
            ("can_fd", 1, udp_packet(13_400, b"\x02\xfd")),
        ):
            with self.subTest(protocol=protocol), self.assertRaises(SidecarError) as caught:
                self.events(protocol, link_type, [packet])
            self.assertEqual(caught.exception.code, "pcap_decode_error")


class UdsStateTests(unittest.TestCase):
    def states(self, frames: list[tuple[int, str]], protocol: str = "uds") -> list[dict[str, str]]:
        events = [
            {"payload_hex": payload, "metadata": {"arbitration_id": str(identifier)}}
            for identifier, payload in frames
        ]
        signatures = uds_state_signatures(protocol, events)
        for signature in signatures:
            self.assertEqual(signature["protocol"], protocol)
            self.assertEqual(len(signature["digest"]), 64)
        return [signature["observations"] for signature in signatures]

    def test_requests_and_responses_become_states(self) -> None:
        self.assertEqual(
            self.states(
                [
                    (0x7E0, "0210030000000000"),
                    (0x7E8, "065003003201f400"),
                    (0x7E0, "0227010000000000"),
                    (0x7E8, "037f273300000000"),
                ]
            ),
            [
                {"arbitration_id": "0x7e0", "kind": "request", "service": "0x10", "detail": "0x03"},
                {
                    "arbitration_id": "0x7e8",
                    "kind": "positive_response",
                    "service": "0x10",
                    "detail": "0x03",
                },
                {"arbitration_id": "0x7e0", "kind": "request", "service": "0x27", "detail": "0x01"},
                {
                    "arbitration_id": "0x7e8",
                    "kind": "negative_response",
                    "service": "0x27",
                    "detail": "0x33",
                },
            ],
        )

    def test_a_segmented_response_is_one_state(self) -> None:
        states = self.states(
            [
                (0x7E8, "101462f190574241"),
                (0x7E0, "3000000000000000"),
                (0x7E8, "2133333333333333"),
                (0x7E8, "2234343434343434"),
            ]
        )
        self.assertEqual(len(states), 1)
        self.assertEqual(states[0]["service"], "0x22")

    def test_high_range_services_are_requests_and_responses(self) -> None:
        states = self.states(
            [(0x7E0, "02850200"), (0x7E8, "02c50200"), (0x7E0, "0188")]
        )
        self.assertEqual(
            [(state["kind"], state["service"]) for state in states],
            [("request", "0x85"), ("positive_response", "0x85"), ("other", "0x88")],
        )

    def test_repeated_traffic_adds_no_state(self) -> None:
        self.assertEqual(len(self.states([(0x7E0, "021003")] * 5)), 1)

    def test_malformed_segments_and_unmarked_frames_yield_nothing(self) -> None:
        self.assertEqual(self.states([(0x7E8, "1014"), (0x7E8, "00"), (0x7E8, "0210")]), [])
        out_of_order = [(0x7E8, "101462f190574241"), (0x7E8, "2233333333333333")]
        self.assertEqual(self.states(out_of_order), [])
        unmarked = [{"payload_hex": "021003", "metadata": {}}]
        self.assertEqual(uds_state_signatures("uds", unmarked), [])

    def test_only_uds_has_a_state_model(self) -> None:
        self.assertEqual(self.states([(0x7E0, "021003")], protocol="can"), [])


class IsoTpEdgeCaseTests(unittest.TestCase):
    """The same vectors run against `Reassembler` in crates/hf-automotive/src/isotp.rs."""

    def pushes(self, frames: list[list[int]]) -> list[bytes | None]:
        receiver = _IsoTpReceiver()
        return [receiver.push(bytes(frame)) for frame in frames]

    def test_a_first_frame_shorter_than_eight_bytes_starts_no_message(self) -> None:
        self.assertEqual(
            self.pushes([[0x10, 0x0A, 1, 2, 3], [0x21, 4, 5, 6, 7, 8, 9, 10]]), [None, None]
        )

    def test_a_consecutive_frame_without_data_aborts_the_message(self) -> None:
        self.assertEqual(
            self.pushes(
                [
                    [0x10, 0x10, 0, 1, 2, 3, 4, 5],
                    [0x21],
                    [0x21, 6, 7, 8, 9, 10, 11, 12],
                    [0x22, 13, 14, 15],
                ]
            ),
            [None, None, None, None],
        )

    def test_the_single_frame_length_escape_needs_a_frame_longer_than_eight_bytes(self) -> None:
        self.assertEqual(self.pushes([[0x00, 0x05, 1, 2, 3, 4, 5, 0]]), [None])
        self.assertEqual(
            self.pushes([[0x00, 0x09, 1, 2, 3, 4, 5, 6, 7, 8, 9]]),
            [bytes([1, 2, 3, 4, 5, 6, 7, 8, 9])],
        )


if __name__ == "__main__":
    unittest.main()
