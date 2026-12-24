import tempfile
import unittest
from pathlib import Path
from typing import Any
from unittest.mock import patch

from oxfuzz_scapy_automotive.artifacts import FilesystemArtifactStore
from oxfuzz_scapy_automotive.contract import process_request
from oxfuzz_scapy_automotive.errors import SidecarError
from oxfuzz_scapy_automotive.hashing import sha256_bytes
from oxfuzz_scapy_automotive.pcap import ScapyPcapDecoder, decode_pcap


class FakeDecoder:
    def __init__(self) -> None:
        self.calls: list[tuple[Path, int]] = []

    def decode(self, path: Path, max_events: int) -> list[dict[str, Any]]:
        self.calls.append((path, max_events))
        return [
            {
                "sequence": 0,
                "timestamp_ns": 1_250_000_000,
                "layers": ["CAN"],
                "payload_hex": "221234",
                "fields": {"identifier": 0x7E0},
            }
        ]


class PcapTests(unittest.TestCase):
    def test_decoder_is_injectable_and_output_hashes_are_deterministic(self) -> None:
        decoder = FakeDecoder()
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "capture.pcap"
            path.write_bytes(b"fixture-pcap")
            limits = {"max_events": 5, "max_file_bytes": 1_024}

            first = decode_pcap(path, limits, decoder=decoder)
            second = decode_pcap(path, limits, decoder=decoder)

        self.assertEqual(first, second)
        self.assertEqual(decoder.calls[0][1], 5)
        self.assertEqual(len(first["capture_sha256"]), 64)
        self.assertEqual(len(first["artifact_sha256"]), 64)
        self.assertEqual(first["packets"][0]["layers"], ["CAN"])

    def test_file_size_and_packet_count_are_bounded_before_results_escape(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "large.pcap"
            path.write_bytes(b"12345")
            with self.assertRaises(SidecarError):
                decode_pcap(path, {"max_events": 1, "max_file_bytes": 4}, decoder=FakeDecoder())

        class TooManyDecoder:
            def decode(self, path: Path, max_events: int) -> list[dict[str, Any]]:
                return [{"sequence": index} for index in range(max_events + 1)]

        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "capture.pcap"
            path.write_bytes(b"pcap")
            with self.assertRaises(SidecarError):
                decode_pcap(
                    path,
                    {"max_events": 1, "max_file_bytes": 64},
                    decoder=TooManyDecoder(),
                )

    def test_real_scapy_decoder_only_reads_an_offline_pcap(self) -> None:
        try:
            from scapy.all import IP, UDP, Ether, Raw, conf, wrpcap
        except ImportError:
            self.skipTest("Scapy is not installed")

        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "offline.pcap"
            packet = (
                Ether(src="02:00:00:00:00:01", dst="02:00:00:00:00:02")
                / IP(src="192.0.2.2", dst="192.0.2.1")
                / UDP(dport=13400)
                / Raw(b"doip")
            )
            packet.time = 1.25
            with patch.object(
                conf.route,
                "route",
                side_effect=AssertionError("offline fixture queried host route"),
            ):
                wrpcap(str(path), [packet])

            result = decode_pcap(
                path,
                {"max_events": 2, "max_file_bytes": 64 * 1_024},
                decoder=ScapyPcapDecoder(),
            )

        self.assertEqual(len(result["packets"]), 1)
        self.assertIn("Ethernet", result["packets"][0]["layers"])
        self.assertIn("IP", result["packets"][0]["layers"])
        self.assertTrue(result["packets"][0]["raw_hex"])


    def test_a_text_log_is_refused_as_an_unsupported_capture(self) -> None:
        # A candump text log made Scapy raise its own exception type, which
        # surfaced as "sidecar operation failed unexpectedly".
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "first.log"
            path.write_text("(1.000000) can0 100#0010\n", encoding="utf-8")
            with self.assertRaises(SidecarError) as caught:
                decode_pcap(
                    path,
                    {"max_events": 2, "max_file_bytes": 64 * 1_024},
                    decoder=ScapyPcapDecoder(),
                )
        self.assertEqual(caught.exception.code, "pcap_decode_error")
        self.assertIn("PCAP", caught.exception.message)


class CaptureSizeTests(unittest.TestCase):
    """A capture file is bounded by its declared size, not the payload budget."""

    PAYLOAD_BUDGET = 1_024

    def analyze(self, **declared: Any) -> dict[str, Any]:
        data = b"\xa5" * (200 * 1_024)
        reference = {
            "artifact_id": "capture.pcap",
            "sha256": sha256_bytes(data),
            "media_type": "application/vnd.tcpdump.pcap",
            "size_bytes": len(data),
        }
        reference.update(declared)
        with tempfile.TemporaryDirectory() as directory:
            inputs = Path(directory) / "inputs"
            outputs = Path(directory) / "outputs"
            inputs.mkdir()
            outputs.mkdir()
            (inputs / "capture.pcap").write_bytes(data)
            return process_request(
                {
                    "schema_version": 1,
                    "request_id": "analysis-1",
                    "operation": "analyze_capture",
                    "payload": {
                        "protocol": "uds",
                        "capture": reference,
                        "limits": {
                            "max_events": 5,
                            "max_payload_bytes": self.PAYLOAD_BUDGET,
                            "max_duration_ms": 10_000,
                            "max_rate_per_second": 20,
                        },
                    },
                },
                artifact_store=FilesystemArtifactStore(inputs, outputs),
                decoder=FakeDecoder(),
            )

    def test_a_capture_larger_than_the_payload_budget_is_analysed(self) -> None:
        response = self.analyze()
        self.assertTrue(response["ok"], response)
        self.assertEqual(response["result"]["data"]["event_count"], 1)

    def test_a_capture_that_differs_from_its_declaration_is_refused(self) -> None:
        for declared, field in (
            ({"size_bytes": 200 * 1_024 - 1}, "artifact.size_bytes"),
            ({"size_bytes": 200 * 1_024 + 1}, "artifact.size_bytes"),
            ({"sha256": "0" * 64}, "artifact.sha256"),
        ):
            with self.subTest(declared=declared):
                response = self.analyze(**declared)
                self.assertFalse(response["ok"], response)
                self.assertEqual(response["error"]["field"], field, response)


if __name__ == "__main__":
    unittest.main()
