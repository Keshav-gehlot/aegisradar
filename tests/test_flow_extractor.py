import tempfile
import unittest
from pathlib import Path

from scapy.layers.inet import IP, TCP, UDP
from scapy.layers.l2 import Ether
from scapy.packet import Raw
from scapy.utils import wrpcap

from flow_extractor.extract import extract_pcap


class FlowExtractionTests(unittest.TestCase):
    def _write_capture(self, packets, root):
        path = Path(root) / "synthetic.pcap"
        wrpcap(str(path), packets)
        return path

    def test_bidirectional_packets_aggregate_into_one_flow(self):
        with tempfile.TemporaryDirectory() as tmp:
            forward = Ether()/IP(src="10.0.0.2", dst="10.0.0.10")/TCP(sport=51000, dport=80)/Raw(load=b"request")
            reverse = Ether()/IP(src="10.0.0.10", dst="10.0.0.2")/TCP(sport=80, dport=51000)/Raw(load=b"response")
            forward.time = 1000.0
            reverse.time = 1001.0
            flows = extract_pcap(self._write_capture([forward, reverse], tmp))
            self.assertEqual(len(flows), 1)
            self.assertEqual(flows[0]["packets"], 2)
            self.assertGreater(flows[0]["bytes"], 0)
            self.assertGreater(flows[0]["duration_ms"], 0)
            self.assertEqual(flows[0]["protocol"], 6)

    def test_idle_timeout_splits_reused_five_tuple(self):
        with tempfile.TemporaryDirectory() as tmp:
            packets = []
            for timestamp in (1000.0, 1001.0, 1100.0):
                packet = Ether()/IP(src="10.0.0.2", dst="10.0.0.10")/TCP(sport=51000, dport=80)
                packet.time = timestamp
                packets.append(packet)
            flows = extract_pcap(self._write_capture(packets, tmp), idle_timeout_seconds=30)
            self.assertEqual(len(flows), 2)
            self.assertEqual([item["packets"] for item in flows], [2, 1])

    def test_udp_flow_is_extracted(self):
        with tempfile.TemporaryDirectory() as tmp:
            packet = Ether()/IP(src="192.0.2.1", dst="192.0.2.2")/UDP(sport=5353, dport=53)/Raw(load=b"query")
            packet.time = 2000.0
            flows = extract_pcap(self._write_capture([packet], tmp))
            self.assertEqual(len(flows), 1)
            self.assertEqual(flows[0]["protocol"], 17)
            self.assertEqual(flows[0]["src_port"], 5353)
            self.assertEqual(flows[0]["bytes_per_second"], 0.0)

    def test_non_ip_capture_returns_no_flows(self):
        with tempfile.TemporaryDirectory() as tmp:
            packet = Ether()/Raw(load=b"not an IP packet")
            packet.time = 2000.0
            flows = extract_pcap(self._write_capture([packet], tmp))
            self.assertEqual(flows, [])

    def test_invalid_idle_timeout_rejected(self):
        with self.assertRaises(ValueError):
            extract_pcap(Path("unused.pcap"), idle_timeout_seconds=0)


if __name__ == "__main__":
    unittest.main()
