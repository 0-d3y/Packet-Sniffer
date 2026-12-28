import unittest

from main import build_parser, detect_protocol, format_packet_line


class _FakePacket:
    def __init__(self, layers: set[str], summary_text: str, length: int = 64) -> None:
        self._layers = layers
        self._summary = summary_text
        self._length = length

    def haslayer(self, name: str) -> bool:
        return name in self._layers

    def summary(self) -> str:
        return self._summary

    def __len__(self) -> int:
        return self._length


class TestPacketSniffer(unittest.TestCase):
    def test_detect_protocol_priority(self) -> None:
        pkt = _FakePacket({"IP", "UDP", "DNS"}, "IP / UDP / DNS Qry")
        self.assertEqual(detect_protocol(pkt), "DNS")

    def test_format_packet_line(self) -> None:
        pkt = _FakePacket({"IP", "TCP"}, "192.168.1.5:443 > 192.168.1.10:51234", length=128)
        line = format_packet_line(1, pkt)
        self.assertIn("#0001", line)
        self.assertIn("[TCP  ]", line)
        self.assertIn("128 B", line)

    def test_cli_arguments(self) -> None:
        args = build_parser().parse_args(
            ["-i", "eth0", "-f", "tcp port 443", "-c", "25", "-o", "capture.pcap", "--no-banner"]
        )
        self.assertEqual(args.interface, "eth0")
        self.assertEqual(args.bpf_filter, "tcp port 443")
        self.assertEqual(args.count, 25)
        self.assertEqual(args.output, "capture.pcap")
        self.assertTrue(args.no_banner)


if __name__ == "__main__":
    unittest.main()
