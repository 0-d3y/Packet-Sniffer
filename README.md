# Packet-Sniffer

Open-source Python network packet sniffer and protocol telemetry CLI by **S4Tech (`@0-d3y`)**, powered by `Scapy`.

> **Disclaimer:** For authorized network diagnostics, troubleshooting, and educational security research only.

## Features (v2.0.0)

- **BPF Filtering** — Capture targeted traffic (`-f "tcp port 443"`, `-f "icmp"`, etc.).
- **Interface & Count Controls** — Select specific NICs (`-i eth0`) and bounded capture sizes (`-c 100`).
- **PCAP Export** — Save captured traffic (`-o capture.pcap`) for offline analysis in Wireshark.
- **Live Protocol Summary** — Displays packet breakdown by protocol (`DNS`, `TCP`, `UDP`, `ICMP`, `ARP`) upon exit.
- **Unit Tested & CI Verified** — Automated test suite on GitHub Actions.

## Quick Start

```bash
git clone https://github.com/0-d3y/Packet-Sniffer.git
cd Packet-Sniffer
pip install -r requirements.txt
```

## Usage

```bash
# Capture 50 TCP packets on eth0
sudo python main.py -i eth0 -f "tcp" -c 50

# Capture HTTPS traffic and save to PCAP for Wireshark
sudo python main.py -f "tcp port 443" -c 100 -o https.pcap
```

## Testing

```bash
python -m unittest discover -s tests -v
```

## Author

- **SaMi (`@0-d3y`)** — S4Tech
- Telegram: [@ye_7q](https://t.me/ye_7q) · Instagram: [@ye.rip](https://www.instagram.com/ye.rip)

## License

MIT License — see [LICENSE](LICENSE).
