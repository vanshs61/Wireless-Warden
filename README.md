# Wireless Warden

Python + Scapy Wi-Fi threat detector for Linux and Raspberry Pi.

## What it detects
- Hidden SSIDs and probe-response reveals
- Rogue / unknown access points (checked against an `SSID,BSSID` allowlist) and duplicate SSIDs
- ARP scan bursts within a sliding time window
- Deauthentication / disassociation frames and floods

## Setup (Linux / Raspberry Pi)
```bash
sudo apt update && sudo apt install -y python3-pip iw
pip3 install -r requirements.txt
```

## Usage
UI:
```bash
python3 wireless_warden_ui.py
```

CLI demo (no Scapy or root needed):
```bash
python3 wireless_warden.py --demo
```

Live monitor mode:
```bash
sudo python3 wireless_warden.py -i wlan1mon --trusted-aps trusted_aps.example.txt
```

Auto-switch interface to monitor mode:
```bash
sudo python3 wireless_warden.py -i wlan1 --enable-monitor --trusted-aps trusted_aps.example.txt
```

With MAC filtering and custom thresholds:
```bash
sudo python3 wireless_warden.py -i wlan1mon \
  --ignore-macs ignore.txt \
  --watch-macs watch.txt \
  --arp-threshold 15 \
  --deauth-threshold 5
```

ARP scan detection needs a LAN interface where ARP traffic is visible (`wlan0`/`eth0`). 802.11 management frame detection requires monitor mode.
