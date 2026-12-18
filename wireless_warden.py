#!/usr/bin/env python3
"""
Wireless Warden - Wi-Fi threat detector for Linux / Raspberry Pi.
Watches for hidden SSIDs, rogue/duplicate APs, ARP scans, and deauth floods.
"""

import argparse
import os
import subprocess
import sys
import time
from collections import defaultdict, deque
from datetime import datetime

try:
    from scapy.all import ARP, Dot11, Dot11Beacon, Dot11Deauth, Dot11Disas, Dot11Elt, Dot11ProbeResp, Ether, sniff
    SCAPY_AVAILABLE = True
except ImportError:
    SCAPY_AVAILABLE = False

# ANSI colors for terminal alerts
RED = "\033[91m"
YELLOW = "\033[93m"
CYAN = "\033[96m"
GREEN = "\033[92m"
RESET = "\033[0m"


def timestamp() -> str:
    return datetime.now().strftime("%H:%M:%S")


def normalize_mac(mac: str | None) -> str:
    return mac.strip().lower() if mac else ""


def load_mac_set(path: str | None) -> set[str]:
    if not path:
        return set()
    macs = set()
    with open(path, "r", encoding="utf-8") as f:
        for line in f:
            line = line.strip()
            if line and not line.startswith("#"):
                macs.add(normalize_mac(line))
    return macs


def load_trusted_aps(path: str | None) -> dict[str, set[str]]:
    trusted: dict[str, set[str]] = defaultdict(set)
    if not path:
        return trusted
    with open(path, "r", encoding="utf-8") as f:
        for line in f:
            line = line.strip()
            if not line or line.startswith("#") or "," not in line:
                continue
            ssid, bssid = line.split(",", 1)
            trusted[ssid.strip()].add(normalize_mac(bssid))
    return trusted


def enable_monitor_mode(iface: str) -> None:
    if sys.platform != "linux":
        sys.exit("Error: Monitor mode switching is only supported on Linux.")
    cmds = [
        ["ip", "link", "set", iface, "down"],
        ["iw", iface, "set", "monitor", "control"],
        ["ip", "link", "set", iface, "up"],
    ]
    for cmd in cmds:
        result = subprocess.run(cmd, capture_output=True, text=True)
        if result.returncode != 0:
            sys.exit(f"Failed running {' '.join(cmd)}:\n{result.stderr.strip()}")
    print(f"{GREEN}[{timestamp()}] [INFO] Enabled monitor mode on {iface}{RESET}")


def extract_ssid(pkt) -> str | None:
    elt = pkt.getlayer(Dot11Elt)
    while elt is not None:
        if elt.ID == 0:
            raw = elt.info or b""
            if not raw or set(raw) == {0}:
                return ""
            return raw.decode("utf-8", errors="replace").strip()
        elt = elt.payload.getlayer(Dot11Elt)
    return None


class WirelessWarden:
    def __init__(
        self,
        trusted_aps: dict[str, set[str]],
        allow_macs: set[str],
        block_macs: set[str],
        arp_threshold: int,
        arp_window: float,
        deauth_threshold: int,
        deauth_window: float,
        cooldown: float = 10.0,
    ):
        self.trusted_aps = trusted_aps
        self.allow_macs = allow_macs
        self.block_macs = block_macs
        self.arp_threshold = arp_threshold
        self.arp_window = arp_window
        self.deauth_threshold = deauth_threshold
        self.deauth_window = deauth_window
        self.cooldown = cooldown

        self.last_alert: dict[str, float] = {}
        self.hidden_bssids: set[str] = set()
        self.seen_ssid_bssids: dict[str, set[str]] = defaultdict(set)
        self.arp_events: dict[str, deque[float]] = defaultdict(deque)
        self.deauth_events: dict[str, deque[float]] = defaultdict(deque)

    def alert(self, key: str, level: str, color: str, message: str) -> None:
        now = time.monotonic()
        if now - self.last_alert.get(key, 0.0) < self.cooldown:
            return
        self.last_alert[key] = now
        print(f"{color}[{timestamp()}] [{level}] {message}{RESET}", flush=True)

    def mac_allowed(self, *macs: str) -> bool:
        return not any(m and m in self.allow_macs for m in macs)

    def check_mac_watch(self, *macs: str) -> None:
        for m in macs:
            if m and m in self.block_macs:
                self.alert(f"watch:{m}", "WATCH-MAC", YELLOW, f"Flagged MAC detected: {m}")

    def handle_packet(self, pkt) -> None:
        if pkt.haslayer(Dot11):
            self._handle_dot11(pkt)
        elif pkt.haslayer(ARP):
            self._handle_arp(pkt)

    def _handle_dot11(self, pkt) -> None:
        dot11 = pkt[Dot11]
        src = normalize_mac(dot11.addr2)
        dst = normalize_mac(dot11.addr1)
        bssid = normalize_mac(dot11.addr3)

        self.check_mac_watch(src, dst, bssid)
        if not self.mac_allowed(src, bssid):
            return

        if pkt.haslayer(Dot11Beacon):
            ssid = extract_ssid(pkt)
            if ssid == "":
                self.hidden_bssids.add(bssid)
                self.alert(
                    f"hidden:{bssid}",
                    "HIDDEN-SSID",
                    CYAN,
                    f"Hidden SSID beacon detected (BSSID: {bssid})",
                )
            elif ssid:
                self._check_rogue_ap(ssid, bssid)

        elif pkt.haslayer(Dot11ProbeResp):
            ssid = extract_ssid(pkt)
            if ssid and bssid in self.hidden_bssids:
                self.hidden_bssids.discard(bssid)
                self.alert(
                    f"reveal:{bssid}",
                    "HIDDEN-REVEAL",
                    CYAN,
                    f"Hidden SSID revealed: '{ssid}' (BSSID: {bssid})",
                )
            if ssid:
                self._check_rogue_ap(ssid, bssid)

        if pkt.haslayer(Dot11Deauth) or pkt.haslayer(Dot11Disas):
            now = time.monotonic()
            q = self.deauth_events[src or "unknown"]
            q.append(now)
            while q and now - q[0] > self.deauth_window:
                q.popleft()

            frame_type = "Deauth" if pkt.haslayer(Dot11Deauth) else "Disassoc"
            if len(q) >= self.deauth_threshold:
                self.alert(
                    f"deauth-flood:{src}",
                    "DEAUTH-ATTACK",
                    RED,
                    f"{frame_type} flood from {src or 'unknown'} -> {dst or 'broadcast'} "
                    f"(BSSID: {bssid or 'unknown'}, count: {len(q)}/{self.deauth_window:.0f}s)",
                )
            else:
                self.alert(
                    f"deauth:{src}:{dst}",
                    "DEAUTH-FRAME",
                    YELLOW,
                    f"{frame_type} frame: {src or 'unknown'} -> {dst or 'broadcast'} "
                    f"(BSSID: {bssid or 'unknown'})",
                )

    def _check_rogue_ap(self, ssid: str, bssid: str) -> None:
        if self.trusted_aps:
            allowed_bssids = self.trusted_aps.get(ssid)
            if allowed_bssids is None:
                self.alert(
                    f"unknown-ap:{ssid}:{bssid}",
                    "UNKNOWN-AP",
                    YELLOW,
                    f"Untrusted SSID '{ssid}' from BSSID {bssid}",
                )
            elif bssid not in allowed_bssids:
                self.alert(
                    f"rogue-ap:{ssid}:{bssid}",
                    "ROGUE-AP",
                    RED,
                    f"Possible rogue AP for trusted SSID '{ssid}' from unexpected BSSID {bssid}",
                )

        known = self.seen_ssid_bssids[ssid]
        if bssid and bssid not in known:
            if known:
                self.alert(
                    f"dup-ssid:{ssid}:{bssid}",
                    "EVIL-TWIN?",
                    RED,
                    f"SSID '{ssid}' seen from multiple BSSIDs: {bssid} (existing: {', '.join(sorted(known))})",
                )
            known.add(bssid)

    def _handle_arp(self, pkt) -> None:
        arp = pkt[ARP]
        if arp.op != 1:  # who-has requests only
            return

        src_mac = normalize_mac(arp.hwsrc or (pkt[Ether].src if pkt.haslayer(Ether) else ""))
        self.check_mac_watch(src_mac)
        if not self.mac_allowed(src_mac):
            return

        now = time.monotonic()
        q = self.arp_events[src_mac or "unknown"]
        q.append(now)
        while q and now - q[0] > self.arp_window:
            q.popleft()

        if len(q) >= self.arp_threshold:
            self.alert(
                f"arp-scan:{src_mac}",
                "ARP-SCAN",
                RED,
                f"Possible ARP scan from {src_mac} ({arp.psrc}) - "
                f"{len(q)} requests in {self.arp_window:.0f}s (latest: {arp.pdst})",
            )


def run_demo(warden: WirelessWarden) -> None:
    print(f"{GREEN}=== Wireless Warden (Demo Mode) ==={RESET}")
    print(f"Trusted APs: {len(warden.trusted_aps)} | Watch MACs: {len(warden.block_macs)}\n")

    hidden_bssid = "de:ad:be:ef:00:01"
    warden.hidden_bssids.add(hidden_bssid)
    warden.alert(
        f"hidden:{hidden_bssid}",
        "HIDDEN-SSID",
        CYAN,
        f"Hidden SSID beacon detected (BSSID: {hidden_bssid})",
    )
    time.sleep(0.4)
    warden.hidden_bssids.discard(hidden_bssid)
    warden.alert(
        f"reveal:{hidden_bssid}",
        "HIDDEN-REVEAL",
        CYAN,
        f"Hidden SSID revealed: 'SecretCam' (BSSID: {hidden_bssid})",
    )
    time.sleep(0.4)

    warden._check_rogue_ap("HomeWiFi", "aa:bb:cc:dd:ee:01")
    warden._check_rogue_ap("HomeWiFi", "66:77:88:99:aa:bb")
    time.sleep(0.4)
    warden._check_rogue_ap("Free_Airport_WiFi", "12:34:56:78:9a:bc")
    time.sleep(0.4)

    warden.check_mac_watch("ca:fe:ba:be:00:09")
    time.sleep(0.4)

    scanner_mac = "00:11:22:33:44:55"
    now = time.monotonic()
    q_arp = warden.arp_events[scanner_mac]
    for _ in range(warden.arp_threshold):
        q_arp.append(now)
    warden.alert(
        f"arp-scan:{scanner_mac}",
        "ARP-SCAN",
        RED,
        f"Possible ARP scan from {scanner_mac} (192.168.1.42) - "
        f"{len(q_arp)} requests in {warden.arp_window:.0f}s (latest: 192.168.1.254)",
    )
    time.sleep(0.4)

    attacker_mac = "ba:ad:f0:0d:12:34"
    warden.alert(
        f"deauth:{attacker_mac}:ff:ff:ff:ff:ff:ff",
        "DEAUTH-FRAME",
        YELLOW,
        f"Deauth frame: {attacker_mac} -> ff:ff:ff:ff:ff:ff (BSSID: aa:bb:cc:dd:ee:01)",
    )
    time.sleep(0.4)
    q_deauth = warden.deauth_events[attacker_mac]
    for _ in range(warden.deauth_threshold):
        q_deauth.append(time.monotonic())
    warden.alert(
        f"deauth-flood:{attacker_mac}",
        "DEAUTH-ATTACK",
        RED,
        f"Deauth flood from {attacker_mac} -> ff:ff:ff:ff:ff:ff "
        f"(BSSID: aa:bb:cc:dd:ee:01, count: {len(q_deauth)}/{warden.deauth_window:.0f}s)",
    )

    print(f"\n{GREEN}[{timestamp()}] Demo complete.{RESET}")


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description="Wireless Warden - Wi-Fi threat detector for Linux / Raspberry Pi"
    )
    parser.add_argument(
        "-i", "--interface", help="Wireless interface (e.g., wlan0mon or wlan1)"
    )
    parser.add_argument(
        "--demo",
        action="store_true",
        help="Run a simulated alert demo (no Scapy, root, or Linux monitor mode required)",
    )
    parser.add_argument(
        "--enable-monitor",
        action="store_true",
        help="Attempt to put the interface into monitor mode using ip/iw (requires root on Linux)",
    )
    parser.add_argument(
        "--trusted-aps",
        help="Path to trusted AP CSV file (SSID,BSSID per line) for rogue AP detection",
    )
    parser.add_argument(
        "--ignore-macs",
        help="Path to file of MAC addresses to ignore (one per line)",
    )
    parser.add_argument(
        "--watch-macs",
        help="Path to file of MAC addresses to alert on immediately (one per line)",
    )
    parser.add_argument(
        "--arp-threshold",
        type=int,
        default=15,
        help="ARP who-has requests per window to trigger an ARP-SCAN alert (default: 15)",
    )
    parser.add_argument(
        "--arp-window",
        type=float,
        default=5.0,
        help="Sliding window in seconds for ARP scan detection (default: 5)",
    )
    parser.add_argument(
        "--deauth-threshold",
        type=int,
        default=5,
        help="Deauth/disassoc frames per window to trigger a DEAUTH-ATTACK alert (default: 5)",
    )
    parser.add_argument(
        "--deauth-window",
        type=float,
        default=5.0,
        help="Sliding window in seconds for deauth flood detection (default: 5)",
    )
    return parser.parse_args()


def main() -> None:
    if os.name == "nt":
        os.system("")  # Enable ANSI color support on Windows consoles
    args = parse_args()

    trusted = load_trusted_aps(args.trusted_aps)
    allow_macs = load_mac_set(args.ignore_macs)
    block_macs = load_mac_set(args.watch_macs)

    if args.demo:
        if not trusted:
            trusted = {"HomeWiFi": {"aa:bb:cc:dd:ee:01"}}
        if not block_macs:
            block_macs = {"ca:fe:ba:be:00:09"}
        warden = WirelessWarden(
            trusted_aps=trusted,
            allow_macs=allow_macs,
            block_macs=block_macs,
            arp_threshold=args.arp_threshold,
            arp_window=args.arp_window,
            deauth_threshold=args.deauth_threshold,
            deauth_window=args.deauth_window,
        )
        run_demo(warden)
        return

    if not args.interface:
        sys.exit("Error: -i/--interface is required (or pass --demo to preview alerts).")

    if not SCAPY_AVAILABLE:
        sys.exit("Error: Scapy is not installed. Run: pip install -r requirements.txt")

    if sys.platform == "linux" and os.geteuid() != 0:
        sys.exit("Error: Run with sudo/root privileges to capture packets on Linux.")

    if args.enable_monitor:
        enable_monitor_mode(args.interface)

    warden = WirelessWarden(
        trusted_aps=trusted,
        allow_macs=allow_macs,
        block_macs=block_macs,
        arp_threshold=args.arp_threshold,
        arp_window=args.arp_window,
        deauth_threshold=args.deauth_threshold,
        deauth_window=args.deauth_window,
    )

    print(f"{GREEN}=== Wireless Warden (Passive Mode) ==={RESET}")
    print(f"Interface: {args.interface} | Trusted APs: {len(warden.trusted_aps)}")
    print("Monitoring for hidden SSIDs, rogue APs, ARP scans, and deauth attacks... (Ctrl+C to stop)\n")

    try:
        sniff(iface=args.interface, prn=warden.handle_packet, store=False)
    except KeyboardInterrupt:
        print(f"\n{GREEN}[{timestamp()}] Stopped.{RESET}")
    except PermissionError:
        sys.exit("Error: Insufficient permissions. Run with sudo.")
    except OSError as exc:
        sys.exit(f"Error opening interface '{args.interface}': {exc}")


if __name__ == "__main__":
    main()
