#!/usr/bin/env python3
"""
Wireless Warden desktop UI (Tkinter).
"""

import os
import queue
import sys
import threading
import time
import tkinter as tk
from datetime import datetime
from tkinter import filedialog, messagebox, scrolledtext, ttk

import wireless_warden as ww


class UIWirelessWarden(ww.WirelessWarden):
    def __init__(self, event_queue: queue.Queue, **kwargs):
        super().__init__(**kwargs)
        self.event_queue = event_queue

    def alert(self, key: str, level: str, color: str, message: str) -> None:
        now = time.monotonic()
        if now - self.last_alert.get(key, 0.0) < self.cooldown:
            return
        self.last_alert[key] = now
        self.event_queue.put((ww.timestamp(), level, message))


class WirelessWardenUI:
    LEVEL_COLORS = {
        "HIDDEN-SSID": "#38bdf8",
        "HIDDEN-REVEAL": "#22d3ee",
        "UNKNOWN-AP": "#facc15",
        "ROGUE-AP": "#f87171",
        "EVIL-TWIN?": "#ef4444",
        "WATCH-MAC": "#fbbf24",
        "ARP-SCAN": "#fb923c",
        "DEAUTH-FRAME": "#facc15",
        "DEAUTH-ATTACK": "#ef4444",
        "INFO": "#4ade80",
        "ERROR": "#f87171",
    }

    def __init__(self, root: tk.Tk):
        self.root = root
        self.root.title("Wireless Warden")
        self.root.geometry("820x580")
        self.root.minsize(700, 480)
        self.root.configure(bg="#0f172a")

        self.event_queue: queue.Queue = queue.Queue()
        self.stop_event = threading.Event()
        self.worker: threading.Thread | None = None
        self.counts = {
            "total": 0,
            "hidden": 0,
            "rogue": 0,
            "arp": 0,
            "deauth": 0,
            "watch": 0,
        }

        self._configure_styles()
        self._build_layout()
        self.root.after(100, self._poll_queue)
        self.root.protocol("WM_DELETE_WINDOW", self._on_close)

    def _configure_styles(self) -> None:
        style = ttk.Style(self.root)
        style.theme_use("clam")
        style.configure("TFrame", background="#0f172a")
        style.configure("Card.TFrame", background="#1e293b")
        style.configure("TLabel", background="#0f172a", foreground="#e2e8f0", font=("Segoe UI", 9))
        style.configure("Card.TLabel", background="#1e293b", foreground="#e2e8f0", font=("Segoe UI", 9))
        style.configure("Header.TLabel", background="#0f172a", foreground="#f8fafc", font=("Segoe UI", 14, "bold"))
        style.configure("Sub.TLabel", background="#0f172a", foreground="#94a3b8", font=("Segoe UI", 9))
        style.configure("TCheckbutton", background="#1e293b", foreground="#e2e8f0", font=("Segoe UI", 9))
        style.map("TCheckbutton", background=[("active", "#1e293b")])
        style.configure("TRadiobutton", background="#1e293b", foreground="#e2e8f0", font=("Segoe UI", 9))
        style.map("TRadiobutton", background=[("active", "#1e293b")])
        style.configure("TButton", font=("Segoe UI", 9, "bold"), padding=5)

    def _build_layout(self) -> None:
        container = ttk.Frame(self.root, padding=14)
        container.pack(fill=tk.BOTH, expand=True)

        # Header
        header = ttk.Frame(container)
        header.pack(fill=tk.X, pady=(0, 10))
        ttk.Label(header, text="Wireless Warden", style="Header.TLabel").pack(side=tk.LEFT)
        ttk.Label(
            header,
            text="  Wi-Fi Threat Monitor",
            style="Sub.TLabel",
        ).pack(side=tk.LEFT, pady=(4, 0))

        self.status_var = tk.StringVar(value="Idle")
        self.status_label = tk.Label(
            header,
            textvariable=self.status_var,
            bg="#334155",
            fg="#e2e8f0",
            font=("Segoe UI", 9, "bold"),
            padx=10,
            pady=3,
        )
        self.status_label.pack(side=tk.RIGHT)

        # Config card
        cfg = ttk.Frame(container, style="Card.TFrame", padding=10)
        cfg.pack(fill=tk.X, pady=(0, 10))

        self.mode_var = tk.StringVar(value="demo")
        self.iface_var = tk.StringVar(value="wlan1mon")
        self.monitor_var = tk.BooleanVar(value=False)
        self.trusted_var = tk.StringVar(value="")
        self.ignore_var = tk.StringVar(value="")
        self.watch_var = tk.StringVar(value="")
        self.arp_thr_var = tk.StringVar(value="15")
        self.deauth_thr_var = tk.StringVar(value="5")

        # Row 0: Mode + Interface
        ttk.Label(cfg, text="Mode:", style="Card.TLabel").grid(row=0, column=0, sticky="w", padx=(0, 6), pady=3)
        mode_frame = ttk.Frame(cfg, style="Card.TFrame")
        mode_frame.grid(row=0, column=1, columnspan=2, sticky="w", pady=3)
        ttk.Radiobutton(mode_frame, text="Demo (Simulated)", variable=self.mode_var, value="demo", command=self._toggle_mode).pack(side=tk.LEFT, padx=(0, 10))
        ttk.Radiobutton(mode_frame, text="Live Capture", variable=self.mode_var, value="live", command=self._toggle_mode).pack(side=tk.LEFT)

        ttk.Label(cfg, text="Interface:", style="Card.TLabel").grid(row=0, column=3, sticky="e", padx=(12, 6), pady=3)
        self.iface_entry = ttk.Entry(cfg, textvariable=self.iface_var, width=16)
        self.iface_entry.grid(row=0, column=4, sticky="w", pady=3)
        self.monitor_chk = ttk.Checkbutton(cfg, text="Enable monitor mode", variable=self.monitor_var)
        self.monitor_chk.grid(row=0, column=5, sticky="w", padx=(10, 0), pady=3)

        # Row 1: Files
        ttk.Label(cfg, text="Trusted APs:", style="Card.TLabel").grid(row=1, column=0, sticky="w", padx=(0, 6), pady=3)
        ttk.Entry(cfg, textvariable=self.trusted_var, width=28).grid(row=1, column=1, sticky="we", pady=3)
        ttk.Button(cfg, text="Browse", command=lambda: self._pick_file(self.trusted_var)).grid(row=1, column=2, padx=(4, 0), pady=3)

        ttk.Label(cfg, text="Ignore MACs:", style="Card.TLabel").grid(row=1, column=3, sticky="e", padx=(12, 6), pady=3)
        ttk.Entry(cfg, textvariable=self.ignore_var, width=16).grid(row=1, column=4, sticky="we", pady=3)
        ttk.Button(cfg, text="Browse", command=lambda: self._pick_file(self.ignore_var)).grid(row=1, column=5, sticky="w", padx=(4, 0), pady=3)

        # Row 2: Watch MACs + Thresholds
        ttk.Label(cfg, text="Watch MACs:", style="Card.TLabel").grid(row=2, column=0, sticky="w", padx=(0, 6), pady=3)
        ttk.Entry(cfg, textvariable=self.watch_var, width=28).grid(row=2, column=1, sticky="we", pady=3)
        ttk.Button(cfg, text="Browse", command=lambda: self._pick_file(self.watch_var)).grid(row=2, column=2, padx=(4, 0), pady=3)

        thr_frame = ttk.Frame(cfg, style="Card.TFrame")
        thr_frame.grid(row=2, column=3, columnspan=3, sticky="e", pady=3)
        ttk.Label(thr_frame, text="ARP threshold:", style="Card.TLabel").pack(side=tk.LEFT, padx=(10, 4))
        ttk.Entry(thr_frame, textvariable=self.arp_thr_var, width=5).pack(side=tk.LEFT)
        ttk.Label(thr_frame, text="  Deauth threshold:", style="Card.TLabel").pack(side=tk.LEFT, padx=(8, 4))
        ttk.Entry(thr_frame, textvariable=self.deauth_thr_var, width=5).pack(side=tk.LEFT)

        cfg.columnconfigure(1, weight=1)

        # Counters row
        stats = ttk.Frame(container)
        stats.pack(fill=tk.X, pady=(0, 10))
        self.stat_vars = {}
        stat_defs = [
            ("total", "Total Alerts", "#e2e8f0"),
            ("hidden", "Hidden SSIDs", "#38bdf8"),
            ("rogue", "Rogue / Evil-Twin", "#f87171"),
            ("arp", "ARP Scans", "#fb923c"),
            ("deauth", "Deauths", "#ef4444"),
            ("watch", "Watch MACs", "#fbbf24"),
        ]
        for key, label, fg in stat_defs:
            box = tk.Frame(stats, bg="#1e293b", padx=10, pady=6)
            box.pack(side=tk.LEFT, fill=tk.X, expand=True, padx=(0, 6) if key != "watch" else 0)
            var = tk.StringVar(value="0")
            self.stat_vars[key] = var
            tk.Label(box, textvariable=var, bg="#1e293b", fg=fg, font=("Segoe UI", 14, "bold")).pack(anchor="w")
            tk.Label(box, text=label, bg="#1e293b", fg="#94a3b8", font=("Segoe UI", 8)).pack(anchor="w")

        # Controls
        ctrl = ttk.Frame(container)
        ctrl.pack(fill=tk.X, pady=(0, 8))
        self.start_btn = tk.Button(
            ctrl,
            text="Start Monitoring",
            bg="#16a34a",
            fg="#ffffff",
            activebackground="#15803d",
            activeforeground="#ffffff",
            relief=tk.FLAT,
            font=("Segoe UI", 9, "bold"),
            padx=14,
            pady=6,
            command=self.start,
        )
        self.start_btn.pack(side=tk.LEFT, padx=(0, 8))

        self.stop_btn = tk.Button(
            ctrl,
            text="Stop",
            bg="#dc2626",
            fg="#ffffff",
            activebackground="#b91c1c",
            activeforeground="#ffffff",
            relief=tk.FLAT,
            font=("Segoe UI", 9, "bold"),
            padx=14,
            pady=6,
            state=tk.DISABLED,
            command=self.stop,
        )
        self.stop_btn.pack(side=tk.LEFT, padx=(0, 8))

        tk.Button(
            ctrl,
            text="Clear Alerts",
            bg="#334155",
            fg="#e2e8f0",
            activebackground="#475569",
            activeforeground="#ffffff",
            relief=tk.FLAT,
            font=("Segoe UI", 9, "bold"),
            padx=12,
            pady=6,
            command=self.clear_alerts,
        ).pack(side=tk.LEFT)

        # Alerts log
        self.log = scrolledtext.ScrolledText(
            container,
            bg="#020617",
            fg="#e2e8f0",
            insertbackground="#e2e8f0",
            font=("Consolas", 10),
            relief=tk.FLAT,
            state=tk.DISABLED,
            wrap=tk.WORD,
            padx=10,
            pady=8,
        )
        self.log.pack(fill=tk.BOTH, expand=True)
        for level, color in self.LEVEL_COLORS.items():
            self.log.tag_config(level, foreground=color)
        self.log.tag_config("TIME", foreground="#64748b")

        self._toggle_mode()

    def _toggle_mode(self) -> None:
        is_live = self.mode_var.get() == "live"
        state = tk.NORMAL if is_live else tk.DISABLED
        self.iface_entry.configure(state=state)
        self.monitor_chk.configure(state=state)

    def _pick_file(self, var: tk.StringVar) -> None:
        path = filedialog.askopenfilename(title="Select file")
        if path:
            var.set(path)

    def _set_running(self, running: bool, status_text: str, status_bg: str) -> None:
        self.start_btn.configure(state=tk.DISABLED if running else tk.NORMAL)
        self.stop_btn.configure(state=tk.NORMAL if running else tk.DISABLED)
        self.status_var.set(status_text)
        self.status_label.configure(bg=status_bg)

    def _append_alert(self, ts: str, level: str, message: str) -> None:
        self.log.configure(state=tk.NORMAL)
        self.log.insert(tk.END, f"[{ts}] ", "TIME")
        self.log.insert(tk.END, f"[{level}] ", level)
        self.log.insert(tk.END, f"{message}\n")
        self.log.see(tk.END)
        self.log.configure(state=tk.DISABLED)

        if level not in ("INFO", "ERROR"):
            self.counts["total"] += 1
            if level.startswith("HIDDEN"):
                self.counts["hidden"] += 1
            elif level in ("UNKNOWN-AP", "ROGUE-AP", "EVIL-TWIN?"):
                self.counts["rogue"] += 1
            elif level == "ARP-SCAN":
                self.counts["arp"] += 1
            elif level.startswith("DEAUTH"):
                self.counts["deauth"] += 1
            elif level == "WATCH-MAC":
                self.counts["watch"] += 1
            for k, v in self.counts.items():
                self.stat_vars[k].set(str(v))

    def _poll_queue(self) -> None:
        try:
            while True:
                item = self.event_queue.get_nowait()
                if item[0] == "__DONE__":
                    self._set_running(False, "Idle", "#334155")
                else:
                    ts, level, message = item
                    self._append_alert(ts, level, message)
        except queue.Empty:
            pass
        self.root.after(100, self._poll_queue)

    def clear_alerts(self) -> None:
        self.log.configure(state=tk.NORMAL)
        self.log.delete("1.0", tk.END)
        self.log.configure(state=tk.DISABLED)
        for k in self.counts:
            self.counts[k] = 0
            self.stat_vars[k].set("0")

    def start(self) -> None:
        if self.worker and self.worker.is_alive():
            return

        try:
            arp_thr = max(1, int(self.arp_thr_var.get().strip()))
            deauth_thr = max(1, int(self.deauth_thr_var.get().strip()))
        except ValueError:
            messagebox.showerror("Invalid Threshold", "ARP and Deauth thresholds must be positive integers.")
            return

        mode = self.mode_var.get()
        iface = self.iface_var.get().strip()

        if mode == "live":
            if not iface:
                messagebox.showerror("Missing Interface", "Enter a wireless interface name (e.g., wlan1mon).")
                return
            if not ww.SCAPY_AVAILABLE:
                messagebox.showerror("Scapy Missing", "Install Scapy first: pip install -r requirements.txt")
                return
            if sys.platform == "linux" and os.geteuid() != 0:
                messagebox.showerror("Root Required", "Run with sudo on Linux to capture packets.")
                return

        try:
            trusted = ww.load_trusted_aps(self.trusted_var.get().strip() or None)
            allow_macs = ww.load_mac_set(self.ignore_var.get().strip() or None)
            block_macs = ww.load_mac_set(self.watch_var.get().strip() or None)
        except OSError as exc:
            messagebox.showerror("File Error", str(exc))
            return

        if mode == "demo":
            if not trusted:
                trusted = {"HomeWiFi": {"aa:bb:cc:dd:ee:01"}}
            if not block_macs:
                block_macs = {"ca:fe:ba:be:00:09"}

        warden = UIWirelessWarden(
            event_queue=self.event_queue,
            trusted_aps=trusted,
            allow_macs=allow_macs,
            block_macs=block_macs,
            arp_threshold=arp_thr,
            arp_window=5.0,
            deauth_threshold=deauth_thr,
            deauth_window=5.0,
        )

        self.stop_event.clear()
        self._set_running(True, "Demo Running" if mode == "demo" else f"Monitoring {iface}", "#15803d")

        if mode == "demo":
            self.worker = threading.Thread(target=self._run_demo_worker, args=(warden,), daemon=True)
        else:
            self.worker = threading.Thread(
                target=self._run_live_worker,
                args=(warden, iface, self.monitor_var.get()),
                daemon=True,
            )
        self.worker.start()

    def _run_demo_worker(self, warden: UIWirelessWarden) -> None:
        self.event_queue.put((ww.timestamp(), "INFO", "Starting simulated alert stream..."))
        try:
            steps = [
                lambda: (
                    warden.hidden_bssids.add("de:ad:be:ef:00:01"),
                    warden.alert("hidden:demo", "HIDDEN-SSID", "", "Hidden SSID beacon detected (BSSID: de:ad:be:ef:00:01)"),
                ),
                lambda: (
                    warden.hidden_bssids.discard("de:ad:be:ef:00:01"),
                    warden.alert("reveal:demo", "HIDDEN-REVEAL", "", "Hidden SSID revealed: 'SecretCam' (BSSID: de:ad:be:ef:00:01)"),
                ),
                lambda: (
                    warden._check_rogue_ap("HomeWiFi", "aa:bb:cc:dd:ee:01"),
                    warden._check_rogue_ap("HomeWiFi", "66:77:88:99:aa:bb"),
                ),
                lambda: warden._check_rogue_ap("Free_Airport_WiFi", "12:34:56:78:9a:bc"),
                lambda: warden.check_mac_watch("ca:fe:ba:be:00:09"),
                lambda: warden.alert(
                    "arp:demo",
                    "ARP-SCAN",
                    "",
                    f"Possible ARP scan from 00:11:22:33:44:55 (192.168.1.42) - "
                    f"{warden.arp_threshold} requests in 5s (latest: 192.168.1.254)",
                ),
                lambda: warden.alert(
                    "deauth:demo",
                    "DEAUTH-FRAME",
                    "",
                    "Deauth frame: ba:ad:f0:0d:12:34 -> ff:ff:ff:ff:ff:ff (BSSID: aa:bb:cc:dd:ee:01)",
                ),
                lambda: warden.alert(
                    "deauth-flood:demo",
                    "DEAUTH-ATTACK",
                    "",
                    f"Deauth flood from ba:ad:f0:0d:12:34 -> ff:ff:ff:ff:ff:ff "
                    f"(BSSID: aa:bb:cc:dd:ee:01, count: {warden.deauth_threshold}/5s)",
                ),
            ]
            for step in steps:
                if self.stop_event.is_set():
                    break
                step()
                time.sleep(0.45)
            msg = "Demo stopped." if self.stop_event.is_set() else "Demo complete."
            self.event_queue.put((ww.timestamp(), "INFO", msg))
        finally:
            self.event_queue.put(("__DONE__",))

    def _run_live_worker(self, warden: UIWirelessWarden, iface: str, enable_mon: bool) -> None:
        try:
            if enable_mon:
                ww.enable_monitor_mode(iface)
                self.event_queue.put((ww.timestamp(), "INFO", f"Enabled monitor mode on {iface}"))
            self.event_queue.put((ww.timestamp(), "INFO", f"Sniffing on {iface}..."))
            ww.sniff(
                iface=iface,
                prn=warden.handle_packet,
                store=False,
                stop_filter=lambda _: self.stop_event.is_set(),
            )
            self.event_queue.put((ww.timestamp(), "INFO", "Monitoring stopped."))
        except Exception as exc:
            self.event_queue.put((ww.timestamp(), "ERROR", str(exc)))
        finally:
            self.event_queue.put(("__DONE__",))

    def stop(self) -> None:
        self.stop_event.set()
        self.status_var.set("Stopping...")

    def _on_close(self) -> None:
        self.stop_event.set()
        self.root.destroy()


def main() -> None:
    root = tk.Tk()
    WirelessWardenUI(root)
    root.mainloop()


if __name__ == "__main__":
    main()
