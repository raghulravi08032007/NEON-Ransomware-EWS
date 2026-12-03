"""
Integrated NEON//RANSOMWARE EWS Live Detector
Incorporates Enhancement 4 — Threat Feed Updates into the Core Behavioral Detector

Combines:
1. Real Filesystem Monitoring (created, modified, deleted, renamed)
2. Behavioral Heuristic Risk Engine with Time-Decay Window
3. Enhancement 4 Real Threat Intelligence Feed Integration:
   - Live ThreatFox, URLhaus & Feodo Tracker connectors
   - Real-time SHA256 & MD5 hash computation on file modifications
   - High-confidence match detection for known ransomware families
   - Immediate +80 Risk spike upon Threat Feed match
   - Display of Feed Status, Last Update, and Total Indicator Count
   - Main Threat Match Alert Output in GUI
"""

import os
import sys
import time
import queue
import threading
from collections import deque
from datetime import datetime
from pathlib import Path
import tkinter as tk
from tkinter import filedialog, messagebox
import ttkbootstrap as tb
from watchdog.observers import Observer
from watchdog.events import FileSystemEventHandler
from matplotlib.backends.backend_tkagg import FigureCanvasTkAgg
from matplotlib.figure import Figure

# Ensure parent directory is accessible
current_dir = Path(__file__).resolve().parent
parent_dir = current_dir.parent
if str(parent_dir) not in sys.path:
    sys.path.insert(0, str(parent_dir))

from enhancement_4_threat_feed.threat_feed_db import ThreatDatabase
from enhancement_4_threat_feed.threat_feed_collector import ThreatFeedCollector, ThreatFeedAutoUpdater
from enhancement_4_threat_feed.threat_matcher import ThreatMatcher, ThreatMatchResult, DEFAULT_THREAT_RISK

APP_TITLE = "NEON//RANSOMWARE EWS — Integrated Threat Intelligence Detector"
DEFAULT_THRESHOLD = 150
DEFAULT_WINDOW = 10

WEIGHTS = {
    "CREATED": 2,
    "MODIFIED": 3,
    "DELETED": 15,
    "RENAMED": 25,
    "SUSPICIOUS_EXTENSION": 45,
    "RAPID_MODIFICATION": 20,
    "THREAT_FEED_MATCH": 80,
}

SUSPICIOUS_EXTENSIONS = {
    ".locked", ".encrypted", ".enc", ".wncry", ".wcry", ".crypt",
    ".locky", ".ryk", ".zepto", ".cerber", ".crypted", ".crypto"
}


class IntegratedLiveHandler(FileSystemEventHandler):
    def __init__(self, app):
        self.app = app

    def on_created(self, event):
        if not event.is_directory:
            self.app.push_event("CREATED", event.src_path)

    def on_modified(self, event):
        if not event.is_directory:
            self.app.push_event("MODIFIED", event.src_path)

    def on_deleted(self, event):
        if not event.is_directory:
            self.app.push_event("DELETED", event.src_path)

    def on_moved(self, event):
        if not event.is_directory:
            self.app.push_event("RENAMED", event.dest_path, extra=event.src_path)


class IntegratedEWSApp:
    def __init__(self, root):
        self.root = root
        self.root.title(APP_TITLE)
        self.root.geometry("1500x950")
        self.root.minsize(1180, 750)

        self.bg = "#080A12"
        self.panel = "#101321"
        self.panel2 = "#15192A"
        self.cyan = "#00F0FF"
        self.purple = "#A855F7"
        self.pink = "#FF3CAC"
        self.text = "#F4F7FF"
        self.muted = "#8992A8"
        self.green = "#35F0B0"
        self.yellow = "#FFD166"
        self.red = "#FF3864"
        self.border = "#29304A"

        tb.Style("darkly")

        # Threat Intelligence Subsystem
        self.threat_db = ThreatDatabase()
        self.threat_collector = ThreatFeedCollector(db=self.threat_db)
        self.threat_matcher = ThreatMatcher(db=self.threat_db, risk_per_match=DEFAULT_THREAT_RISK)
        self.threat_matcher.add_match_listener(self._on_threat_match_event)

        # Background Feed Auto-Updater
        self.auto_updater = ThreatFeedAutoUpdater(
            collector=self.threat_collector,
            interval_seconds=1800,
            on_complete=lambda s: self.root.after(0, self._refresh_feed_stats),
            on_status=lambda st: self.root.after(0, lambda: self._update_feed_status(st))
        )

        self.folder = None
        self.observer = None
        self.monitoring = False
        self.events = deque(maxlen=1000)
        self.event_queue = queue.Queue()
        self.score_history = deque(maxlen=240)
        self.time_history = deque(maxlen=240)
        self.start_time = time.time()

        self.total = 0
        self.renames = 0
        self.deletes = 0
        self.suspicious = 0
        self.threat_matches = 0

        self._build_ui()
        self._refresh_feed_stats()

        self.root.after(150, self._process_queue)
        self.root.after(400, self._refresh)
        self.root.after(600, self._plot)

        # Start auto-updater in background
        self.auto_updater.start(run_immediately=False)

    def _build_ui(self):
        outer = tk.Frame(self.root, bg=self.bg)
        outer.pack(fill="both", expand=True, padx=16, pady=12)

        # Header with Feed Status
        header = tk.Frame(outer, bg=self.bg)
        header.pack(fill="x", pady=(0, 10))

        title_box = tk.Frame(header, bg=self.bg)
        title_box.pack(side="left")

        tk.Label(
            title_box, text="NEON//RANSOMWARE EWS",
            bg=self.bg, fg=self.text,
            font=("Segoe UI", 24, "bold")
        ).pack(side="left")

        tk.Label(
            title_box, text="  LIVE DETECTOR + THREAT FEED INTEL",
            bg=self.bg, fg=self.cyan,
            font=("Consolas", 10, "bold")
        ).pack(side="left", pady=(8, 0))

        header_right = tk.Frame(header, bg=self.bg)
        header_right.pack(side="right")

        self.last_update_header = tk.Label(
            header_right, text="LAST UPDATE: --",
            bg=self.bg, fg=self.muted,
            font=("Consolas", 9)
        )
        self.last_update_header.pack(side="right", padx=10)

        self.feed_status_badge = tk.Label(
            header_right, text="● FEED: CACHED (LOCAL DB)",
            bg=self.bg, fg=self.purple,
            font=("Consolas", 10, "bold")
        )
        self.feed_status_badge.pack(side="right", padx=10)

        self.connection = tk.Label(
            header_right, text="● MONITOR OFFLINE",
            bg=self.bg, fg=self.red,
            font=("Consolas", 10, "bold")
        )
        self.connection.pack(side="right", padx=10)

        # Body
        body = tk.Frame(outer, bg=self.bg)
        body.pack(fill="both", expand=True)

        # Left Sidebar (Controls)
        left = tk.Frame(body, bg=self.panel, highlightbackground=self.purple, highlightthickness=1, width=290)
        left.pack(side="left", fill="y", padx=(0, 12))
        left.pack_propagate(False)

        tk.Label(
            left, text="FILESYSTEM MONITOR",
            bg=self.panel, fg=self.pink,
            font=("Consolas", 11, "bold")
        ).pack(anchor="w", padx=14, pady=(14, 8))

        self.folder_label = tk.Label(
            left, text="No folder selected",
            bg=self.panel, fg=self.muted,
            font=("Segoe UI", 8), wraplength=250, justify="left"
        )
        self.folder_label.pack(anchor="w", padx=14, pady=(0, 8))

        self.choose_btn = self._button(left, "⌖  SELECT FOLDER", self.purple, self.choose_folder)
        self.choose_btn.pack(fill="x", padx=14, pady=4)

        self.start_btn = self._button(left, "▶  START LIVE MONITOR", self.cyan, self.start_monitor)
        self.start_btn.pack(fill="x", padx=14, pady=4)

        self.stop_btn = self._button(left, "■  STOP MONITOR", self.red, self.stop_monitor)
        self.stop_btn.pack(fill="x", padx=14, pady=4)
        self.stop_btn.configure(state="disabled")

        self.sample_btn = self._button(left, "◇  CREATE TEST DATA", self.pink, self.create_test_data)
        self.sample_btn.pack(fill="x", padx=14, pady=4)

        tk.Frame(left, bg=self.border, height=1).pack(fill="x", padx=14, pady=12)

        # Threat Feed Section
        tk.Label(
            left, text="THREAT INTELLIGENCE FEED",
            bg=self.panel, fg=self.yellow,
            font=("Consolas", 10, "bold")
        ).pack(anchor="w", padx=14, pady=(0, 6))

        self.sync_btn = self._button(left, "⚡  SYNC THREAT FEEDS", self.yellow, self.sync_feeds)
        self.sync_btn.pack(fill="x", padx=14, pady=3)

        self.demo_hash_btn = self._button(left, "☣  INJECT KNOWN HASH (+80)", self.red, self.demo_threat_hash)
        self.demo_hash_btn.pack(fill="x", padx=14, pady=3)

        self.scan_file_btn = self._button(left, "🔍  SCAN FILE HASH", self.cyan, self.scan_file)
        self.scan_file_btn.pack(fill="x", padx=14, pady=3)

        tk.Frame(left, bg=self.border, height=1).pack(fill="x", padx=14, pady=12)

        # Detection Settings
        tk.Label(
            left, text="DETECTION SETTINGS",
            bg=self.panel, fg=self.cyan,
            font=("Consolas", 10, "bold")
        ).pack(anchor="w", padx=14, pady=(0, 6))

        self.threshold = tk.IntVar(value=DEFAULT_THRESHOLD)
        self.window = tk.IntVar(value=DEFAULT_WINDOW)

        self._slider(left, "Alert Threshold", self.threshold, 50, 400)
        self._slider(left, "Decay Window (s)", self.window, 3, 30)

        tk.Frame(left, bg=self.border, height=1).pack(fill="x", padx=14, pady=12)

        # Live Statistics
        tk.Label(
            left, text="LIVE STATISTICS",
            bg=self.panel, fg=self.purple,
            font=("Consolas", 10, "bold")
        ).pack(anchor="w", padx=14, pady=(0, 6))

        self.stat_score = self._stat(left, "TOTAL RISK SCORE")
        self.stat_events = self._stat(left, "FS EVENTS")
        self.stat_matches = self._stat(left, "THREAT MATCHES (+80)")
        self.stat_total_ind = self._stat(left, "FEED INDICATORS")
        self.stat_ransom_ind = self._stat(left, "RANSOMWARE IOCS")

        # Right Panel
        right = tk.Frame(body, bg=self.bg)
        right.pack(side="left", fill="both", expand=True)

        # Threat Alert Banner (Prominent Top Box)
        self.alert_box = tk.Frame(
            right, bg="#180C14",
            highlightbackground=self.border,
            highlightthickness=1
        )
        self.alert_box.pack(fill="x", pady=(0, 10))

        alert_header = tk.Frame(self.alert_box, bg="#180C14")
        alert_header.pack(fill="x", padx=14, pady=(6, 2))

        self.alert_banner_title = tk.Label(
            alert_header, text="THREAT INTELLIGENCE STATUS: STANDBY",
            bg="#180C14", fg=self.muted,
            font=("Consolas", 10, "bold")
        )
        self.alert_banner_title.pack(side="left")

        self.alert_body = tk.Label(
            self.alert_box,
            text=(
                "THREAT INTELLIGENCE MATCH\n\n"
                "Indicator: None (Awaiting live filesystem events or manual scan)\n"
                "Type: N/A\n"
                "Threat: N/A\n"
                "Risk: +0"
            ),
            bg="#180C14", fg=self.muted,
            font=("Consolas", 9), justify="left", anchor="w"
        )
        self.alert_body.pack(fill="x", padx=14, pady=(2, 8))

        # Risk Score Row
        status = tk.Frame(right, bg=self.panel, highlightbackground=self.cyan, highlightthickness=1)
        status.pack(fill="x", pady=(0, 10))

        row = tk.Frame(status, bg=self.panel)
        row.pack(fill="x", padx=16, pady=10)

        tk.Label(
            row, text="COMPUTED RISK",
            bg=self.panel, fg=self.muted,
            font=("Consolas", 10, "bold")
        ).pack(side="left")

        self.score = tk.Label(
            row, text="0", bg=self.panel, fg=self.cyan,
            font=("Segoe UI", 28, "bold")
        )
        self.score.pack(side="left", padx=18)

        self.status = tk.Label(
            row, text="● SYSTEM READY",
            bg=self.panel, fg=self.green,
            font=("Consolas", 13, "bold")
        )
        self.status.pack(side="right")

        # Telemetry Graph
        graph = tk.Frame(right, bg=self.panel, highlightbackground=self.border, highlightthickness=1)
        graph.pack(fill="both", expand=True, pady=(0, 10))

        tk.Label(
            graph, text="REAL-TIME RISK TELEMETRY (BEHAVIOR + THREAT INTEL)",
            bg=self.panel, fg=self.pink,
            font=("Consolas", 10, "bold")
        ).pack(anchor="w", padx=12, pady=6)

        self.figure = Figure(figsize=(8, 3.2), dpi=100, facecolor=self.panel)
        self.ax = self.figure.add_subplot(111)
        self.canvas = FigureCanvasTkAgg(self.figure, master=graph)
        self.canvas.get_tk_widget().pack(fill="both", expand=True, padx=8, pady=4)

        # Event Log
        log_panel = tk.Frame(right, bg=self.panel, highlightbackground=self.purple, highlightthickness=1, height=200)
        log_panel.pack(fill="x")
        log_panel.pack_propagate(False)

        tk.Label(
            log_panel, text="LIVE FILESYSTEM & THREAT MATCH STREAM",
            bg=self.panel, fg=self.cyan,
            font=("Consolas", 10, "bold")
        ).pack(anchor="w", padx=12, pady=6)

        frame = tk.Frame(log_panel, bg="#05070C")
        frame.pack(fill="both", expand=True, padx=8, pady=(0, 6))

        self.log = tk.Text(
            frame, bg="#05070C", fg="#B8F9FF",
            insertbackground=self.cyan, relief="flat",
            font=("Consolas", 9), state="disabled"
        )
        self.log.pack(side="left", fill="both", expand=True)

        scroll = tk.Scrollbar(frame, command=self.log.yview)
        scroll.pack(side="right", fill="y")
        self.log.configure(yscrollcommand=scroll.set)

        self.log.tag_configure("normal", foreground="#B8F9FF")
        self.log.tag_configure("suspicious", foreground=self.yellow)
        self.log.tag_configure("critical", foreground=self.red)
        self.log.tag_configure("threat_match", foreground=self.pink, font=("Consolas", 9, "bold"))
        self.log.tag_configure("system", foreground=self.purple)

    def _button(self, parent, text, color, command):
        return tk.Button(
            parent, text=text, command=command,
            bg=color, fg="#05070C",
            activebackground=color, activeforeground="#05070C",
            relief="flat", bd=0, font=("Segoe UI", 9, "bold"),
            pady=7, cursor="hand2"
        )

    def _slider(self, parent, label, variable, low, high):
        tk.Label(parent, text=label, bg=self.panel, fg=self.muted, font=("Segoe UI", 8)).pack(anchor="w", padx=14)
        tk.Scale(
            parent, from_=low, to=high, variable=variable,
            orient="horizontal", bg=self.panel, fg=self.text,
            troughcolor="#292E40", activebackground=self.cyan,
            highlightthickness=0, showvalue=True
        ).pack(fill="x", padx=12)

    def _stat(self, parent, label):
        row = tk.Frame(parent, bg=self.panel)
        row.pack(fill="x", padx=14, pady=2)
        tk.Label(row, text=label, bg=self.panel, fg=self.muted, font=("Consolas", 8)).pack(side="left")
        value = tk.Label(row, text="0", bg=self.panel, fg=self.cyan, font=("Consolas", 9, "bold"))
        value.pack(side="right")
        return value

    def _refresh_feed_stats(self):
        stats = self.threat_db.get_stats()
        self.stat_total_ind.configure(text=f"{stats['total_indicators']:,}")
        self.stat_ransom_ind.configure(text=f"{stats['ransomware_indicators']:,}")
        self.last_update_header.configure(text=f"LAST UPDATE: {stats['last_update']}")
        self._update_feed_status(stats["feed_status"])

    def _update_feed_status(self, status):
        if status in ("ONLINE", "SUCCESS"):
            self.feed_status_badge.configure(text="● FEED: ONLINE / SYNCHRONIZED", fg=self.green)
        elif status == "SYNCING":
            self.feed_status_badge.configure(text="● FEED: SYNCHRONIZING...", fg=self.yellow)
        else:
            self.feed_status_badge.configure(text="● FEED: CACHED (LOCAL DB)", fg=self.purple)

    def choose_folder(self):
        folder = filedialog.askdirectory(title="Select folder to monitor")
        if folder:
            self.folder = Path(folder)
            self.folder_label.configure(text=str(self.folder), fg=self.cyan)
            self._system_log(f"[SYSTEM] Selected monitor path: {self.folder}")

    def start_monitor(self):
        if not self.folder:
            messagebox.showwarning("Select Folder", "Choose a folder first.")
            return

        if self.monitoring:
            return

        try:
            self.observer = Observer()
            self.observer.schedule(IntegratedLiveHandler(self), str(self.folder), recursive=True)
            self.observer.start()
            self.monitoring = True

            self.connection.configure(text="● MONITOR LIVE", fg=self.green)
            self.status.configure(text="● MONITORING LIVE FILESYSTEM", fg=self.green)
            self.start_btn.configure(state="disabled")
            self.stop_btn.configure(state="normal")
            self._system_log("[SYSTEM] LIVE FILE MONITOR STARTED WITH THREAT FEED INTEL")
        except Exception as e:
            messagebox.showerror("Monitor Error", str(e))

    def stop_monitor(self):
        self.monitoring = False
        if self.observer:
            self.observer.stop()
            self.observer.join(timeout=2)
            self.observer = None

        self.connection.configure(text="● MONITOR OFFLINE", fg=self.red)
        self.status.configure(text="● MONITOR STOPPED", fg=self.muted)
        self.start_btn.configure(state="normal")
        self.stop_btn.configure(state="disabled")
        self._system_log("[SYSTEM] LIVE FILE MONITOR STOPPED")

    def push_event(self, kind, path, extra=None):
        self.event_queue.put((kind, path, extra, time.time()))

    def _process_queue(self):
        try:
            while True:
                kind, path, extra, timestamp = self.event_queue.get_nowait()
                self._handle_event(kind, path, extra, timestamp)
        except queue.Empty:
            pass
        self.root.after(100, self._process_queue)

    def _handle_event(self, kind, path, extra, timestamp):
        ext = Path(path).suffix.lower()

        score = WEIGHTS.get(kind, 0)
        label = kind

        # Check Suspicious Extension
        if ext in SUSPICIOUS_EXTENSIONS:
            score += WEIGHTS["SUSPICIOUS_EXTENSION"]
            label = f"{kind} + SUSPICIOUS_EXTENSION"

        # Check Rapid Modification Burst
        if kind == "MODIFIED":
            recent = [
                e for e in self.events
                if timestamp - e["time"] <= 2 and e["kind"] == "MODIFIED"
            ]
            if len(recent) >= 8:
                score += WEIGHTS["RAPID_MODIFICATION"]
                label = f"{label} + RAPID_MODIFICATION"

        # =======================================================
        # ENHANCEMENT 4: Live Hash Matching on Threat Database
        # =======================================================
        threat_match = None
        if kind in ("CREATED", "MODIFIED") and Path(path).is_file():
            threat_match = self.threat_matcher.match_file(path)

        if threat_match:
            score += WEIGHTS["THREAT_FEED_MATCH"]  # +80
            label = f"{label} + THREAT_FEED_MATCH (+80)"
            self.threat_matches += 1

        if kind == "RENAMED":
            self.renames += 1
        if kind == "DELETED":
            self.deletes += 1
        if score >= 25:
            self.suspicious += 1

        self.events.append({
            "time": timestamp,
            "kind": kind,
            "path": path,
            "score": score,
        })
        self.total += 1

        severity = "threat_match" if threat_match else "critical" if score >= 50 else "suspicious" if score >= 20 else "normal"

        t = datetime.now().strftime("%H:%M:%S")
        extra_text = f" | FROM: {extra}" if extra else ""
        self._log(f"[{t}] {label:<36} {Path(path).name}{extra_text}  +{score}", severity)

    def _on_threat_match_event(self, result: ThreatMatchResult):
        """Callback from ThreatMatcher to update alert banner."""
        self.alert_box.configure(bg="#2D0F1B", highlightbackground=self.red, highlightthickness=2)
        self.alert_banner_title.configure(text="🚨 THREAT INTELLIGENCE MATCH DETECTED", fg=self.red, bg="#2D0F1B")
        self.alert_body.configure(text=result.banner, bg="#2D0F1B", fg="#FFFFFF")

    def _current_score(self):
        now = time.time()
        window = max(1, int(self.window.get()))
        self.events = deque(
            [e for e in self.events if now - e["time"] <= window],
            maxlen=1000
        )
        return sum(e["score"] for e in self.events)

    def _refresh(self):
        score = self._current_score()
        threshold = int(self.threshold.get())

        self.score.configure(text=str(score), fg=self._score_color(score, threshold))
        self.stat_score.configure(text=str(score))
        self.stat_events.configure(text=str(self.total))
        self.stat_matches.configure(text=str(self.threat_matches))

        if score >= threshold:
            self.status.configure(text="⚠ RANSOMWARE-LIKE ACTIVITY DETECTED", fg=self.red)
        elif score >= threshold * 0.55:
            self.status.configure(text="⚠ HIGH RISK BEHAVIOR", fg=self.yellow)
        elif score >= threshold * 0.25:
            self.status.configure(text="◈ ELEVATED ACTIVITY", fg=self.purple)
        else:
            self.status.configure(text="● NO ACTIVE THREAT", fg=self.green)

        self.time_history.append(time.time() - self.start_time)
        self.score_history.append(score)

        self.root.after(300, self._refresh)

    def _score_color(self, score, threshold):
        if score >= threshold:
            return self.red
        if score >= threshold * 0.55:
            return self.yellow
        if score >= threshold * 0.25:
            return self.purple
        return self.cyan

    def _plot(self):
        self.ax.clear()
        self.ax.set_facecolor("#060810")
        self.ax.tick_params(colors="#8992A8", labelsize=8)
        for spine in self.ax.spines.values():
            spine.set_color("#29304A")
        self.ax.grid(True, color="#20263A", alpha=0.7)

        self.ax.plot(list(self.time_history), list(self.score_history), color=self.cyan, linewidth=2.0)
        threshold = int(self.threshold.get())
        self.ax.axhline(threshold, color=self.pink, linestyle="--", linewidth=1.1)

        self.ax.set_xlabel("Time (seconds)", color=self.muted, fontsize=8)
        self.ax.set_ylabel("Risk Score", color=self.muted, fontsize=8)
        self.figure.tight_layout(pad=1.4)
        self.canvas.draw_idle()
        self.root.after(600, self._plot)

    def sync_feeds(self):
        self.sync_btn.configure(state="disabled", text="⏳ SYNCING...")
        self.feed_status_badge.configure(text="● FEED: SYNCHRONIZING...", fg=self.yellow)

        def _worker():
            summary = self.threat_collector.update_all_feeds()

            def _done():
                self.sync_btn.configure(state="normal", text="⚡  SYNC THREAT FEEDS")
                self._refresh_feed_stats()
                self._system_log(f"[FEED] Synced. Fetched {summary['total_fetched']}, Stored {summary['total_added']} IOCs.")

            self.root.after(0, _done)

        threading.Thread(target=_worker, daemon=True).start()

    def demo_threat_hash(self):
        """Simulate a match with the exact prompt indicator abc123 and LockBit hash."""
        res = self.threat_matcher.match_indicator("abc123", ioc_type="File Hash", context="Demo Simulation")
        if res:
            # Inject score bump into live events
            self.events.append({
                "time": time.time(),
                "kind": "THREAT_MATCH",
                "path": "abc123 (Injected Known Ransomware Hash)",
                "score": DEFAULT_THREAT_RISK,
            })
            self.threat_matches += 1
            self._log(f"[{datetime.now().strftime('%H:%M:%S')}] THREAT_MATCH abc123 +{DEFAULT_THREAT_RISK}", "threat_match")

    def scan_file(self):
        f = filedialog.askopenfilename(title="Select file to scan against Threat Feed")
        if not f:
            return
        res = self.threat_matcher.match_file(f)
        if res:
            self.events.append({
                "time": time.time(),
                "kind": "THREAT_MATCH",
                "path": f,
                "score": DEFAULT_THREAT_RISK,
            })
            self.threat_matches += 1
            self._log(f"[{datetime.now().strftime('%H:%M:%S')}] THREAT_MATCH {Path(f).name} +{DEFAULT_THREAT_RISK}", "threat_match")
            messagebox.showwarning("Threat Match Detected", res.banner)
        else:
            hashes = self.threat_matcher.compute_file_hashes(f)
            h_str = hashes["sha256"][:16] + "..." if hashes else "N/A"
            self._system_log(f"[SCAN] File clean: {Path(f).name} (SHA256: {h_str})")
            messagebox.showinfo("File Clean", f"No threat intelligence match for:\n{Path(f).name}")

    def create_test_data(self):
        if not self.folder:
            folder = filedialog.askdirectory(title="Choose folder for safe EWS test data")
            if not folder:
                return
            self.folder = Path(folder)
            self.folder_label.configure(text=str(self.folder), fg=self.cyan)

        sample = self.folder / "EWS_SAMPLE_DATA"
        sample.mkdir(exist_ok=True)

        files = [
            "normal_document.txt",
            "project_report.txt",
            "photo.jpg",
            "database_backup.txt",
            "employee_records.csv",
            "financial_report.xlsx"
        ]

        for name in files:
            (sample / name).write_text(
                "SAFE EWS TEST FILE\n"
                "This file contains no real credentials or sensitive data.\n",
                encoding="utf-8"
            )

        self._system_log(f"[SYSTEM] Created safe sample dataset: {sample}")

    def _log(self, text, tag):
        self.log.configure(state="normal")
        self.log.insert("end", text + "\n", tag)
        self.log.see("end")
        self.log.configure(state="disabled")

    def _system_log(self, text):
        self._log(text, "system")

    def on_close(self):
        self.stop_monitor()
        self.auto_updater.stop()
        self.root.destroy()


if __name__ == "__main__":
    root = tb.Window(themename="darkly")
    app = IntegratedEWSApp(root)
    root.protocol("WM_DELETE_WINDOW", app.on_close)
    root.mainloop()
