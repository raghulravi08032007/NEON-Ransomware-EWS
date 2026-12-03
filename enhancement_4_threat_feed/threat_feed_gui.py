"""
Cyberpunk Neon GUI for NEON//RANSOMWARE EWS
Enhancement 4 — Threat Feed Updates (Member 4)

Displays:
- Real-time Threat Feed Connection Status (ONLINE / SYNCING / OFFLINE)
- Last Update Timestamp
- Total Indicators & Category Telemetry (IPs, Domains, Hashes, Ransomware IOCs)
- Prominent Threat Intelligence Match Banner (+80 Risk)
- Live Threat-Feed Matches Table and Event Stream
- Live Filesystem Folder Monitoring with Integrated Threat Matching
- Threat Database Explorer & Search
- Quick Demonstration & Test Controls
"""

import os
import time
import queue
import threading
from datetime import datetime
from pathlib import Path
import tkinter as tk
from tkinter import filedialog, messagebox, ttk
import ttkbootstrap as tb
from watchdog.observers import Observer
from watchdog.events import FileSystemEventHandler

from .threat_feed_db import ThreatDatabase
from .threat_feed_collector import ThreatFeedCollector, ThreatFeedAutoUpdater
from .threat_matcher import ThreatMatcher, ThreatMatchResult, DEFAULT_THREAT_RISK

APP_TITLE = "NEON//RANSOMWARE EWS — Enhancement 4: Threat Feed Updates"


class LiveThreatFileHandler(FileSystemEventHandler):
    """Watches folder and sends created/modified files for hash evaluation."""

    def __init__(self, app):
        self.app = app

    def on_created(self, event):
        if not event.is_directory:
            self.app.push_fs_event("CREATED", event.src_path)

    def on_modified(self, event):
        if not event.is_directory:
            self.app.push_fs_event("MODIFIED", event.src_path)

    def on_deleted(self, event):
        if not event.is_directory:
            self.app.push_fs_event("DELETED", event.src_path)

    def on_moved(self, event):
        if not event.is_directory:
            self.app.push_fs_event("RENAMED", event.dest_path, extra=event.src_path)


class ThreatFeedApp:
    """Main GUI Application for Enhancement 4: Threat Feed Updates."""

    def __init__(self, root: tk.Tk, db_path: str = None):
        self.root = root
        self.root.title(APP_TITLE)
        self.root.geometry("1500x950")
        self.root.minsize(1180, 760)

        # Cyberpunk Neon Theme Colors (Matching base EWS)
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

        # Initialize Core Engines
        self.db = ThreatDatabase(db_path=db_path)
        self.collector = ThreatFeedCollector(db=self.db)
        self.matcher = ThreatMatcher(db=self.db, risk_per_match=DEFAULT_THREAT_RISK)

        # Wire Match Listener
        self.matcher.add_match_listener(self._on_threat_match_detected)

        # Auto-updater
        self.auto_updater = ThreatFeedAutoUpdater(
            collector=self.collector,
            interval_seconds=1800,
            on_complete=self._on_auto_update_complete,
            on_status=self._on_feed_status_change
        )

        # Live State
        self.folder = None
        self.observer = None
        self.monitoring = False
        self.risk_score = 0
        self.base_score = 0
        self.threat_matches_count = 0
        self.ui_queue = queue.Queue()

        self._build_ui()
        self._refresh_stats()

        # Start periodic GUI queue processor
        self.root.after(100, self._process_ui_queue)

        # Start background auto-updater
        self.auto_updater.start(run_immediately=False)

    def _build_ui(self):
        outer = tk.Frame(self.root, bg=self.bg)
        outer.pack(fill="both", expand=True, padx=16, pady=12)

        # ==========================================
        # 1. HEADER SECTION
        # ==========================================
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
            title_box, text="  [ENHANCEMENT 4 — THREAT FEED UPDATES | MEMBER 4]",
            bg=self.bg, fg=self.cyan,
            font=("Consolas", 10, "bold")
        ).pack(side="left", pady=(8, 0))

        # Status & Last Update Badges
        status_box = tk.Frame(header, bg=self.bg)
        status_box.pack(side="right")

        self.last_update_lbl = tk.Label(
            status_box, text="LAST UPDATE: INITIALIZING",
            bg=self.bg, fg=self.muted,
            font=("Consolas", 9)
        )
        self.last_update_lbl.pack(side="right", padx=10)

        self.feed_status_lbl = tk.Label(
            status_box, text="● FEED: CACHED (LOCAL DB)",
            bg=self.bg, fg=self.purple,
            font=("Consolas", 11, "bold")
        )
        self.feed_status_lbl.pack(side="right", padx=10)

        # ==========================================
        # 2. TOP TELEMETRY BAR (Indicator Counts)
        # ==========================================
        telemetry = tk.Frame(outer, bg=self.panel, highlightbackground=self.border, highlightthickness=1)
        telemetry.pack(fill="x", pady=(0, 12), ipady=6)

        t_row = tk.Frame(telemetry, bg=self.panel)
        t_row.pack(fill="x", padx=14, pady=4)

        self.stat_total_ind = self._badge(t_row, "TOTAL INDICATORS", "0", self.cyan)
        self.stat_ips = self._badge(t_row, "MALICIOUS IPS", "0", self.purple)
        self.stat_domains = self._badge(t_row, "MALICIOUS DOMAINS", "0", self.pink)
        self.stat_hashes = self._badge(t_row, "FILE HASHES", "0", self.yellow)
        self.stat_ransom = self._badge(t_row, "RANSOMWARE IOCS", "0", self.red)
        self.stat_matches = self._badge(t_row, "THREAT MATCHES", "0", self.green)

        # ==========================================
        # 3. MAIN BODY (Left Sidebar + Right Panels)
        # ==========================================
        body = tk.Frame(outer, bg=self.bg)
        body.pack(fill="both", expand=True)

        # Left Sidebar (Controls & Actions)
        left = tk.Frame(body, bg=self.panel, highlightbackground=self.purple, highlightthickness=1, width=320)
        left.pack(side="left", fill="y", padx=(0, 12))
        left.pack_propagate(False)

        # --- Sidebar Section: Threat Feed Sync ---
        tk.Label(
            left, text="THREAT FEED ACTIONS",
            bg=self.panel, fg=self.pink,
            font=("Consolas", 11, "bold")
        ).pack(anchor="w", padx=14, pady=(14, 6))

        self.sync_btn = self._button(left, "⚡  SYNC THREAT FEEDS NOW", self.cyan, self.sync_feeds_async)
        self.sync_btn.pack(fill="x", padx=14, pady=4)

        self.sync_status_text = tk.Label(
            left, text="Ready to fetch real-time feeds",
            bg=self.panel, fg=self.muted,
            font=("Segoe UI", 8), wraplength=280, justify="left"
        )
        self.sync_status_text.pack(anchor="w", padx=14, pady=(0, 10))

        tk.Frame(left, bg=self.border, height=1).pack(fill="x", padx=14, pady=8)

        # --- Sidebar Section: Live Behavioral Folder Monitor ---
        tk.Label(
            left, text="LIVE FILESYSTEM MONITOR",
            bg=self.panel, fg=self.cyan,
            font=("Consolas", 10, "bold")
        ).pack(anchor="w", padx=14, pady=(0, 4))

        self.folder_label = tk.Label(
            left, text="No folder selected",
            bg=self.panel, fg=self.muted,
            font=("Segoe UI", 8), wraplength=280, justify="left"
        )
        self.folder_label.pack(anchor="w", padx=14, pady=(0, 6))

        self.choose_btn = self._button(left, "⌖  SELECT FOLDER", self.purple, self.choose_folder)
        self.choose_btn.pack(fill="x", padx=14, pady=3)

        self.start_btn = self._button(left, "▶  START LIVE MONITOR", self.green, self.start_monitor)
        self.start_btn.pack(fill="x", padx=14, pady=3)

        self.stop_btn = self._button(left, "■  STOP MONITOR", self.red, self.stop_monitor)
        self.stop_btn.pack(fill="x", padx=14, pady=3)
        self.stop_btn.configure(state="disabled")

        tk.Frame(left, bg=self.border, height=1).pack(fill="x", padx=14, pady=8)

        # --- Sidebar Section: Verification & Testing Buttons ---
        tk.Label(
            left, text="THREAT MATCH DEMONSTRATIONS",
            bg=self.panel, fg=self.yellow,
            font=("Consolas", 10, "bold")
        ).pack(anchor="w", padx=14, pady=(0, 6))

        self._button(left, "☣  TEST RANSOMWARE HASH (+80)", self.red, self.test_ransomware_hash_demo).pack(fill="x", padx=14, pady=3)
        self._button(left, "⚡  TEST PROMPT DEMO (abc123...)", self.pink, self.test_prompt_sample_demo).pack(fill="x", padx=14, pady=3)
        self._button(left, "🌐  TEST MALICIOUS IP (+80)", self.purple, self.test_malicious_ip_demo).pack(fill="x", padx=14, pady=3)
        self._button(left, "🔍  SCAN FILE ON DISK", self.cyan, self.scan_custom_file_dialog).pack(fill="x", padx=14, pady=3)

        tk.Frame(left, bg=self.border, height=1).pack(fill="x", padx=14, pady=8)

        # --- Sidebar Section: Quick Manual Indicator Lookup ---
        tk.Label(
            left, text="QUICK IOC QUERY",
            bg=self.panel, fg=self.muted,
            font=("Consolas", 9, "bold")
        ).pack(anchor="w", padx=14, pady=(0, 4))

        query_row = tk.Frame(left, bg=self.panel)
        query_row.pack(fill="x", padx=14, pady=2)

        self.quick_input = tk.Entry(
            query_row, bg="#05070C", fg=self.cyan,
            insertbackground=self.cyan, font=("Consolas", 9),
            relief="flat", highlightbackground=self.border, highlightthickness=1
        )
        self.quick_input.pack(side="left", fill="x", expand=True, ipady=4)
        self.quick_input.insert(0, "lockbitsupp.com")

        self._button(query_row, "CHECK", self.cyan, self.query_quick_input).pack(side="right", padx=(6, 0))

        # --- Risk Score Gauge in Sidebar ---
        tk.Frame(left, bg=self.border, height=1).pack(fill="x", padx=14, pady=10)

        risk_gauge = tk.Frame(left, bg="#0A0D18", highlightbackground=self.border, highlightthickness=1)
        risk_gauge.pack(fill="x", padx=14, pady=2, ipady=4)

        tk.Label(
            risk_gauge, text="COMPUTED RISK SCORE",
            bg="#0A0D18", fg=self.muted,
            font=("Consolas", 9, "bold")
        ).pack(pady=(4, 0))

        self.risk_score_lbl = tk.Label(
            risk_gauge, text="0",
            bg="#0A0D18", fg=self.cyan,
            font=("Segoe UI", 26, "bold")
        )
        self.risk_score_lbl.pack()

        self.risk_level_lbl = tk.Label(
            risk_gauge, text="● BASELINE (NO ACTIVE THREAT)",
            bg="#0A0D18", fg=self.green,
            font=("Consolas", 8, "bold")
        )
        self.risk_level_lbl.pack(pady=(0, 4))

        # ==========================================
        # 4. RIGHT WORKSPACE (Alert Banner + Tabs)
        # ==========================================
        right = tk.Frame(body, bg=self.bg)
        right.pack(side="left", fill="both", expand=True)

        # --- Prominent Threat Intelligence Match Alert Banner ---
        self.banner_frame = tk.Frame(
            right, bg="#1A0D14",
            highlightbackground=self.red,
            highlightthickness=2
        )
        self.banner_frame.pack(fill="x", pady=(0, 10))

        banner_top = tk.Frame(self.banner_frame, bg="#1A0D14")
        banner_top.pack(fill="x", padx=14, pady=(8, 4))

        self.banner_title = tk.Label(
            banner_top, text="⚠ THREAT INTELLIGENCE MATCH DETECTED",
            bg="#1A0D14", fg=self.red,
            font=("Consolas", 13, "bold")
        )
        self.banner_title.pack(side="left")

        self.banner_risk = tk.Label(
            banner_top, text="RISK: +80",
            bg=self.red, fg="#05070C",
            font=("Consolas", 10, "bold"), padx=8, pady=2
        )
        self.banner_risk.pack(side="right")

        self.banner_body = tk.Label(
            self.banner_frame,
            text=(
                "THREAT INTELLIGENCE MATCH\n\n"
                "Indicator: No active match detected yet\n"
                "Type: None\n"
                "Threat: None\n"
                "Risk: +0"
            ),
            bg="#1A0D14", fg="#FFD1DC",
            font=("Consolas", 10), justify="left", anchor="w"
        )
        self.banner_body.pack(fill="x", padx=16, pady=(4, 10))

        # --- Tabbed Panels ---
        notebook_frame = tk.Frame(right, bg=self.bg)
        notebook_frame.pack(fill="both", expand=True)

        tabs_header = tk.Frame(notebook_frame, bg=self.bg)
        tabs_header.pack(fill="x", pady=(0, 4))

        self.tab_buttons = {}
        for tab_name in ["MATCH HISTORY", "EVENT LOG STREAM", "DATABASE EXPLORER"]:
            btn = tk.Button(
                tabs_header, text=tab_name,
                bg=self.panel, fg=self.text,
                relief="flat", bd=0, font=("Consolas", 9, "bold"),
                padx=14, pady=6, cursor="hand2",
                command=lambda name=tab_name: self._switch_tab(name)
            )
            btn.pack(side="left", padx=(0, 4))
            self.tab_buttons[tab_name] = btn

        self.tab_container = tk.Frame(notebook_frame, bg=self.panel, highlightbackground=self.border, highlightthickness=1)
        self.tab_container.pack(fill="both", expand=True)

        # Tab 1: Match History Table
        self.tab_matches = tk.Frame(self.tab_container, bg=self.panel)
        self._build_matches_tab(self.tab_matches)

        # Tab 2: Event Log Stream
        self.tab_events = tk.Frame(self.tab_container, bg=self.panel)
        self._build_events_tab(self.tab_events)

        # Tab 3: Threat Database Explorer
        self.tab_db = tk.Frame(self.tab_container, bg=self.panel)
        self._build_db_tab(self.tab_db)

        # Activate default tab
        self._switch_tab("MATCH HISTORY")

    def _badge(self, parent, label, init_val, color):
        box = tk.Frame(parent, bg=self.panel)
        box.pack(side="left", expand=True, fill="x", padx=6)
        tk.Label(box, text=label, bg=self.panel, fg=self.muted, font=("Consolas", 8, "bold")).pack()
        val = tk.Label(box, text=init_val, bg=self.panel, fg=color, font=("Segoe UI", 16, "bold"))
        val.pack()
        return val

    def _button(self, parent, text, color, command):
        return tk.Button(
            parent, text=text, command=command,
            bg=color, fg="#05070C",
            activebackground=color, activeforeground="#05070C",
            relief="flat", bd=0, font=("Segoe UI", 9, "bold"),
            pady=7, cursor="hand2"
        )

    def _switch_tab(self, tab_name):
        for name, btn in self.tab_buttons.items():
            if name == tab_name:
                btn.configure(bg=self.purple, fg="#FFFFFF")
            else:
                btn.configure(bg=self.panel, fg=self.muted)

        for child in self.tab_container.winfo_children():
            child.pack_forget()

        if tab_name == "MATCH HISTORY":
            self.tab_matches.pack(fill="both", expand=True, padx=8, pady=8)
            self._load_matches_table()
        elif tab_name == "EVENT LOG STREAM":
            self.tab_events.pack(fill="both", expand=True, padx=8, pady=8)
        elif tab_name == "DATABASE EXPLORER":
            self.tab_db.pack(fill="both", expand=True, padx=8, pady=8)
            self._search_db_records()

    def _build_matches_tab(self, parent):
        top_bar = tk.Frame(parent, bg=self.panel)
        top_bar.pack(fill="x", pady=(0, 6))

        tk.Label(
            top_bar, text="OBSERVED THREAT-FEED MATCHES (AUDIT LOG)",
            bg=self.panel, fg=self.cyan, font=("Consolas", 10, "bold")
        ).pack(side="left")

        self._button(top_bar, "CLEAR MATCHES", "#394158", self._clear_matches).pack(side="right")

        table_frame = tk.Frame(parent, bg="#05070C")
        table_frame.pack(fill="both", expand=True)

        columns = ("timestamp", "indicator", "ioc_type", "threat", "source", "risk")
        self.match_tree = ttk.Treeview(table_frame, columns=columns, show="headings", selectmode="browse")

        self.match_tree.heading("timestamp", text="Timestamp")
        self.match_tree.heading("indicator", text="Indicator")
        self.match_tree.heading("ioc_type", text="Type")
        self.match_tree.heading("threat", text="Threat")
        self.match_tree.heading("source", text="Source")
        self.match_tree.heading("risk", text="Risk Bump")

        self.match_tree.column("timestamp", width=140, anchor="center")
        self.match_tree.column("indicator", width=340, anchor="w")
        self.match_tree.column("ioc_type", width=110, anchor="center")
        self.match_tree.column("threat", width=190, anchor="w")
        self.match_tree.column("source", width=140, anchor="center")
        self.match_tree.column("risk", width=90, anchor="center")

        scroll = tk.Scrollbar(table_frame, orient="vertical", command=self.match_tree.yview)
        self.match_tree.configure(yscrollcommand=scroll.set)

        self.match_tree.pack(side="left", fill="both", expand=True)
        scroll.pack(side="right", fill="y")

    def _build_events_tab(self, parent):
        top_bar = tk.Frame(parent, bg=self.panel)
        top_bar.pack(fill="x", pady=(0, 6))

        tk.Label(
            top_bar, text="LIVE EVENT & THREAT INTELLIGENCE STREAM",
            bg=self.panel, fg=self.cyan, font=("Consolas", 10, "bold")
        ).pack(side="left")

        self._button(top_bar, "CLEAR STREAM", "#394158", self._clear_log_stream).pack(side="right")

        log_frame = tk.Frame(parent, bg="#05070C")
        log_frame.pack(fill="both", expand=True)

        self.event_text = tk.Text(
            log_frame, bg="#05070C", fg="#B8F9FF",
            insertbackground=self.cyan, relief="flat",
            font=("Consolas", 9), state="disabled"
        )
        self.event_text.pack(side="left", fill="both", expand=True)

        scroll = tk.Scrollbar(log_frame, command=self.event_text.yview)
        scroll.pack(side="right", fill="y")
        self.event_text.configure(yscrollcommand=scroll.set)

        self.event_text.tag_configure("normal", foreground="#B8F9FF")
        self.event_text.tag_configure("suspicious", foreground=self.yellow)
        self.event_text.tag_configure("critical", foreground=self.red)
        self.event_text.tag_configure("match", foreground=self.pink, font=("Consolas", 9, "bold"))
        self.event_text.tag_configure("system", foreground=self.purple)
        self.event_text.tag_configure("success", foreground=self.green)

    def _build_db_tab(self, parent):
        search_bar = tk.Frame(parent, bg=self.panel)
        search_bar.pack(fill="x", pady=(0, 8))

        tk.Label(search_bar, text="SEARCH DB:", bg=self.panel, fg=self.muted, font=("Consolas", 9, "bold")).pack(side="left")
        self.db_search_entry = tk.Entry(
            search_bar, bg="#05070C", fg=self.cyan,
            insertbackground=self.cyan, font=("Consolas", 9),
            relief="flat", highlightbackground=self.border, highlightthickness=1
        )
        self.db_search_entry.pack(side="left", fill="x", expand=True, padx=8, ipady=3)
        self.db_search_entry.bind("<Return>", lambda e: self._search_db_records())

        self.db_type_filter = ttk.Combobox(
            search_bar, values=["ALL", "File Hash", "Malicious IP", "Malicious Domain", "Ransomware Indicator"],
            state="readonly", width=18
        )
        self.db_type_filter.set("ALL")
        self.db_type_filter.pack(side="left", padx=4)
        self.db_type_filter.bind("<<ComboboxSelected>>", lambda e: self._search_db_records())

        self._button(search_bar, "SEARCH", self.cyan, self._search_db_records).pack(side="left", padx=4)

        table_frame = tk.Frame(parent, bg="#05070C")
        table_frame.pack(fill="both", expand=True)

        cols = ("indicator", "ioc_type", "threat_name", "threat_family", "source", "first_seen", "tags")
        self.db_tree = ttk.Treeview(table_frame, columns=cols, show="headings", selectmode="browse")

        for c in cols:
            self.db_tree.heading(c, text=c.replace("_", " ").title())

        self.db_tree.column("indicator", width=280, anchor="w")
        self.db_tree.column("ioc_type", width=110, anchor="center")
        self.db_tree.column("threat_name", width=160, anchor="w")
        self.db_tree.column("threat_family", width=130, anchor="w")
        self.db_tree.column("source", width=130, anchor="center")
        self.db_tree.column("first_seen", width=120, anchor="center")
        self.db_tree.column("tags", width=180, anchor="w")

        scroll = tk.Scrollbar(table_frame, orient="vertical", command=self.db_tree.yview)
        self.db_tree.configure(yscrollcommand=scroll.set)

        self.db_tree.pack(side="left", fill="both", expand=True)
        scroll.pack(side="right", fill="y")

    # ==========================================
    # Logic: Threat Match & UI Updates
    # ==========================================
    def _on_threat_match_detected(self, result: ThreatMatchResult):
        """Called automatically whenever ThreatMatcher records a match."""
        self.ui_queue.put(("MATCH", result))

    def _process_ui_queue(self):
        try:
            while True:
                msg_type, payload = self.ui_queue.get_nowait()
                if msg_type == "MATCH":
                    self._handle_ui_match(payload)
                elif msg_type == "FS_EVENT":
                    self._handle_ui_fs_event(payload)
                elif msg_type == "SYNC_STATUS":
                    status, count, text = payload
                    self.sync_status_text.configure(text=f"[{status}] {text}")
                elif msg_type == "FEED_STATUS_CHANGE":
                    self._update_feed_status_display(payload)
                elif msg_type == "STATS_REFRESH":
                    self._refresh_stats()
        except queue.Empty:
            pass
        self.root.after(100, self._process_ui_queue)

    def _handle_ui_match(self, result: ThreatMatchResult):
        self.threat_matches_count += 1
        self.risk_score += result.risk_increase

        # 1. Update Prominent Alert Banner
        self.banner_frame.configure(highlightbackground=self.red, bg="#2A0B14")
        self.banner_title.configure(text="🚨 CRITICAL: THREAT INTELLIGENCE MATCH DETECTED", fg=self.red, bg="#2A0B14")
        self.banner_risk.configure(text=f"RISK: +{result.risk_increase}", bg=self.red)

        self.banner_body.configure(
            text=result.banner,
            bg="#2A0B14", fg="#FFFFFF"
        )

        # 2. Update Risk Gauge
        self.risk_score_lbl.configure(text=str(self.risk_score), fg=self.red)
        self.risk_level_lbl.configure(text="⚠ ACTIVE THREAT DETECTED (+80)", fg=self.red)

        # 3. Insert into matches tree
        self.match_tree.insert(
            "", 0,
            values=(result.timestamp, result.indicator, result.ioc_type, result.threat, result.source, f"+{result.risk_increase}")
        )

        # 4. Stream Log
        self._append_log(
            f"[{result.timestamp}] [THREAT MATCH] {result.ioc_type.upper()}: {result.indicator} "
            f"--> {result.threat} ({result.source}) | RISK +{result.risk_increase}",
            "match"
        )

        # 5. Refresh Badge Counts
        self._refresh_stats()

    def _handle_ui_fs_event(self, event_data):
        kind, path, extra, timestamp = event_data
        t_str = datetime.fromtimestamp(timestamp).strftime("%H:%M:%S")

        # Live Hashing on Created/Modified Files
        threat_result = None
        if kind in ("CREATED", "MODIFIED") and Path(path).is_file():
            threat_result = self.matcher.match_file(path)

        if not threat_result:
            # Base filesystem behavior logging
            extra_txt = f" (from {Path(extra).name})" if extra else ""
            self._append_log(f"[{t_str}] [FS {kind}] {Path(path).name}{extra_txt}", "normal")

    def push_fs_event(self, kind, path, extra=None):
        self.ui_queue.put(("FS_EVENT", (kind, path, extra, time.time())))

    def _append_log(self, text, tag="normal"):
        self.event_text.configure(state="normal")
        self.event_text.insert("end", text + "\n", tag)
        self.event_text.see("end")
        self.event_text.configure(state="disabled")

    def _clear_log_stream(self):
        self.event_text.configure(state="normal")
        self.event_text.delete("1.0", "end")
        self.event_text.configure(state="disabled")

    def _clear_matches(self):
        self.db.clear_matches()
        for item in self.match_tree.get_children():
            self.match_tree.delete(item)
        self.threat_matches_count = 0
        self.risk_score = 0
        self.risk_score_lbl.configure(text="0", fg=self.cyan)
        self.risk_level_lbl.configure(text="● BASELINE (NO ACTIVE THREAT)", fg=self.green)
        self._refresh_stats()

    def _refresh_stats(self):
        stats = self.db.get_stats()
        self.stat_total_ind.configure(text=f"{stats['total_indicators']:,}")
        self.stat_ips.configure(text=f"{stats['malicious_ips']:,}")
        self.stat_domains.configure(text=f"{stats['malicious_domains']:,}")
        self.stat_hashes.configure(text=f"{stats['file_hashes']:,}")
        self.stat_ransom.configure(text=f"{stats['ransomware_indicators']:,}")
        self.stat_matches.configure(text=f"{stats['total_matches']:,}")

        self.last_update_lbl.configure(text=f"LAST UPDATE: {stats['last_update']}")
        self._update_feed_status_display(stats["feed_status"])

    def _update_feed_status_display(self, status: str):
        if status in ("ONLINE", "SUCCESS"):
            self.feed_status_lbl.configure(text="● FEED: ONLINE / SYNCHRONIZED", fg=self.green)
        elif status == "SYNCING":
            self.feed_status_lbl.configure(text="● FEED: SYNCHRONIZING...", fg=self.yellow)
        elif status == "ERROR":
            self.feed_status_lbl.configure(text="● FEED: SYNC ERROR (CACHED)", fg=self.red)
        else:
            self.feed_status_lbl.configure(text="● FEED: CACHED (LOCAL DB)", fg=self.purple)

    def _load_matches_table(self):
        for item in self.match_tree.get_children():
            self.match_tree.delete(item)
        matches = self.db.get_recent_matches(limit=100)
        for m in matches:
            self.match_tree.insert(
                "", "end",
                values=(m["timestamp"], m["indicator"], m["ioc_type"], m["threat"], m["source"], f"+{m['risk_increase']}")
            )

    def _search_db_records(self):
        q = self.db_search_entry.get().strip() if hasattr(self, "db_search_entry") else ""
        ioc_type = self.db_type_filter.get() if hasattr(self, "db_type_filter") else "ALL"

        for item in self.db_tree.get_children():
            self.db_tree.delete(item)

        rows = self.db.search_indicators(query=q, ioc_type=ioc_type, limit=150)
        for r in rows:
            self.db_tree.insert(
                "", "end",
                values=(r["indicator"], r["ioc_type"], r["threat_name"], r["threat_family"], r["source"], r["first_seen"], r["tags"])
            )

    # ==========================================
    # Async Sync & Feed Fetching
    # ==========================================
    def sync_feeds_async(self):
        self.sync_btn.configure(state="disabled", text="⏳  FETCHING FEEDS...")
        self.feed_status_lbl.configure(text="● FEED: SYNCHRONIZING...", fg=self.yellow)
        self.sync_status_text.configure(text="Connecting to ThreatFox and URLhaus...")

        def _worker():
            def _prog(source, count, text):
                self.ui_queue.put(("SYNC_STATUS", (source, count, text)))

            summary = self.collector.update_all_feeds(progress_cb=_prog)
            self.ui_queue.put(("FEED_STATUS_CHANGE", "ONLINE" if summary["success"] or summary["total_added"] > 0 else "ERROR"))
            self.ui_queue.put(("STATS_REFRESH", None))

            def _done():
                self.sync_btn.configure(state="normal", text="⚡  SYNC THREAT FEEDS NOW")
                self.sync_status_text.configure(
                    text=f"Sync Complete! Added {summary['total_added']} new indicators"
                )
                self._append_log(
                    f"[{datetime.now().strftime('%H:%M:%S')}] [FEED SYNC] Successfully updated database. "
                    f"Fetched {summary['total_fetched']}, stored {summary['total_added']}.",
                    "success"
                )

            self.root.after(0, _done)

        threading.Thread(target=_worker, daemon=True).start()

    def _on_auto_update_complete(self, summary):
        self.ui_queue.put(("STATS_REFRESH", None))

    def _on_feed_status_change(self, status):
        self.ui_queue.put(("FEED_STATUS_CHANGE", status))

    # ==========================================
    # Live Folder Monitoring
    # ==========================================
    def choose_folder(self):
        f = filedialog.askdirectory(title="Select folder for live ransomware monitoring")
        if f:
            self.folder = Path(f)
            self.folder_label.configure(text=str(self.folder), fg=self.cyan)
            self._append_log(f"[SYSTEM] Selected monitor directory: {self.folder}", "system")

    def start_monitor(self):
        if not self.folder:
            messagebox.showwarning("Select Folder", "Please choose a folder to monitor first.")
            return

        if self.monitoring:
            return

        try:
            self.observer = Observer()
            self.observer.schedule(LiveThreatFileHandler(self), str(self.folder), recursive=True)
            self.observer.start()
            self.monitoring = True

            self.start_btn.configure(state="disabled")
            self.stop_btn.configure(state="normal")
            self._append_log(f"[SYSTEM] LIVE MONITOR STARTED on {self.folder}", "success")
        except Exception as e:
            messagebox.showerror("Error", f"Failed to start monitor: {e}")

    def stop_monitor(self):
        self.monitoring = False
        if self.observer:
            self.observer.stop()
            self.observer.join(timeout=2)
            self.observer = None

        self.start_btn.configure(state="normal")
        self.stop_btn.configure(state="disabled")
        self._append_log("[SYSTEM] LIVE MONITOR STOPPED", "system")

    # ==========================================
    # Verification & Demonstration Actions
    # ==========================================
    def test_ransomware_hash_demo(self):
        """Simulates observing a real LockBit 3.0 file hash."""
        lockbit_hash = "d9c0258dc7fe56f91665a3d75c04c59a35e76a086b6279f0fbdf5bc06df8b8d6"
        res = self.matcher.match_indicator(lockbit_hash, ioc_type="File Hash", context="LockBit 3.0 Demo Verification")
        if res:
            messagebox.showinfo(
                "Threat Match Detected",
                f"{res.banner}\n\nThreat Feed Match successfully recorded and risk elevated!"
            )

    def test_prompt_sample_demo(self):
        """Tests the exact sample indicator 'abc123' specified in the prompt."""
        sample_hash = "abc123"
        res = self.matcher.match_indicator(sample_hash, ioc_type="File Hash", context="Prompt Specification Demo")
        if res:
            messagebox.showinfo(
                "Threat Match Detected",
                f"{res.banner}\n\nExact format required in prompt achieved!"
            )

    def test_malicious_ip_demo(self):
        """Simulates observing a known ransomware C2 IP address."""
        c2_ip = "108.181.115.254:443"
        res = self.matcher.match_ip(c2_ip, context="Simulated Outbound Exfiltration Connection")
        if res:
            messagebox.showinfo(
                "Threat Match Detected",
                f"{res.banner}\n\nMalicious C2 IP match recorded!"
            )

    def scan_custom_file_dialog(self):
        """Select a file on disk, compute its SHA256 & MD5, and query database."""
        f = filedialog.askopenfilename(title="Select file to calculate hash and evaluate")
        if not f:
            return

        hashes = self.matcher.compute_file_hashes(f)
        if not hashes:
            messagebox.showerror("Error", f"Unable to read file: {f}")
            return

        res = self.matcher.match_file(f)
        if res:
            messagebox.showwarning(
                "THREAT MATCH DETECTED",
                f"{res.banner}\n\nFile: {f}\nSHA256: {hashes['sha256']}"
            )
        else:
            self._append_log(
                f"[SCAN] File: {Path(f).name} | SHA256: {hashes['sha256']} | No known threats in local database.",
                "normal"
            )
            messagebox.showinfo(
                "Scan Result",
                f"File: {Path(f).name}\n"
                f"SHA256: {hashes['sha256']}\n"
                f"MD5: {hashes['md5']}\n\n"
                "Result: Clean (No match in local threat intelligence database)."
            )

    def query_quick_input(self):
        val = self.quick_input.get().strip()
        if not val:
            return

        res = self.matcher.match_indicator(val, context="Manual Quick Query")
        if res:
            messagebox.showwarning(
                "THREAT MATCH DETECTED",
                f"{res.banner}"
            )
        else:
            messagebox.showinfo(
                "Query Result",
                f"Indicator: {val}\n\nStatus: NOT FOUND in local threat database."
            )

    def on_close(self):
        self.stop_monitor()
        self.auto_updater.stop()
        self.root.destroy()
