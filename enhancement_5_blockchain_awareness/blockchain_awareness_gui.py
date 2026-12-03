"""
Tkinter + ttkbootstrap Neon Cyberpunk GUI components for Blockchain Logging & User Awareness.
"""

from __future__ import annotations

import json
import logging
import time
import tkinter as tk
from tkinter import filedialog, messagebox, ttk
from typing import Any, Dict, List, Optional

try:
    import ttkbootstrap as tb
except ImportError:
    tb = None

from .awareness_content import INCIDENT_STEPS, SAFETY_TIPS
from .awareness_engine import AwarenessEngine
from .blockchain_ledger import BlockchainLedger, get_default_ledger
from .event_bus import EventBus, get_bus
from .security_event import EventType, SecurityEvent, Severity

logger = logging.getLogger(__name__)

# Neon Cyberpunk Color Palette
BG_DARK = "#080A12"
PANEL_BG = "#101321"
PANEL2_BG = "#15192A"
CYAN = "#00F0FF"
PURPLE = "#A855F7"
PINK = "#FF3CAC"
TEXT_COLOR = "#F4F7FF"
MUTED_TEXT = "#8992A8"
GREEN = "#35F0B0"
YELLOW = "#FFD166"
RED = "#FF3864"
BORDER = "#29304A"

FONT_LOG = ("Consolas", 10)
FONT_CODE = ("Consolas", 9)
FONT_BTN = ("Segoe UI", 10, "bold")
FONT_TITLE = ("Segoe UI", 16, "bold")
FONT_SUBTITLE = ("Segoe UI", 12, "bold")
FONT_BIG_NUM = ("Segoe UI", 24, "bold")


class IntegrityBadge(tk.Frame):
    """Small header badge widget displaying live blockchain integrity status."""

    def __init__(self, parent: tk.Widget, ledger: Optional[BlockchainLedger] = None, refresh_ms: int = 2000):
        super().__init__(parent, bg=PANEL_BG, highlightbackground=BORDER, highlightthickness=1, padx=8, pady=4)
        self.ledger = ledger if ledger is not None else get_default_ledger()
        self.refresh_ms = refresh_ms
        self._after_id: Optional[str] = None

        self.label = tk.Label(self, text="⛓ CHAIN LOADING...", font=("Segoe UI", 9, "bold"), fg=MUTED_TEXT, bg=PANEL_BG)
        self.label.pack(side="left")
        self.update_status()

    def update_status(self) -> None:
        try:
            st = self.ledger.stats()
            is_ok = (st["status"] == "VERIFIED")
            count = st["blocks"]
            if is_ok:
                self.label.config(text=f"⛓ CHAIN ✓ VERIFIED · {count} BLOCKS", fg=GREEN)
            else:
                self.label.config(text=f"⛓ CHAIN ✗ TAMPERED · {count} BLOCKS", fg=RED)
        except Exception:
            self.label.config(text="⛓ CHAIN ERROR", fg=RED)

        self._after_id = self.after(self.refresh_ms, self.update_status)

    def stop(self) -> None:
        if self._after_id:
            self.after_cancel(self._after_id)
            self._after_id = None


class IncidentPopup(tk.Toplevel):
    """Non-modal alert recommendation popup window throttled to max 1 per 60s."""

    _last_popup_time: float = 0.0
    _auto_popup_enabled: bool = True

    def __init__(self, parent: tk.Widget, event: SecurityEvent, recommendation_text: str):
        now = time.time()
        if not IncidentPopup._auto_popup_enabled or (now - IncidentPopup._last_popup_time) < 60.0:
            return

        IncidentPopup._last_popup_time = now
        super().__init__(parent, bg=BG_DARK)
        self.title(f"EWS ACTION REQUIRED - {event.display_name()}")
        self.geometry("520x420")
        self.attributes("-topmost", True)

        # Header
        hdr = tk.Frame(self, bg=RED if event.severity >= Severity.HIGH else PURPLE, pady=10)
        hdr.pack(fill="x")
        tk.Label(
            hdr,
            text="🚨 CRITICAL RECOMMENDED ACTION",
            font=FONT_TITLE,
            fg="#FFFFFF",
            bg=hdr["bg"],
        ).pack()

        # Content
        body = tk.Frame(self, bg=PANEL_BG, padx=16, pady=16)
        body.pack(fill="both", expand=True, padx=10, pady=10)

        txt = tk.Text(body, bg=PANEL2_BG, fg=TEXT_COLOR, font=FONT_LOG, wrap="word", relief="flat", padx=10, pady=10)
        txt.insert("1.0", recommendation_text)
        txt.config(state="disabled")
        txt.pack(fill="both", expand=True)

        # Controls
        ctrl = tk.Frame(self, bg=BG_DARK, pady=8, padx=16)
        ctrl.pack(fill="x")

        chk_var = tk.BooleanVar(value=not IncidentPopup._auto_popup_enabled)

        def toggle_auto():
            IncidentPopup._auto_popup_enabled = not chk_var.get()

        chk = tk.Checkbutton(
            ctrl, text="Don't auto-popup alerts", variable=chk_var, command=toggle_auto,
            bg=BG_DARK, fg=MUTED_TEXT, selectcolor=PANEL_BG, activebackground=BG_DARK, activeforeground=TEXT_COLOR
        )
        chk.pack(side="left")

        btn = tk.Button(
            ctrl, text="ACKNOWLEDGE", command=self.destroy, font=FONT_BTN,
            bg=PURPLE, fg="#FFFFFF", activebackground=CYAN, activeforeground=BG_DARK, relief="flat", padx=16
        )
        btn.pack(side="right")


class BlockchainAwarenessPanel(tk.Frame):
    """Embeddable desktop GUI panel for Blockchain Ledger & User Awareness."""

    def __init__(
        self,
        parent: tk.Widget,
        bus: Optional[EventBus] = None,
        ledger: Optional[BlockchainLedger] = None,
        awareness: Optional[AwarenessEngine] = None,
    ):
        super().__init__(parent, bg=BG_DARK)
        self.bus = bus if bus is not None else get_bus()
        self.ledger = ledger if ledger is not None else get_default_ledger()
        self.awareness = awareness if awareness is not None else AwarenessEngine()

        self._queue = self.bus.create_queue()
        self._running = True
        self._after_id: Optional[str] = None

        # Custom Tab Setup
        self._active_tab = "BLOCKCHAIN"
        self._setup_ui()
        self._configure_treeview_styles()

    def _setup_ui(self) -> None:
        # Top Navigation Bar
        self.nav_frame = tk.Frame(self, bg=PANEL_BG, highlightbackground=BORDER, highlightthickness=1)
        self.nav_frame.pack(fill="x", padx=4, pady=4)

        self.tab_buttons: Dict[str, tk.Button] = {}
        tabs = [
            ("BLOCKCHAIN", "⛓ BLOCKCHAIN LEDGER"),
            ("RECOMMENDED", "🛡 RECOMMENDED ACTIONS"),
            ("LIBRARY", "📚 AWARENESS LIBRARY"),
            ("CHECKLIST", "☑ SECURITY CHECKLIST"),
            ("QUIZ", "🎯 DEFENDER QUIZ"),
        ]

        for tab_id, tab_label in tabs:
            btn = tk.Button(
                self.nav_frame,
                text=tab_label,
                font=FONT_BTN,
                relief="flat",
                bd=0,
                padx=14,
                pady=8,
                command=lambda tid=tab_id: self._switch_tab(tid),
            )
            btn.pack(side="left", padx=2, pady=2)
            self.tab_buttons[tab_id] = btn

        # Container for Tab Views
        self.container = tk.Frame(self, bg=BG_DARK)
        self.container.pack(fill="both", expand=True, padx=4, pady=4)

        self.tab_views: Dict[str, tk.Frame] = {
            "BLOCKCHAIN": self._create_blockchain_view(),
            "RECOMMENDED": self._create_recommended_view(),
            "LIBRARY": self._create_library_view(),
            "CHECKLIST": self._create_checklist_view(),
            "QUIZ": self._create_quiz_view(),
        }

        self._switch_tab("BLOCKCHAIN")

    def _switch_tab(self, tab_id: str) -> None:
        self._active_tab = tab_id
        for tid, btn in self.tab_buttons.items():
            if tid == tab_id:
                btn.config(bg=PURPLE, fg="#FFFFFF", activebackground=PURPLE, activeforeground="#FFFFFF")
            else:
                btn.config(bg=PANEL_BG, fg=MUTED_TEXT, activebackground=PANEL2_BG, activeforeground=TEXT_COLOR)

        for tid, view in self.tab_views.items():
            if tid == tab_id:
                view.pack(fill="both", expand=True)
                self._refresh_tab_content(tid)
            else:
                view.pack_forget()

    def _configure_treeview_styles(self) -> None:
        style = ttk.Style()
        style.theme_use("clam")
        style.configure(
            "Dark.Treeview",
            background=PANEL2_BG,
            foreground=TEXT_COLOR,
            fieldbackground=PANEL2_BG,
            bordercolor=BORDER,
            rowheight=24,
            font=FONT_CODE,
        )
        style.configure(
            "Dark.Treeview.Heading",
            background=PANEL_BG,
            foreground=CYAN,
            font=("Segoe UI", 9, "bold"),
            bordercolor=BORDER,
        )
        style.map("Dark.Treeview", background=[("selected", PURPLE)], foreground=[("selected", "#FFFFFF")])

    # --- 1. BLOCKCHAIN VIEW ---

    def _create_blockchain_view(self) -> tk.Frame:
        view = tk.Frame(self.container, bg=BG_DARK)

        # Integrity Summary Banner Card
        self.card_frame = tk.Frame(view, bg=PANEL_BG, highlightbackground=BORDER, highlightthickness=1, padx=16, pady=12)
        self.card_frame.pack(fill="x", pady=(0, 6))

        self.lbl_card_title = tk.Label(self.card_frame, text="BLOCKCHAIN INTEGRITY", font=("Segoe UI", 10, "bold"), fg=MUTED_TEXT, bg=PANEL_BG)
        self.lbl_card_title.pack(anchor="w")

        self.lbl_card_status = tk.Label(self.card_frame, text="✓ VERIFIED", font=FONT_BIG_NUM, fg=GREEN, bg=PANEL_BG)
        self.lbl_card_status.pack(anchor="w", pady=2)

        self.lbl_card_details = tk.Label(self.card_frame, text="Blocks: 0 | Last Event: None", font=FONT_LOG, fg=TEXT_COLOR, bg=PANEL_BG)
        self.lbl_card_details.pack(anchor="w")

        # Split Pane: Treeview Left, Details Right
        paned = tk.PanedWindow(view, orient="horizontal", bg=BORDER, bd=0, sashwidth=4)
        paned.pack(fill="both", expand=True)

        left_frame = tk.Frame(paned, bg=PANEL_BG)
        paned.add(left_frame, minsize=420)

        columns = ("index", "time", "event", "severity", "source", "hash")
        self.tree = ttk.Treeview(left_frame, columns=columns, show="headings", style="Dark.Treeview")
        self.tree.heading("index", text="#")
        self.tree.heading("time", text="Time")
        self.tree.heading("event", text="Event")
        self.tree.heading("severity", text="Severity")
        self.tree.heading("source", text="Source")
        self.tree.heading("hash", text="Hash")

        self.tree.column("index", width=40, anchor="center")
        self.tree.column("time", width=130)
        self.tree.column("event", width=140)
        self.tree.column("severity", width=80, anchor="center")
        self.tree.column("source", width=90)
        self.tree.column("hash", width=100)

        sb = ttk.Scrollbar(left_frame, orient="vertical", command=self.tree.yview)
        self.tree.configure(yscrollcommand=sb.set)
        self.tree.pack(side="left", fill="both", expand=True)
        sb.pack(side="right", fill="y")

        self.tree.bind("<<TreeviewSelect>>", self._on_block_selected)

        right_frame = tk.Frame(paned, bg=PANEL_BG, padx=8, pady=8)
        paned.add(right_frame, minsize=280)

        tk.Label(right_frame, text="BLOCK RAW PAYLOAD (JSON)", font=("Segoe UI", 10, "bold"), fg=CYAN, bg=PANEL_BG).pack(anchor="w")
        self.txt_block_detail = tk.Text(right_frame, bg=PANEL2_BG, fg=TEXT_COLOR, font=FONT_CODE, wrap="word", relief="flat")
        self.txt_block_detail.pack(fill="both", expand=True, pady=(4, 0))

        # Bottom Toolbar
        bar = tk.Frame(view, bg=BG_DARK, pady=6)
        bar.pack(fill="x")

        tk.Button(bar, text="VERIFY NOW", command=self._on_verify_click, font=FONT_BTN, bg=PURPLE, fg="#FFFFFF", relief="flat", padx=12).pack(side="left", padx=2)
        tk.Button(bar, text="EXPORT JSON", command=lambda: self._export_ledger("json"), font=FONT_BTN, bg=PANEL_BG, fg=CYAN, relief="flat", padx=10).pack(side="left", padx=2)
        tk.Button(bar, text="EXPORT CSV", command=lambda: self._export_ledger("csv"), font=FONT_BTN, bg=PANEL_BG, fg=CYAN, relief="flat", padx=10).pack(side="left", padx=2)
        tk.Button(bar, text="SIMULATE TAMPER (DEMO)", command=self._on_tamper_click, font=FONT_BTN, bg=RED, fg="#FFFFFF", relief="flat", padx=10).pack(side="right", padx=2)
        tk.Button(bar, text="RELOAD FROM DISK", command=self._on_reload_click, font=FONT_BTN, bg=PANEL_BG, fg=GREEN, relief="flat", padx=10).pack(side="right", padx=2)

        return view

    def _refresh_blockchain_tab(self) -> None:
        fmt = self.ledger.format_status()
        st = self.ledger.stats()

        if st["status"] == "VERIFIED":
            self.lbl_card_status.config(text="✓ VERIFIED", fg=GREEN)
            self.lbl_card_details.config(text=f"Blocks: {st['blocks']} | Last Event: {st['last_event_name']}")
        else:
            self.lbl_card_status.config(text="✗ TAMPERED", fg=RED)
            res = self.ledger.verify()
            bad_str = f"Block #{res.first_bad_index}" if res.first_bad_index is not None else "Unknown"
            self.lbl_card_details.config(text=f"Blocks: {st['blocks']} | Invalid: {bad_str} ({res.reason})")

        # Reload Treeview
        for item in self.tree.get_children():
            self.tree.delete(item)

        blocks = self.ledger.get_blocks(limit=300)
        for b in reversed(blocks):
            short_hash = b.hash[:10] + "..." if len(b.hash) > 10 else b.hash
            tag = b.severity.lower()
            self.tree.insert("", "end", iid=str(b.index), values=(b.index, b.iso_time, b.event_type, b.severity, b.source, short_hash), tags=(tag,))

        self.tree.tag_configure("critical", foreground=RED)
        self.tree.tag_configure("high", foreground=PINK)
        self.tree.tag_configure("medium", foreground=YELLOW)
        self.tree.tag_configure("low", foreground=TEXT_COLOR)
        self.tree.tag_configure("info", foreground=CYAN)

    def _on_block_selected(self, _event: tk.Event) -> None:
        sel = self.tree.selection()
        if not sel:
            return
        idx = int(sel[0])
        blocks = [b for b in self.ledger.blocks if b.index == idx]
        if blocks:
            blk = blocks[0]
            self.txt_block_detail.delete("1.0", "end")
            self.txt_block_detail.insert("1.0", json.dumps(blk.to_dict(), indent=2))

    def _on_verify_click(self) -> None:
        res = self.ledger.verify()
        if res.ok:
            messagebox.showinfo("Blockchain Integrity Verification", f"✓ INTEGRITY OK\nChecked {res.checked} blocks successfully.")
        else:
            messagebox.showerror("Blockchain Tamper Alert", f"✗ TAMPER DETECTED!\nFirst invalid block: #{res.first_bad_index}\nReason: {res.reason}")
        self._refresh_blockchain_tab()

    def _on_tamper_click(self) -> None:
        if len(self.ledger) <= 1:
            messagebox.showwarning("Tamper Simulation", "Need at least 1 non-genesis block to tamper.")
            return
        target_idx = len(self.ledger) - 1
        self.ledger.simulate_tamper(target_idx)
        messagebox.showwarning("Demo Tamper Applied", f"Simulated tamper on block #{target_idx} (in-memory details altered).")
        self._refresh_blockchain_tab()

    def _on_reload_click(self) -> None:
        self.ledger.reload_from_disk()
        messagebox.showinfo("Ledger Reloaded", "Reloaded ledger state clean from disk.")
        self._refresh_blockchain_tab()

    def _export_ledger(self, fmt: str) -> None:
        ext = ".json" if fmt == "json" else ".csv"
        path = filedialog.asksaveasfilename(defaultextension=ext, filetypes=[(fmt.upper(), f"*{ext}")])
        if path:
            if fmt == "json":
                self.ledger.export_json(path)
            else:
                self.ledger.export_csv(path)
            messagebox.showinfo("Export Complete", f"Ledger exported to {path}")

    # --- 2. RECOMMENDED ACTIONS VIEW ---

    def _create_recommended_view(self) -> tk.Frame:
        view = tk.Frame(self.container, bg=BG_DARK)

        hdr = tk.Frame(view, bg=PANEL_BG, padx=12, pady=10, highlightbackground=BORDER, highlightthickness=1)
        hdr.pack(fill="x", pady=(0, 6))
        tk.Label(hdr, text="🛡 RECOMMENDED ACTION GUIDANCE", font=FONT_TITLE, fg=CYAN, bg=PANEL_BG).pack(anchor="w")

        paned = tk.PanedWindow(view, orient="horizontal", bg=BORDER, bd=0, sashwidth=4)
        paned.pack(fill="both", expand=True)

        left_frame = tk.Frame(paned, bg=PANEL_BG, padx=10, pady=10)
        paned.add(left_frame, minsize=400)

        tk.Label(left_frame, text="ACTIVE EVENT RECOMMENDATION", font=FONT_SUBTITLE, fg=PURPLE, bg=PANEL_BG).pack(anchor="w")

        self.txt_recommendation = tk.Text(left_frame, bg=PANEL2_BG, fg=TEXT_COLOR, font=FONT_LOG, wrap="word", relief="flat", padx=10, pady=10)
        self.txt_recommendation.pack(fill="both", expand=True, pady=6)

        btn_ack = tk.Button(left_frame, text="ACKNOWLEDGE ALERT", command=self._on_ack_click, font=FONT_BTN, bg=PURPLE, fg="#FFFFFF", relief="flat", pady=6)
        btn_ack.pack(fill="x")

        right_frame = tk.Frame(paned, bg=PANEL_BG, padx=10, pady=10)
        paned.add(right_frame, minsize=260)

        tk.Label(right_frame, text="RECENT ALERT HISTORY", font=FONT_SUBTITLE, fg=CYAN, bg=PANEL_BG).pack(anchor="w")
        self.lst_alert_history = tk.Listbox(right_frame, bg=PANEL2_BG, fg=TEXT_COLOR, font=FONT_CODE, selectbackground=PURPLE, relief="flat")
        self.lst_alert_history.pack(fill="both", expand=True, pady=6)
        self.lst_alert_history.bind("<<ListboxSelect>>", self._on_history_selected)

        return view

    def _refresh_recommended_tab(self) -> None:
        blocks = self.ledger.get_blocks(limit=50)
        alert_blocks = [b for b in blocks if b.event_type != "GENESIS"]

        self.lst_alert_history.delete(0, "end")
        for b in reversed(alert_blocks):
            self.lst_alert_history.insert("end", f"#{b.index} [{b.severity}] {b.event_type}")

        if alert_blocks:
            latest_blk = alert_blocks[-1]
            ev = SecurityEvent(
                event_type=latest_blk.event_type,
                title=latest_blk.event_type,
                severity=Severity[latest_blk.severity] if latest_blk.severity in Severity.__members__ else Severity.INFO,
                source=latest_blk.source,
                details=latest_blk.details,
            )
            rec_text = self.awareness.format_recommendation(ev)
            self.txt_recommendation.delete("1.0", "end")
            self.txt_recommendation.insert("1.0", rec_text)
        else:
            self.txt_recommendation.delete("1.0", "end")
            self.txt_recommendation.insert("1.0", "NO ACTIVE SECURITY ALERTS\n\nSystem operating normally. All clear.")

    def _on_history_selected(self, _event: tk.Event) -> None:
        sel = self.lst_alert_history.curselection()
        if not sel:
            return
        idx_str = self.lst_alert_history.get(sel[0])
        blk_idx = int(idx_str.split()[0].replace("#", ""))
        blocks = [b for b in self.ledger.blocks if b.index == blk_idx]
        if blocks:
            blk = blocks[0]
            ev = SecurityEvent(
                event_type=blk.event_type,
                title=blk.event_type,
                severity=Severity[blk.severity] if blk.severity in Severity.__members__ else Severity.INFO,
                source=blk.source,
                details=blk.details,
            )
            rec_text = self.awareness.format_recommendation(ev)
            self.txt_recommendation.delete("1.0", "end")
            self.txt_recommendation.insert("1.0", rec_text)

    def _on_ack_click(self) -> None:
        messagebox.showinfo("Alert Acknowledged", "Alert acknowledged locally.")

    # --- 3. AWARENESS LIBRARY VIEW ---

    def _create_library_view(self) -> tk.Frame:
        view = tk.Frame(self.container, bg=BG_DARK)

        paned = tk.PanedWindow(view, orient="horizontal", bg=BORDER, bd=0, sashwidth=4)
        paned.pack(fill="both", expand=True)

        left_frame = tk.Frame(paned, bg=PANEL_BG, padx=8, pady=8)
        paned.add(left_frame, minsize=200)

        tk.Label(left_frame, text="SECURITY TOPICS", font=FONT_SUBTITLE, fg=CYAN, bg=PANEL_BG).pack(anchor="w")
        self.lst_library_topics = tk.Listbox(left_frame, bg=PANEL2_BG, fg=TEXT_COLOR, font=("Segoe UI", 10), selectbackground=PURPLE, relief="flat")
        self.lst_library_topics.pack(fill="both", expand=True, pady=6)

        for key, info in SAFETY_TIPS.items():
            self.lst_library_topics.insert("end", info["title"])
        self.lst_library_topics.insert("end", "Incident Response Protocol")

        self.lst_library_topics.bind("<<ListboxSelect>>", self._on_topic_selected)

        right_frame = tk.Frame(paned, bg=PANEL_BG, padx=12, pady=12)
        paned.add(right_frame, minsize=480)

        self.lbl_lib_title = tk.Label(right_frame, text="Select a topic", font=FONT_TITLE, fg=PURPLE, bg=PANEL_BG)
        self.lbl_lib_title.pack(anchor="w")

        self.txt_lib_body = tk.Text(right_frame, bg=PANEL2_BG, fg=TEXT_COLOR, font=FONT_LOG, wrap="word", relief="flat", padx=10, pady=10)
        self.txt_lib_body.pack(fill="both", expand=True, pady=6)

        return view

    def _on_topic_selected(self, _event: tk.Event) -> None:
        sel = self.lst_library_topics.curselection()
        if not sel:
            return
        idx = sel[0]
        keys = list(SAFETY_TIPS.keys())
        if idx < len(keys):
            info = SAFETY_TIPS[keys[idx]]
            self.lbl_lib_title.config(text=info["title"])
            self.txt_lib_body.delete("1.0", "end")
            self.txt_lib_body.insert("1.0", info["content"])
        else:
            self.lbl_lib_title.config(text="Incident Response Protocol")
            content_lines = ["INCIDENT RESPONSE PHASES & ACTION GUIDELINES\n"]
            for step in INCIDENT_STEPS:
                content_lines.append(f"• {step['phase']}\n  {step['action']}\n")
            self.txt_lib_body.delete("1.0", "end")
            self.txt_lib_body.insert("1.0", "\n".join(content_lines))

    # --- 4. SECURITY CHECKLIST VIEW ---

    def _create_checklist_view(self) -> tk.Frame:
        view = tk.Frame(self.container, bg=BG_DARK)

        hdr = tk.Frame(view, bg=PANEL_BG, padx=12, pady=10, highlightbackground=BORDER, highlightthickness=1)
        hdr.pack(fill="x", pady=(0, 6))

        tk.Label(hdr, text="☑ CYBER HYGIENE & DEFENSE CHECKLIST", font=FONT_TITLE, fg=CYAN, bg=PANEL_BG).pack(anchor="w")
        self.lbl_checklist_progress = tk.Label(hdr, text="0 / 0 Completed (0%)", font=FONT_SUBTITLE, fg=YELLOW, bg=PANEL_BG)
        self.lbl_checklist_progress.pack(anchor="w", pady=(2, 0))

        # Scrollable Frame for Checkboxes
        canvas = tk.Canvas(view, bg=PANEL_BG, highlightthickness=0)
        sb = ttk.Scrollbar(view, orient="vertical", command=canvas.yview)
        self.chk_scroll_frame = tk.Frame(canvas, bg=PANEL_BG)

        self.chk_scroll_frame.bind("<Configure>", lambda e: canvas.configure(scrollregion=canvas.bbox("all")))
        canvas.create_window((0, 0), window=self.chk_scroll_frame, anchor="nw")
        canvas.configure(yscrollcommand=sb.set)

        canvas.pack(side="left", fill="both", expand=True)
        sb.pack(side="right", fill="y")

        return view

    def _refresh_checklist_tab(self) -> None:
        for w in self.chk_scroll_frame.winfo_children():
            w.destroy()

        items = self.awareness.get_checklist()
        done, total = self.awareness.progress()
        pct = (done / total * 100.0) if total > 0 else 0.0
        self.lbl_checklist_progress.config(text=f"{done} / {total} Completed ({pct:.0f}%)")

        current_cat = ""
        for item in items:
            if item["category"] != current_cat:
                current_cat = item["category"]
                cat_lbl = tk.Label(
                    self.chk_scroll_frame,
                    text=f"─── {current_cat.upper()} ───",
                    font=("Segoe UI", 11, "bold"),
                    fg=PURPLE,
                    bg=PANEL_BG,
                    pady=8,
                )
                cat_lbl.pack(anchor="w", padx=10)

            var = tk.BooleanVar(value=item["checked"])

            def make_cmd(item_id=item["id"]):
                def _cmd():
                    self.awareness.toggle(item_id)
                    self._refresh_checklist_tab()
                return _cmd

            chk = tk.Checkbutton(
                self.chk_scroll_frame,
                text=f"{item['title']} - {item['desc']}",
                variable=var,
                command=make_cmd(),
                font=("Segoe UI", 10),
                fg=TEXT_COLOR if not item["checked"] else GREEN,
                bg=PANEL_BG,
                selectcolor=PANEL2_BG,
                activebackground=PANEL_BG,
                activeforeground=CYAN,
                anchor="w",
            )
            chk.pack(fill="x", padx=20, pady=2)

    # --- 5. QUIZ VIEW ---

    def _create_quiz_view(self) -> tk.Frame:
        view = tk.Frame(self.container, bg=BG_DARK)

        hdr = tk.Frame(view, bg=PANEL_BG, padx=12, pady=10, highlightbackground=BORDER, highlightthickness=1)
        hdr.pack(fill="x", pady=(0, 6))

        tk.Label(hdr, text="🎯 RANSOMWARE DEFENDER QUIZ", font=FONT_TITLE, fg=CYAN, bg=PANEL_BG).pack(anchor="w")
        self.lbl_quiz_status = tk.Label(hdr, text="Test your security awareness skills", font=FONT_SUBTITLE, fg=MUTED_TEXT, bg=PANEL_BG)
        self.lbl_quiz_status.pack(anchor="w")

        self.quiz_body = tk.Frame(view, bg=PANEL_BG, padx=16, pady=16)
        self.quiz_body.pack(fill="both", expand=True)

        return view

    def _refresh_quiz_tab(self) -> None:
        self._show_quiz_start_screen()

    def _show_quiz_start_screen(self) -> None:
        for w in self.quiz_body.winfo_children():
            w.destroy()

        best = self.awareness.best_quiz_score
        tk.Label(self.quiz_body, text="Ready to evaluate your ransomware awareness?", font=FONT_TITLE, fg=TEXT_COLOR, bg=PANEL_BG).pack(pady=10)
        tk.Label(self.quiz_body, text=f"Best Historical Score: {best:.1f}%", font=FONT_SUBTITLE, fg=YELLOW, bg=PANEL_BG).pack(pady=5)

        btn_start = tk.Button(
            self.quiz_body,
            text="START 5-QUESTION QUIZ",
            command=self._start_quiz_session,
            font=FONT_BTN,
            bg=PURPLE,
            fg="#FFFFFF",
            relief="flat",
            padx=20,
            pady=10,
        )
        btn_start.pack(pady=20)

    def _start_quiz_session(self) -> None:
        self.awareness.start_quiz(n=5)
        self._render_current_question()

    def _render_current_question(self) -> None:
        for w in self.quiz_body.winfo_children():
            w.destroy()

        q = self.awareness.current_question()
        if not q:
            self._render_quiz_results()
            return

        self.lbl_quiz_status.config(text=f"Question {q['number']} of {q['total']}")

        tk.Label(self.quiz_body, text=q["question"], font=FONT_SUBTITLE, fg=CYAN, bg=PANEL_BG, wrap="word").pack(anchor="w", pady=(0, 12))

        self.quiz_opt_var = tk.IntVar(value=-1)
        for idx, opt_text in enumerate(q["options"]):
            rb = tk.Radiobutton(
                self.quiz_body,
                text=opt_text,
                variable=self.quiz_opt_var,
                value=idx,
                font=("Segoe UI", 10),
                fg=TEXT_COLOR,
                bg=PANEL_BG,
                selectcolor=PANEL2_BG,
                activebackground=PANEL_BG,
                activeforeground=CYAN,
                anchor="w",
            )
            rb.pack(fill="x", padx=10, pady=4)

        btn_submit = tk.Button(
            self.quiz_body,
            text="SUBMIT ANSWER",
            command=self._submit_quiz_answer,
            font=FONT_BTN,
            bg=PURPLE,
            fg="#FFFFFF",
            relief="flat",
            padx=16,
            pady=6,
        )
        btn_submit.pack(anchor="w", pady=16)

    def _submit_quiz_answer(self) -> None:
        choice = self.quiz_opt_var.get()
        if choice < 0:
            messagebox.showwarning("Quiz Selection", "Please select an answer option.")
            return

        correct, explanation = self.awareness.answer(choice)
        title = "✓ CORRECT!" if correct else "✗ INCORRECT"
        msg = f"{explanation}"
        if correct:
            messagebox.showinfo(title, msg)
        else:
            messagebox.showwarning(title, msg)

        self._render_current_question()

    def _render_quiz_results(self) -> None:
        for w in self.quiz_body.winfo_children():
            w.destroy()

        res = self.awareness.finish()
        self.lbl_quiz_status.config(text="Quiz Complete")

        tk.Label(self.quiz_body, text="QUIZ RESULTS", font=FONT_TITLE, fg=CYAN, bg=PANEL_BG).pack(pady=5)
        tk.Label(self.quiz_body, text=f"Score: {res['score']} / {res['total']} ({res['percent']:.1f}%)", font=FONT_BIG_NUM, fg=GREEN if res['percent']>=75 else RED, bg=PANEL_BG).pack(pady=5)
        tk.Label(self.quiz_body, text=f"Grade: {res['grade']}", font=FONT_SUBTITLE, fg=YELLOW, bg=PANEL_BG).pack(pady=5)

        tk.Button(self.quiz_body, text="RETRY QUIZ", command=self._start_quiz_session, font=FONT_BTN, bg=PURPLE, fg="#FFFFFF", relief="flat", padx=16, pady=8).pack(pady=15)

    def _refresh_tab_content(self, tab_id: str) -> None:
        if tab_id == "BLOCKCHAIN":
            self._refresh_blockchain_tab()
        elif tab_id == "RECOMMENDED":
            self._refresh_recommended_tab()
        elif tab_id == "CHECKLIST":
            self._refresh_checklist_tab()
        elif tab_id == "QUIZ":
            self._refresh_quiz_tab()

    def _poll_queue(self) -> None:
        if not self._running:
            return

        events_processed = False
        while not self._queue.empty():
            try:
                ev = self._queue.get_nowait()
                events_processed = True
                if ev.severity >= Severity.HIGH:
                    rec_text = self.awareness.format_recommendation(ev)
                    IncidentPopup(self, ev, rec_text)
            except Exception:
                break

        if events_processed:
            self._refresh_tab_content(self._active_tab)

        self._after_id = self.after(100, self._poll_queue)

    def start(self) -> None:
        """Starts background GUI queue polling."""
        self._running = True
        self._poll_queue()

    def stop(self) -> None:
        """Stops background GUI queue polling cleanly."""
        self._running = False
        if self._after_id:
            self.after_cancel(self._after_id)
            self._after_id = None


class BlockchainAwarenessApp:
    """Standalone desktop window wrapping BlockchainAwarenessPanel."""

    def __init__(self):
        if tb is not None:
            self.root = tb.Window(title="NEON//RANSOMWARE EWS - Blockchain & Awareness", themename="darkly")
        else:
            self.root = tk.Tk()
            self.root.title("NEON//RANSOMWARE EWS - Blockchain & Awareness")

        self.root.geometry("1000x680")
        self.root.configure(bg=BG_DARK)

        self.panel = BlockchainAwarenessPanel(self.root)
        self.panel.pack(fill="both", expand=True)

        self.root.protocol("WM_DELETE_WINDOW", self.on_close)
        self.panel.start()

    def on_close(self) -> None:
        self.panel.stop()
        self.root.destroy()

    def run(self) -> None:
        self.root.mainloop()
