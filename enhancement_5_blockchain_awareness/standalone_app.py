"""
Standalone launcher application for Enhancement 5 with built-in simulator sidebar.
"""

from __future__ import annotations

import sys
import tkinter as tk
from pathlib import Path

# Add workspace parent to sys.path
package_dir = Path(__file__).resolve().parent
workspace_dir = package_dir.parent
if str(workspace_dir) not in sys.path:
    sys.path.insert(0, str(workspace_dir))

try:
    import ttkbootstrap as tb
except ImportError:
    tb = None

from enhancement_5_blockchain_awareness.blockchain_awareness_gui import (
    BG_DARK,
    BORDER,
    CYAN,
    FONT_BTN,
    FONT_SUBTITLE,
    FONT_TITLE,
    GREEN,
    MUTED_TEXT,
    PANEL_BG,
    PURPLE,
    RED,
    TEXT_COLOR,
    YELLOW,
    BlockchainAwarenessPanel,
    IntegrityBadge,
)
from enhancement_5_blockchain_awareness.blockchain_ledger import get_default_ledger
from enhancement_5_blockchain_awareness.event_bus import get_bus
from enhancement_5_blockchain_awareness.ledger_service import LedgerService
from enhancement_5_blockchain_awareness.simulator import (
    sim_ai_detection,
    sim_burst,
    sim_honeypot,
    sim_ransomware_alert,
    sim_threat_match,
)


class StandaloneApp:
    def __init__(self):
        self.bus = get_bus()
        self.ledger = get_default_ledger()
        self.service = LedgerService(self.bus, self.ledger)
        self.service.start()

        if tb is not None:
            self.root = tb.Window(
                title="NEON//RANSOMWARE EWS - Enhancement 5 (Blockchain & User Awareness)",
                themename="darkly",
            )
        else:
            self.root = tk.Tk()
            self.root.title("NEON//RANSOMWARE EWS - Enhancement 5 (Blockchain & User Awareness)")

        self.root.geometry("1280x750")
        self.root.configure(bg=BG_DARK)

        self._setup_layout()
        self.root.protocol("WM_DELETE_WINDOW", self.on_close)

    def _setup_layout(self) -> None:
        # Header Bar
        hdr = tk.Frame(self.root, bg=PANEL_BG, padx=16, pady=10, highlightbackground=BORDER, highlightthickness=1)
        hdr.pack(fill="x")

        tk.Label(hdr, text="⚡ NEON//RANSOMWARE EWS", font=FONT_TITLE, fg=CYAN, bg=PANEL_BG).pack(side="left")
        tk.Label(hdr, text="Enhancement 5: Blockchain Logging & User Awareness", font=FONT_SUBTITLE, fg=MUTED_TEXT, bg=PANEL_BG).pack(side="left", padx=16)

        self.badge = IntegrityBadge(hdr, self.ledger)
        self.badge.pack(side="right")

        # Main Body Split: Simulator Sidebar (Left), Panel (Right)
        body = tk.Frame(self.root, bg=BG_DARK)
        body.pack(fill="both", expand=True, padx=6, pady=6)

        sidebar = tk.Frame(body, bg=PANEL_BG, width=240, padx=12, pady=12, highlightbackground=BORDER, highlightthickness=1)
        sidebar.pack(side="left", fill="y", padx=(0, 6))
        sidebar.pack_propagate(False)

        tk.Label(sidebar, text="EVENT SIMULATOR", font=FONT_SUBTITLE, fg=PURPLE, bg=PANEL_BG).pack(anchor="w", pady=(0, 10))

        sim_btns = [
            ("Ransomware Alert", RED, lambda: sim_ransomware_alert(self.bus)),
            ("AI Suspicious", YELLOW, lambda: sim_ai_detection("SUSPICIOUS", self.bus)),
            ("AI Ransomware", RED, lambda: sim_ai_detection("RANSOMWARE", self.bus)),
            ("Honeypot Trigger", YELLOW, lambda: sim_honeypot("RENAMED", self.bus)),
            ("Threat Feed Match", CYAN, lambda: sim_threat_match(self.bus)),
            ("SIMULATE 20 EVENTS", PURPLE, lambda: sim_burst(20, self.bus)),
        ]

        for label, color, cmd in sim_btns:
            btn = tk.Button(
                sidebar,
                text=label,
                command=cmd,
                font=FONT_BTN,
                bg=PANEL_BG,
                fg=color,
                activebackground=color,
                activeforeground=BG_DARK,
                relief="flat",
                bd=1,
                padx=8,
                pady=8,
            )
            btn.pack(fill="x", pady=4)

        # Embedded Main Panel
        self.panel = BlockchainAwarenessPanel(body, bus=self.bus, ledger=self.ledger)
        self.panel.pack(side="right", fill="both", expand=True)
        self.panel.start()

    def on_close(self) -> None:
        self.panel.stop()
        self.badge.stop()
        self.service.stop()
        self.bus.close()
        self.root.destroy()

    def run(self) -> None:
        self.root.mainloop()


def main() -> None:
    app = StandaloneApp()
    app.run()


if __name__ == "__main__":
    main()
