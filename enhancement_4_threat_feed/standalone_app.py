"""
Standalone Launcher for NEON//RANSOMWARE EWS
Enhancement 4 — Threat Feed Updates (Member 4)

Usage:
    py enhancement_4_threat_feed/standalone_app.py
"""

import sys
from pathlib import Path

# Add workspace directory to python path
current_dir = Path(__file__).resolve().parent
parent_dir = current_dir.parent
if str(parent_dir) not in sys.path:
    sys.path.insert(0, str(parent_dir))

import ttkbootstrap as tb
from enhancement_4_threat_feed.threat_feed_gui import ThreatFeedApp


def main():
    root = tb.Window(themename="darkly")
    app = ThreatFeedApp(root)
    root.protocol("WM_DELETE_WINDOW", app.on_close)
    root.mainloop()


if __name__ == "__main__":
    main()
