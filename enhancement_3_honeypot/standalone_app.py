"""
Standalone Launcher for NEON//RANSOMWARE EWS
Enhancement 3 — Deception Environment / Honeypots (Member 3)

Usage:
    py enhancement_3_honeypot/standalone_app.py
"""

import sys
from pathlib import Path

# Add workspace directory to python path
current_dir = Path(__file__).resolve().parent
parent_dir = current_dir.parent
if str(parent_dir) not in sys.path:
    sys.path.insert(0, str(parent_dir))

import ttkbootstrap as tb

# Import the integrated app from ransomware_ews_live
# We assume the main entrypoint class can run directly
from ransomware_ews_live import IntegratedEWSApp

def main():
    root = tb.Window(themename="darkly")
    app = IntegratedEWSApp(root)
    root.protocol("WM_DELETE_WINDOW", app.on_close)
    root.mainloop()

if __name__ == "__main__":
    main()
