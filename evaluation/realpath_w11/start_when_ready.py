#!/usr/bin/env python3
"""
Start the real-path run later without anyone at the keyboard (Member 3, Week 11).

    sudo venv/bin/python evaluation/realpath_w11/start_when_ready.py

Enter the password once, then leave the Terminal window open. This process
does nothing until the go-file appears. The Claude session creates it after
the testbed run has ended and test-client has been rebuilt. Then it checks
that realpath.py is byte-for-byte the version frozen in
PREREGISTRATION_switch_cost.md, and runs it. If the file has changed, it
refuses. It gives up after 8 hours.
"""
import hashlib
import os
import sys
import time
from pathlib import Path

REPO = Path(__file__).resolve().parents[2]
SCRIPT = REPO / "evaluation/realpath_w11/realpath.py"
GO = REPO / "evaluation/raw/switch_cost/realpath.go"
FROZEN_SHA256 = "9aaf8a2446bda17221d72dfe839d8da3bbbd4e844041c4621439fc037daacd04"

if os.geteuid() != 0 or not os.environ.get("SUDO_USER"):
    sys.exit("run with sudo")
deadline = time.time() + 8 * 3600
print(f"waiting for {GO.name} (testbed must finish first); leave this window open", flush=True)
while not GO.exists():
    if time.time() > deadline:
        sys.exit("gave up after 8 h; nothing was run")
    time.sleep(10)
sha = hashlib.sha256(SCRIPT.read_bytes()).hexdigest()
if sha != FROZEN_SHA256:
    sys.exit(f"realpath.py changed since the freeze ({sha}); not running")
print("go-file found, frozen script verified; starting the real-path run", flush=True)
os.execv(sys.executable, [sys.executable, str(SCRIPT)])
