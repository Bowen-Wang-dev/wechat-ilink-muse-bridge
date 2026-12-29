"""Reuse the real queue operations in Hook tests with a fake protocol client."""
from pathlib import Path

CLIENT_PATH = Path(__file__).resolve().parents[1]


def with_queue_client(script):
    return f"""#!/usr/bin/env python3
import json
import os
import sys
import time

if len(sys.argv) > 1 and sys.argv[1] in ("queue-land", "queue-ack", "queue-recover"):
    sys.path.insert(0, {str(CLIENT_PATH)!r})
    import ilink
    if sys.argv[1] == "queue-land":
        sys.exit(ilink.cmd_queue_land())
    if sys.argv[1] == "queue-ack":
        sys.exit(ilink.cmd_queue_ack())
    state = ilink._hook_state_dir()
    proc = os.path.join(state, "ilink-processing.json")
    age = int(sys.argv[2])
    info = os.stat(proc)
    # A test can backdate mtime but not ctime. First check the real
    # idle age, then inject a clock for the ctime test in the client.
    if time.time() - info.st_mtime <= age:
        sys.exit(1)
    sys.exit(0 if ilink._daemon_recycle_stale_processing(
        state, now=info.st_ctime + age + 1, min_age=age) else 1)
""" + script.split("\n", 1)[1]
