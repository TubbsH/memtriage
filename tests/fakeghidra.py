"""Stand-in for the Ghidra worker in tests: same protocol, no JVM.

Writes a small "ghidra" result into each file's analysis JSON. Files whose name contains
$FAKEGHIDRA_FAIL fail; with $FAKEGHIDRA_SLOW set it hangs (for cancel tests).
"""

import json
import os
import sys
import time
from pathlib import Path

job = json.loads(Path(sys.argv[1]).read_text(encoding="utf-8"))
case = Path(job["case"])
for i, f in enumerate(job["files"]):
    print("PROGRESS", i, len(job["files"]), f["file"], flush=True)
    if os.environ.get("FAKEGHIDRA_SLOW"):
        time.sleep(60)
    path = case / "analysis" / (Path(f["file"]).name + ".json")
    record = json.loads(path.read_text(encoding="utf-8"))
    if os.environ.get("FAKEGHIDRA_FAIL") and os.environ["FAKEGHIDRA_FAIL"] in f["file"]:
        record["ghidra"] = {"ok": False, "error": "boom"}
        print("DONE", f["file"], "error", "boom", flush=True)
    else:
        record["ghidra"] = {"ok": True, "functions": 3, "mode": f["mode"], "base": f["base"],
                            "api_callers": {"createservicea": [{"function": "FUN_1",
                                                                "address": "00401000"}]},
                            "decompiled": [{"function": "FUN_1", "address": "00401000",
                                            "c": "void FUN_1(void) { CreateServiceA(); }"}]}
        print("DONE", f["file"], "ok", flush=True)
    path.write_text(json.dumps(record), encoding="utf-8")
