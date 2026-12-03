#!/usr/bin/env python3
"""Verify attacks produce their PAYLOAD on the SD card, not just that they run (D6/D7/D8).

The firmware already writes payloads to SD:
  D6 sniffer   -> /BrucePCAP/<name>.pcap
  D7 handshake -> /BrucePCAP/handshakes/HS_*.pcap   (real WPA EAPOL)
  D8 portal    -> /BruceEvilCreds/<ap>_creds.csv    (submitted credentials)

This drives the companion API over USB serial, fires each attack, tears it down
(reboot-robust: SD files survive a teardown reboot), then `fs list`s the target
dir and asserts a non-empty payload file appeared. Reuses the serial idioms proven
in verify_fixes.py (dtr=False/rts=False, no reset; async stop; reboot recovery).

Usage:
  verify_payload.py                      # D6 only (sniffer; ambient 2.4GHz traffic)
  verify_payload.py --handshake SSID BSSID CH   # + D7 (HOST-IMPACT: deauths to force EAPOL)
  verify_payload.py --check-creds        # + D8 check (run AFTER a client submits the portal form)

Exit 0 iff every row it attempted PASSed.
"""
import time, json, sys, serial

PORT = "/dev/cu.usbmodem1101"

s = serial.Serial(); s.port = PORT; s.baudrate = 115200; s.timeout = 0.3
s.dtr = False; s.rts = False
for _ in range(20):
    try: s.open(); break
    except Exception: time.sleep(1)
else:
    print("FAIL: could not open", PORT); sys.exit(2)
time.sleep(0.5)
while s.in_waiting: s.read(s.in_waiting); time.sleep(0.05)

def send(line): s.write((line + "\r\n").encode()); s.flush()
def pump(sec):
    buf = ""; end = time.time() + sec
    while time.time() < end:
        d = s.read(s.in_waiting or 1)
        if d: buf += d.decode(errors="replace")
    return buf
def reply(buf):
    for ln in buf.splitlines():
        if ln.startswith(("OK", "ERR")): return ln.strip()
    return "(none)"
def rebooted(buf): return ("Theme file not found" in buf) or ("RAMLOG" in buf) or ("rst:" in buf)

def fs_list(path):
    """Return list of {name,dir,size:int} for `fs list <path>`, or None on ERR/not-found."""
    while s.in_waiting: s.read(s.in_waiting)
    send(f'fs list "{path}"'); r = reply(pump(2.0))
    if not r.startswith("OK"): return None
    try:
        files = json.loads(r.split(" ", 1)[1]).get("files", [])
        for f in files:  # size is a String in firmware JSON
            f["size"] = int(f.get("size", 0) or 0)
        return files
    except Exception:
        return None

def stop_and_recover(label):
    """Stop current feature; tolerate the known ~7% teardown reboot. SD payload persists either way."""
    send("wifi stop"); b = pump(3.0)
    send("wifi info"); b += pump(1.5)
    if rebooted(b):
        print(f"  [{label}] teardown rebooted the board (payload already on SD) — waiting for boot")
        pump(4.0)

results = {}  # row -> (bool, evidence)

# warm up
send("wifi info"); pump(1.5)

# ---- D6: sniffer writes a real pcap ----
print("== D6: sniffer -> /BrucePCAP/*.pcap ==")
send("wifi stop"); pump(1.5)
send("wifi start sniffer"); print("  start:", reply(pump(2.0)))
pump(15.0)  # let it capture ambient traffic
stop_and_recover("D6")
files = fs_list("/BrucePCAP") or []
pcaps = [f for f in files if not f["dir"] and f["name"].lower().endswith(".pcap") and f["size"] > 24]
if pcaps:
    newest = max(pcaps, key=lambda f: f["size"])
    results["D6"] = (True, f'{newest["name"]} {newest["size"]}B (+{len(pcaps)} pcap total)')
else:
    results["D6"] = (False, f'no non-empty .pcap in /BrucePCAP (listed {len(files)} entries)')
print("  =>", results["D6"])

# ---- D7: handshake captures real WPA EAPOL (FRESH capture only) ----
# The companion `handshake` feature takes NO target args — it's a passive
# channel-hopping EAPOL sniffer. A fresh capture needs a client (re)joining a WPA
# AP during the window (toggle a phone's WiFi). We snapshot the handshakes dir
# BEFORE and only count a NEW/grown HS_*.pcap, so a stale file can't false-pass.
if "--handshake" in sys.argv:
    secs = 40
    i = sys.argv.index("--handshake")
    if i + 1 < len(sys.argv) and sys.argv[i+1].isdigit(): secs = int(sys.argv[i+1])
    print(f"\n== D7: handshake (passive, {secs}s) -> fresh /BrucePCAP/handshakes/HS_*.pcap ==")
    def hs_snapshot():
        return {f["name"]: f["size"] for f in (fs_list("/BrucePCAP/handshakes") or [])
                if not f["dir"] and f["name"].startswith("HS_") and f["name"].lower().endswith(".pcap")}
    before = hs_snapshot()
    send("wifi stop"); pump(1.5)
    send("wifi start handshake"); print("  start:", reply(pump(2.0)))
    print(f"  capturing {secs}s — a client must (re)join a WPA AP now (toggle phone WiFi)...")
    run = pump(float(secs))
    eapol_evt = "EAPOL" in run or "M4" in run or "num_HS" in run
    stop_and_recover("D7")
    after = hs_snapshot()
    fresh = [(n, sz) for n, sz in after.items() if sz > 24 and sz != before.get(n)]  # new or grown
    if fresh:
        n, sz = max(fresh, key=lambda x: x[1])
        results["D7"] = (True, f'FRESH {n} {sz}B (EVT_EAPOL={eapol_evt})')
    else:
        stale = max(before.items(), key=lambda x: x[1])[0] if before else None
        results["D7"] = (False, f'no FRESH HS_*.pcap this run (EVT_EAPOL={eapol_evt}); '
                                f'a client must (re)join a WPA AP during capture. Pre-existing on SD: {stale}')
    print("  =>", results["D7"])
else:
    print("\n== D7 skipped (needs --handshake [secs]; have a client (re)join a WPA AP during capture) ==")

# ---- D8: evil_portal captured credentials ----
if "--check-creds" in sys.argv:
    print("\n== D8: evil_portal creds -> /BruceEvilCreds/*_creds.csv ==")
    creds = [f for f in (fs_list("/BruceEvilCreds") or [])
             if not f["dir"] and f["name"].lower().endswith("_creds.csv") and f["size"] > 0]
    if creds:
        newest = max(creds, key=lambda f: f["size"])
        results["D8"] = (True, f'{newest["name"]} {newest["size"]}B')
    else:
        results["D8"] = (False, 'no non-empty *_creds.csv — a client must submit the portal form first')
    print("  =>", results["D8"])
else:
    print("\n== D8 skipped (run --check-creds AFTER a client submits the portal form) ==")

s.close()
print("\n==== SUMMARY ====")
for row, (ok, ev) in results.items():
    print(f"  {row}: {'PASS' if ok else 'FAIL'} — {ev}")
sys.exit(0 if all(ok for ok, _ in results.values()) else 1)
