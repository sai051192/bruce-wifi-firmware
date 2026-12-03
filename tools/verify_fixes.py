#!/usr/bin/env python3
"""Verify firmware fixes on-device:
  #2 sniffer/handshake teardown reboot — count reboots over many start/stop cycles
     (before the fix it rebooted on cycle 1).
  #1 evil_portal phantom connected:true — after stop, wifi info must be connected:false.
"""
import time, serial

s = serial.Serial(); s.port="/dev/cu.usbmodem1101"; s.baudrate=115200; s.timeout=0.3
s.dtr=False; s.rts=False
for _ in range(20):
    try: s.open(); break
    except Exception: time.sleep(1)
time.sleep(0.5)
while s.in_waiting: s.read(s.in_waiting); time.sleep(0.05)

def send(line): s.write((line+"\r\n").encode()); s.flush()
def pump(sec):
    buf=""; end=time.time()+sec
    while time.time()<end:
        d=s.read(s.in_waiting or 1)
        if d: buf+=d.decode(errors="replace")
    return buf
def reply(buf):
    for ln in buf.splitlines():
        if ln.startswith(("OK","ERR")): return ln
    return "(none)"
def rebooted(buf): return ("Theme file not found" in buf) or ("RAMLOG" in buf) or ("rst:" in buf)

# warm up
send("wifi info"); pump(1.5)

print("== #2 sniffer/handshake teardown reboot (15 cycles) ==")
feats=["sniffer","handshake"]; reboots=0
for i in range(15):
    f=feats[i%2]
    send(f"wifi start {f}"); pump(1.4)
    b=pump(0.1)+ (send(f"wifi stop") or "") + pump(2.5)
    info=pump(0.1); send("wifi info"); info+=pump(1.2)
    rb = rebooted(b+info)
    reboots += 1 if rb else 0
    print(f"  cycle {i+1:2d} [{f:9}] {'REBOOT' if rb else 'ok'}")
    if rb: pump(3.0)  # let it finish booting
    time.sleep(0.6)
print(f"  => reboots: {reboots}/15")

print("\n== #1 evil_portal phantom connected ==")
send("wifi stop"); pump(1.0)
send('wifi start evil_portal "x" 6'); print("  start:", reply(pump(2.0)))
send("wifi status"); print("  status:", reply(pump(1.0)))
send("wifi stop"); pump(2.5)
info = pump(0.1); send("wifi info"); info += pump(1.5)
r = reply(info); print("  info after stop:", r)
import json
try:
    j = json.loads(r.split(" ",1)[1]); phantom = j.get("connected") and not j.get("ssid")
    print("  => phantom connected:", "STILL PRESENT (connected:true, ssid empty)" if phantom else "FIXED (connected:false or real ssid)")
except Exception as e:
    print("  (parse:", e, ")")
s.close()
