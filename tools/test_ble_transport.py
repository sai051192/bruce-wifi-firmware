#!/usr/bin/env python3
"""BLE-transport test for the Bruce companion API (the other wire path besides USB).

Flow: enable the BLE companion API over USB serial (`ble_api`), then connect to the
Nordic UART Service (NUS) with bleak and round-trip commands over it. Uses the
lightweight verbs (info/status/saved) which don't call radioPrepareForOp, so they
prove the BLE pipe itself works regardless of the under-BLE DMA guard. Must
start_notify BEFORE writing — the firmware drops TX to an unsubscribed client
(see memory bruce-deck-ble-gotchas).

Needs macOS Bluetooth permission for the running process; if that's denied the
scan finds nothing and we report it (can't be granted from a headless CLI).
"""
import asyncio, json, sys, time, serial
from bleak import BleakScanner, BleakClient

PORT = "/dev/cu.usbmodem1101"
NUS_RX = "6E400002-B5A3-F393-E0A9-E50E24DCCA9E"  # phone -> device (write)
NUS_TX = "6E400003-B5A3-F393-E0A9-E50E24DCCA9E"  # device -> phone (notify)
DEV_MAC = "28:84:85:41:42:C4"

def enable_ble_over_serial():
    s = serial.Serial(); s.port = PORT; s.baudrate = 115200; s.timeout = 0.4
    s.dtr = False; s.rts = False; s.open(); time.sleep(0.3)
    while s.in_waiting: s.read(s.in_waiting); time.sleep(0.05)
    s.write(b"ble_api\r\n"); s.flush(); time.sleep(0.5)
    ack = s.read(s.in_waiting).decode(errors="replace")
    s.close()
    return "ble_api" in ack.lower() or "OK" in ack

async def main():
    print("1) enabling BLE companion API over serial…")
    if not enable_ble_over_serial():
        print("   (no clear ack, continuing — stack may still have started)")
    await asyncio.sleep(3.0)  # let the BLE stack start advertising

    print("2) scanning for 'Bruce' (NUS)…")
    dev = None
    for _ in range(3):
        for d in await BleakScanner.discover(timeout=6.0):
            if (d.name or "") == "Bruce":
                dev = d; break
        if dev: break
    if not dev:
        print("FAIL: Bruce not found over BLE (device not advertising, or macOS "
              "Bluetooth permission denied to this process).")
        return 2
    print(f"   found: {dev.name} [{dev.address}]")

    rx_buf = bytearray()
    def on_tx(_, data: bytearray):
        rx_buf.extend(data)

    async with BleakClient(dev) as cli:
        print("3) connected; subscribing to TX (required before any write)…")
        await cli.start_notify(NUS_TX, on_tx)
        await asyncio.sleep(0.3)

        async def cmd(line, wait=3.0):
            rx_buf.clear()
            await cli.write_gatt_char(NUS_RX, (line + "\r\n").encode(), response=False)
            end = time.time() + wait
            while time.time() < end:
                await asyncio.sleep(0.15)
                txt = rx_buf.decode(errors="replace")
                for ln in txt.splitlines():
                    if ln.startswith(("OK", "ERR")):
                        return ln
            return rx_buf.decode(errors="replace").strip() or "(no response)"

        def jbody(r):
            p = r.split(" ", 1)
            return json.loads(p[1]) if len(p) == 2 and p[1].lstrip().startswith("{") else {}

        print("4) companion-API round-trip over BLE:")
        passed = True
        r = await cmd("wifi info")
        print("   wifi info   ->", r[:90])
        passed &= r.startswith("OK") and jbody(r).get("mac", "").upper() in (DEV_MAC, "00:00:00:00:00:00")
        r = await cmd("wifi status")
        print("   wifi status ->", r[:90])
        passed &= r.startswith("OK") and "state" in jbody(r)
        r = await cmd("wifi saved")
        print("   wifi saved  ->", r[:90])
        passed &= r.startswith("OK") and isinstance(jbody(r).get("saved"), list)

        # start/status/stop lifecycle over BLE (passive feature). The under-BLE
        # DMA guard may refuse the start (ERR) — that's a handled outcome, not a
        # transport failure; either way the pipe carried the command + reply.
        print("5) start/stop lifecycle over BLE (beacon_spam):")
        r = await cmd('wifi start beacon_spam funny', 6.0)
        print("   start ->", r[:90])
        passed &= r.startswith(("OK", "ERR"))
        if r.startswith("OK"):
            st = await cmd("wifi status")
            print("   status->", st[:90])
            passed &= st.startswith("OK") and jbody(st).get("feature") == "beacon_spam"
            r = await cmd("wifi stop", 6.0)
            print("   stop  ->", r[:90])
            passed &= r.startswith("OK")
        else:
            print("   (start refused over BLE — likely the 15KB DMA guard; transport still proven)")

        await cli.stop_notify(NUS_TX)
        print("\n" + ("PASS: BLE transport round-trip OK" if passed else "FAIL: a BLE reply was wrong"))
        return 0 if passed else 1

sys.exit(asyncio.run(main()))
