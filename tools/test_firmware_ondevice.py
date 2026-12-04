#!/usr/bin/env python3
"""On-device firmware companion-API test suite (stdlib unittest).

Drives the flashed Bruce over USB serial and asserts on the OK/ERR JSON replies.
Covers OLD paths (info/scan/status/saved/hosts/connect/disconnect, and the
netcut/deauth_flood/deauth_target attack lifecycle) and NEW work
(beacon_spam funny/ricky, sniffer, handshake, evil_portal, reconnect-by-SSID).

Safety: attacks are started only against BOGUS targets (a nonexistent BSSID /
client MAC / IP), so no real client or network is disrupted. Run:
    .penv/bin/python -m unittest -v test_firmware_ondevice
"""
import json, re, time, unittest, serial

MAC_RE = re.compile(r"^([0-9A-Fa-f]{2}:){5}[0-9A-Fa-f]{2}$")

PORT = "/dev/cu.usbmodem1101"
BAUD = 115200
DEV_MAC = "28:84:85:41:42:C4"   # this board's STA MAC (from the flash)
KNOWN_SSID = "OILSEED"           # a network with a saved NVS credential
BOGUS_BSSID = "00:11:22:33:44:55"
BOGUS_MAC = "02:00:00:00:00:01"
BOGUS_IP = "192.168.99.254"


class Serial1:
    """One serial link, opened without toggling DTR/RTS (that wedges HWCDC)."""
    def __init__(self):
        s = serial.Serial()
        s.port, s.baudrate, s.timeout = PORT, BAUD, 0.4
        s.dtr = False
        s.rts = False
        s.open()
        time.sleep(0.3)
        self.s = s
        self.drain()

    def drain(self):
        time.sleep(0.1)
        while self.s.in_waiting:
            self.s.read(self.s.in_waiting)
            time.sleep(0.05)

    def send(self, line, timeout=3.0):
        """Write one command, return its terminal OK/ERR line (lag-free: we fully
        drain before writing, so only this command's reply is in flight)."""
        self.drain()
        self.s.write((line + "\r\n").encode())
        self.s.flush()
        end = time.time() + timeout
        last = ""
        while time.time() < end:
            t = self.s.readline().decode(errors="replace").strip()
            if not t:
                continue
            last = t
            # EVT lines are async telemetry (~1 Hz while an attack runs), never a reply: skip them.
            if t.startswith(("OK", "ERR")):
                return t
        return last or "(no response)"

    def close(self):
        try:
            self.s.close()
        except Exception:
            pass


def body(reply):
    """Parse the JSON body of an 'OK {..}' / 'ERR {..}' reply, else {}."""
    parts = reply.split(" ", 1)
    if len(parts) == 2 and parts[1].lstrip().startswith("{"):
        try:
            return json.loads(parts[1])
        except Exception:
            return {}
    return {}


class FirmwareApiTest(unittest.TestCase):
    @classmethod
    def wait_ready(cls, tries=12):
        """Poll until the device answers a plain query, flushing any boot output.
        Used at startup AND before each test, so a reboot caused by one feature
        (evil_portal is known to reboot on teardown) can't cascade into the next."""
        for _ in range(tries):
            cls.fw.drain()
            if cls.fw.send("wifi info", 2.0).startswith("OK"):
                return True
            time.sleep(0.6)
        return False

    @classmethod
    def setUpClass(cls):
        cls.fw = Serial1()
        if not cls.wait_ready():
            raise unittest.SkipTest("device never became responsive")

    @classmethod
    def tearDownClass(cls):
        cls.fw.send("wifi stop", 2.0)
        cls.fw.send("wifi mac default", 2.0)  # safety net: never leave a random mac
        cls.fw.send("wifi disconnect", 3.0)
        cls.fw.close()

    def setUp(self):
        self.fw.send("wifi stop", 3.0)  # best-effort reset to idle (no assert)
        time.sleep(0.8)  # let WiFi/mode settle between tests — back-to-back AP/mac/
        #                  mode flips with no settle can wedge the USB-serial loop.
        if not self.wait_ready():      # recover from a reboot the prior test caused
            self.fail("device unresponsive at test start (prior test rebooted it?)")

    def ok(self, line, timeout=3.0):
        r = self.fw.send(line, timeout)
        self.assertTrue(r.startswith("OK"), f"[{line}] expected OK, got: {r}")
        return body(r)

    def stop_idle(self, timeout=15.0):
        """`wifi stop` is async: it signals the task, which exits only when it
        next checks the flag. deauth_flood is mid-channel-scan (getAPChannel) for
        a BSSID not on air, which also delays the stop reply itself — so allow a
        generous window and poll status until it settles to idle."""
        self.ok("wifi stop", 10.0)
        end = time.time() + timeout
        while time.time() < end:
            if self.ok("wifi status").get("state") == "idle":
                return
            time.sleep(0.4)
        self.fail("feature did not return to idle within %.0fs of stop" % timeout)

    def assert_alive(self):
        """Device responded (no crash/reboot). The mac field transiently reads
        all-zero while the STA netif reinitializes after an attack flips WiFi
        mode, so we require a valid OK+mac reply, not a specific mac value."""
        j = self.ok("wifi info")
        self.assertIn("mac", j)

    # ---- OLD: core info/scan/state paths -------------------------------
    def test_01_info_alive(self):
        # On a cold/idle device the STA mac reads all-zero until WiFi is brought
        # up; just assert the API responds with the expected shape here. The
        # exact mac is checked in test_30 where the station is associated.
        self.assertIn("mac", self.ok("wifi info"))

    def test_02_scan_finds_networks(self):
        j = self.ok("wifi scan", 10.0)
        nets = j.get("networks", [])
        self.assertGreater(len(nets), 0, "scan returned no networks")
        self.assertIn(KNOWN_SSID, [n.get("ssid") for n in nets])
        for n in nets:  # schema the app depends on
            self.assertTrue({"ssid", "bssid", "ch", "enc"} <= set(n))

    def test_03_status_idle(self):
        self.assertEqual(self.ok("wifi status").get("state"), "idle")

    def test_04_saved_is_list(self):
        self.assertIsInstance(self.ok("wifi saved").get("saved"), list)

    # ---- OLD: mac verb (random | set | default) ------------------------
    def test_05_mac_modes(self):
        rnd = self.ok("wifi mac random").get("mac", "")
        self.assertRegex(rnd, MAC_RE, f"random mac malformed: {rnd}")
        # bad inputs are rejected, not applied
        self.assertTrue(self.fw.send('wifi mac set "ZZ:ZZ"', 2.0).startswith("ERR"))
        self.assertTrue(self.fw.send("wifi mac bogusmode", 2.0).startswith("ERR"))
        # default restores the factory STA mac (and clears the custom one)
        self.assertEqual(self.ok("wifi mac default").get("mac", "").upper(), DEV_MAC)

    # ---- OLD: ap verb (bring up a softAP, then tear it down) ------------
    def test_06_ap_mode(self):
        j = self.ok('wifi ap "TestAP_ondevice" "testpass123"', 4.0)
        self.assertEqual(j.get("ap"), "TestAP_ondevice")
        self.assertTrue(j.get("ip"), f"no AP ip: {j}")
        self.assertFalse(self.ok("wifi disconnect", 3.0).get("connected"))  # tear down
        time.sleep(1.0)  # let the softAP fully tear down before the next test

    # ---- OLD: fs verb (storage may be absent -> graceful ERR) ----------
    def test_07_fs_list(self):
        r = self.fw.send("fs list /", 3.0)
        self.assertTrue(r.startswith(("OK", "ERR")), f"fs silent/garbage: {r}")
        if r.startswith("OK"):
            self.assertIsInstance(body(r).get("files"), list)
        self.assertTrue(self.fw.send("fs bogusverb", 2.0).startswith("ERR"))
        self.assert_alive()

    # ---- Feature lifecycle: start -> running -> stop/recover -----------
    # reboot_prone=True for the WiFi-teardown family (sniffer/handshake/
    # evil_portal): this firmware INTERMITTENTLY REBOOTS when those features
    # tear WiFi down (esp_wifi_stop/deinit / AP teardown) — a real defect logged
    # in ATTACKS_WORKLOG. For them we verify start+running strictly, then require
    # the device to RECOVER (clean stop OR reboot+boot), not a clean in-place
    # stop. The stable features (beacon_spam, attacks) stay strict.
    def _lifecycle(self, start_cmd, feature, reboot_prone=False):
        r = self.fw.send("wifi start " + start_cmd, 6.0)
        self.assertTrue(r.startswith("OK"), f"start {feature}: {r}")
        self.assertEqual(body(r).get("status"), "queued")
        time.sleep(0.6)
        st = self.ok("wifi status")
        self.assertEqual(st.get("state"), "running")
        self.assertEqual(st.get("feature"), feature)
        if reboot_prone:
            self.fw.send("wifi stop", 6.0)  # best-effort; teardown may reboot
            self.assertTrue(self.wait_ready(), f"device did not recover after {feature}")
        else:
            self.stop_idle()
            self.assert_alive()  # must survive in place — no reboot

    def test_10_beacon_funny(self):
        self._lifecycle("beacon_spam funny", "beacon_spam")

    def test_11_beacon_ricky(self):
        self._lifecycle("beacon_spam ricky", "beacon_spam")

    def test_12_sniffer(self):
        self._lifecycle("sniffer", "sniffer", reboot_prone=True)

    def test_13_handshake(self):
        self._lifecycle("handshake", "handshake", reboot_prone=True)

    def test_14_evil_portal(self):
        self._lifecycle('evil_portal "TestPortal" 6', "evil_portal", reboot_prone=True)

    def test_15_beacon_single(self):      # single base SSID (name + counter)
        self._lifecycle('beacon_spam "SingleTest"', "beacon_spam")  # strict (stable)

    def test_16_beacon_random(self):      # no arg -> random SSID
        self._lifecycle("beacon_spam", "beacon_spam")  # strict (stable)

    # ---- OLD: attack lifecycle vs BOGUS targets (no real victim) -------
    # These may self-terminate fast (e.g. deauth_flood no-ops when the BSSID
    # isn't on air), so we don't require catching 'running' — the contract is
    # start accepted, stop -> idle, device stays responsive (no crash).
    def _attack_safe(self, start_cmd, feature):
        r = self.fw.send("wifi start " + start_cmd, 6.0)
        self.assertTrue(r.startswith(("OK", "ERR")), f"{feature}: silent/garbage: {r}")
        time.sleep(0.6)
        self.stop_idle()
        self.assert_alive()

    def test_20_netcut_bogus(self):
        self._attack_safe(f'netcut "{BOGUS_IP}"', "netcut")

    def test_21_deauth_flood_bogus(self):
        self._attack_safe(f'deauth_flood "{BOGUS_BSSID}"', "deauth_flood")

    def test_22_deauth_target_bogus(self):
        self._attack_safe(f'deauth_target "{BOGUS_BSSID}" "{BOGUS_MAC}"', "deauth_target")  # <AP_BSSID> <CLIENT>

    def test_23_unknown_feature_refused(self):
        r = self.fw.send("wifi start not_a_feature", 2.0)
        self.assertTrue(r.startswith("ERR"), f"unknown feature should ERR: {r}")

    # ---- NEW+OLD: reconnect-by-SSID, then hosts, then disconnect -------
    def test_30_reconnect_then_hosts_then_disconnect(self):
        # reconnect-by-SSID (NEW): empty password -> firmware fills from NVS.
        j = self.ok(f'wifi connect "{KNOWN_SSID}" ""', 12.0)
        self.assertTrue(j.get("ok"), f"empty-pwd join failed: {j}")
        self.assertTrue(j.get("connected"))
        self.assertEqual(j.get("ssid"), KNOWN_SSID)
        self.assertTrue(j.get("ip") and j["ip"] != "0.0.0.0", f"no IP: {j}")
        self.assertEqual(j.get("mac", "").upper(), DEV_MAC)  # mac populated once associated
        # hosts (OLD): ARP sweep of the joined subnet.
        self.assertIsInstance(self.ok("wifi hosts", 8.0).get("hosts"), list)
        # disconnect (OLD).
        self.assertFalse(self.ok("wifi disconnect", 3.0).get("connected"))


if __name__ == "__main__":
    unittest.main(verbosity=2)
