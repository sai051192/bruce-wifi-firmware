#include "wifi_commands.h"
#include "core/sd_functions.h" // companion `fs` file API (getFsStorage/readSmallFile)
#include "core/wifi/webInterface.h"
#include "core/wifi/wifi_common.h" //to return MAC addr
#include "core/wifi/wifi_mac.h"
#include "modules/wifi/wifi_api.h"
#include <ArduinoJson.h>
#include <WiFi.h>
#include <esp_mac.h>
#include <esp_wifi.h>
#include <globals.h>

// Companion API: emit a reply line. The leading newline guarantees the
// OK/ERR/EVT token starts a fresh line even when firmware debug output (which
// shares this serial/BLE stream) didn't newline-terminate, so the app can match
// responses reliably.
static void apiReply(const String &line) {
    serialDevice->print("\n");
    serialDevice->println(line);
}

// Companion API: serialize the current connection + MAC as a JSON object.
// Shared by the `info` and `connect` replies.
static void wifiInfoJson(JsonDocument &doc) {
    doc["connected"] = (bool)wifiConnected;
    if (wifiConnected) {
        doc["ssid"] = WiFi.SSID();
        doc["ip"] = WiFi.localIP().toString();
        doc["rssi"] = WiFi.RSSI();
        doc["ch"] = WiFi.channel();
        doc["bssid"] = WiFi.BSSIDstr();
    }
    doc["mac"] = WiFi.macAddress();
}
#if !defined(LITE_VERSION)
#include "esp_netif.h"
#include "esp_netif_net_stack.h"
#include "modules/wifi/sniffer.h"
#include "modules/wifi/tcp_utils.h"
#include <modules/ethernet/ARPScanner.h>
// #include "modules/wifi/responder.h"
#endif
uint32_t wifiCallback(cmd *c) {
    Command cmd(c);
    Argument statusArg = cmd.getArgument("status");
    String status = statusArg.getValue();
    status.trim();

    Argument ssidArg = cmd.getArgument("ssid");
    String ssid = ssidArg.getValue();
    ssid.trim();

    Argument pwdArg = cmd.getArgument("pwd");
    String pwd = pwdArg.getValue();
    pwd.trim();

    // 4th positional: optional 2nd feature arg (e.g. `wifi start deauth_target <client> <ap>`)
    String arg2 = cmd.getArgument("arg2").getValue();
    arg2.trim();

    if (status == "off") {
        wifiDisconnect();
        return true;
    } else if (status == "on") {
        if (wifiConnected) {
            serialDevice->println("Wifi already connected");
            return true;
        }
        if (wifiConnecttoKnownNet()) return true;
        wifiDisconnect();
        return _setupAP();

    } else if (status == "add" && ssid != "" && pwd != "") {
        bruceConfig.addWifiCredential(ssid, pwd);
        return true;

    } else if (status == "scan") {
        // Companion-app API: emit a structured network list as one "OK <json>" line,
        // parseable identically over USB serial and the BLE NUS pipe.
        if (!radioPrepareForOp()) { apiReply("ERR busy or low memory"); return false; }
        bool hidden = cmd.getArgument("hidden").isSet();
        int n = WiFi.scanNetworks(/*async*/ false, /*show_hidden*/ hidden);
        JsonDocument doc;
        JsonArray arr = doc["networks"].to<JsonArray>();
        for (int i = 0; i < n; i++) {
            JsonObject o = arr.add<JsonObject>();
            o["ssid"] = WiFi.SSID(i);
            o["rssi"] = WiFi.RSSI(i);
            o["ch"] = WiFi.channel(i);
            o["bssid"] = WiFi.BSSIDstr(i);
            o["enc"] = (int)WiFi.encryptionType(i);
        }
        WiFi.scanDelete(); // unconditional: safe when n<=0, avoids leaving scan state around
        String out;
        serializeJson(doc, out);
        apiReply("OK " + out);
        return true;

    } else if (status == "hosts") {
        // Companion API (§12): ARP-sweep the joined subnet and emit the hosts as
        // one "OK {hosts:[...]}" line, feeding the app's Targets > Devices screen.
        // Mirrors `scan`; the sweep also renders to the TFT as the `arp` command does.
#if !defined(LITE_VERSION)
        esp_netif_t *nif = esp_netif_get_handle_from_ifkey("WIFI_STA_DEF");
        if (nif == nullptr) {
            apiReply("ERR not connected: join a network first");
            return false;
        }
        ARPScanner scanner(nif, /*scanOnly=*/true); // headless sweep (no UI menu)
        JsonDocument doc;
        JsonArray arr = doc["hosts"].to<JsonArray>();
        for (const auto &h : scanner.getHosts()) {
            JsonObject o = arr.add<JsonObject>();
            o["ip"] = h.ip.toString();
            o["mac"] = h.mac;
            o["host"] = h.hostname;
            o["vendor"] = h.vendor;
            o["rssi"] = h.rssi;
        }
        String out;
        serializeJson(doc, out);
        apiReply("OK " + out);
        return true;
#else
        apiReply("ERR unknown verb: hosts"); // ARP scanner absent in LITE builds
        return false;
#endif

    } else if (status == "info") {
        JsonDocument doc;
        wifiInfoJson(doc);
        String out;
        serializeJson(doc, out);
        apiReply("OK " + out);
        return true;

    } else if (status == "connect" && ssid != "") {
        // Space-safe: the app sends quoted args, which SimpleCLI unquotes.
        // Reconnect-by-SSID: an empty password means "use the saved credential", so the app
        // can rejoin a known network without the phone ever handling the plaintext.
        if (pwd == "" && bruceConfig.hasWifiCredential(ssid)) pwd = bruceConfig.getWifiPassword(ssid);
        if (!radioPrepareForOp()) { apiReply("ERR busy or low memory"); return false; }
        bool ok = _connectToWifiNetwork(ssid, pwd);
        // wifiInfoJson()/`wifi info` report from the global wifiConnected flag, which
        // the menu connect path sets but this companion path did not — so a successful
        // join still read back connected:false (and the app's station stayed blank).
        wifiConnected = ok;
        if (ok) bruceConfig.addWifiCredential(ssid, pwd);
        JsonDocument doc;
        wifiInfoJson(doc);
        doc["ok"] = ok;
        String out;
        serializeJson(doc, out);
        apiReply((ok ? "OK " : "ERR ") + out);
        return ok;

    } else if (status == "ap") {
        // serialize against running features / the wifi-api task like scan/connect:
        // ap reconfigures the driver, and racing it hard-wedges the USB-JTAG (I3).
        if (!radioPrepareForOp()) { apiReply("ERR busy or low memory"); return false; }
        if (ssid != "") bruceConfig.wifiAp = {ssid, pwd};
        bool ok = _setupAP();
        JsonDocument doc;
        doc["ap"] = bruceConfig.wifiAp.ssid;
        doc["ip"] = WiFi.softAPIP().toString();
        String out;
        serializeJson(doc, out);
        apiReply((ok ? "OK " : "ERR ") + out);
        return ok;

    } else if (status == "disconnect") {
        wifiApiStop(); // join any running feature before tearing down the STA it may be using
        wifiDisconnect();
        JsonDocument doc;
        doc["connected"] = false;
        String out;
        serializeJson(doc, out);
        apiReply("OK " + out);
        return true;

    } else if (status == "mac") {
        // serialize against running features / the wifi-api task like scan/connect:
        // mac churn reconfigures the driver, and racing it hard-wedges the USB-JTAG (I3).
        if (!radioPrepareForOp()) { apiReply("ERR busy or low memory"); return false; }
        // wifi mac random | wifi mac default | wifi mac set <AA:BB:CC:DD:EE:FF>
        // set/random store+save then apply live; default clears the custom MAC
        // (like the on-device menu) and restores the factory STA MAC. Report the
        // intended MAC: WiFi.macAddress() reads stale right after the change.
        String mode = ssid; // reuses the ssid positional slot
        String reported;
        if (mode == "random") {
            reported = generateRandomMAC();
            setCustomMAC(reported);
            applyConfiguredMAC();
        } else if (mode == "set") {
            if (!validateMACFormat(pwd)) {
                apiReply("ERR invalid MAC format");
                return false;
            }
            reported = pwd;
            setCustomMAC(pwd);
            applyConfiguredMAC();
        } else if (mode == "default") {
            bruceConfig.wifiMAC = "";
            bruceConfig.saveFile();
            uint8_t base[6];
            esp_read_mac(base, ESP_MAC_WIFI_STA);
            esp_wifi_set_mac(WIFI_IF_STA, base);
            char buf[18];
            snprintf(
                buf, sizeof(buf), "%02X:%02X:%02X:%02X:%02X:%02X", base[0], base[1], base[2], base[3],
                base[4], base[5]
            );
            reported = String(buf);
        } else {
            apiReply("ERR mac mode must be random|set|default");
            return false;
        }
        JsonDocument doc;
        doc["mac"] = reported;
        String out;
        serializeJson(doc, out);
        apiReply("OK " + out);
        return true;

    } else if (status == "saved") {
        // SSIDs only; never emit stored passwords over the wire.
        JsonDocument doc;
        JsonArray arr = doc["saved"].to<JsonArray>();
        for (auto const &kv : bruceConfig.wifi) arr.add(kv.first);
        String out;
        serializeJson(doc, out);
        apiReply("OK " + out);
        return true;

    } else if (status == "start") {
        // wifi start <feature> [arg]  -> runs on the wifi-api task (non-blocking)
        String feature = ssid; // ssid slot = feature, pwd slot = arg1, arg2 = 4th positional
        if (!wifiApiStart(feature, pwd, arg2)) {
            apiReply("ERR cannot start: unknown feature or low memory");
            return false;
        }
        JsonDocument doc;
        doc["status"] = "queued";
        doc["feature"] = feature;
        String out;
        serializeJson(doc, out);
        apiReply("OK " + out);
        return true;

    } else if (status == "stop") {
        wifiApiStop(); // synchronous: returns only once the feature task has exited
        apiReply("OK " + wifiApiStatusJson());
        return true;

    } else if (status == "status") {
        apiReply("OK " + wifiApiStatusJson());
        return true;

    } else {
        serialDevice->println(
            "Invalid status: " + status +
            "\n"
            "Possible commands: \n"
            "-> wifi off (Disconnects Wifi)\n"
            "-> wifi on  (Connects to a known Wifi network. if there's no known network, starts in AP Mode)\n"
            "-> wifi add SSID Password (adds a network to the list)\n"
            "-> wifi scan [-hidden] (companion API: lists networks as OK <json>)\n"
            "-> wifi info (companion API: connection + MAC as OK <json>)\n"
            "-> wifi connect SSID Password (companion API: join a network)\n"
            "-> wifi disconnect (companion API: drop the current network)\n"
            "-> wifi ap [SSID Password] (companion API: start access point)\n"
            "-> wifi mac random|default|set MAC (companion API)\n"
            "-> wifi saved (companion API: list saved SSIDs)"
        );
        return false;
    }
}

// Companion file API (§12): `fs <verb> <path> [content]` emits OK/JSON replies so
// the app's Files screen can browse/read/edit the SD card. Separate from Bruce's
// human-oriented `storage` CLI so neither breaks the other. Never lists passwords.
uint32_t fsCallback(cmd *c) {
    Command cmd(c);
    String verb = cmd.getArgument("verb").getValue();
    verb.trim();
    String path = cmd.getArgument("path").getValue();
    path.trim();
    String content = cmd.getArgument("content").getValue();
    if (path.length() && !path.startsWith("/")) path = "/" + path;

    FS *fs;
    if (!getFsStorage(fs)) {
        apiReply("ERR no storage");
        return false;
    }

    if (verb == "list") {
        if (!fs->exists(path)) {
            apiReply("ERR not found");
            return false;
        }
        File root = fs->open(path);
        JsonDocument doc;
        JsonArray arr = doc["files"].to<JsonArray>();
        while (true) {
            bool isDir;
            String full = root.getNextFileName(&isDir);
            if (full == "") break;
            JsonObject o = arr.add<JsonObject>();
            o["name"] = full.substring(full.lastIndexOf("/") + 1);
            o["dir"] = isDir;
            if (!isDir) {
                File f = fs->open(full);
                if (f) {
                    o["size"] = String(f.size());
                    f.close();
                }
            }
        }
        root.close();
        String out;
        serializeJson(doc, out);
        apiReply("OK " + out);
        return true;

    } else if (verb == "read") {
        if (!fs->exists(path)) {
            apiReply("ERR not found");
            return false;
        }
        JsonDocument doc;
        doc["content"] = readSmallFile(*fs, path);
        String out;
        serializeJson(doc, out);
        apiReply("OK " + out);
        return true;

    } else if (verb == "write") {
        File f = fs->open(path, FILE_WRITE);
        if (!f) {
            apiReply("ERR open failed");
            return false;
        }
        f.print(content);
        f.close();
        apiReply("OK {\"ok\":true}");
        return true;

    } else if (verb == "mkdir") {
        bool ok = fs->mkdir(path);
        apiReply(ok ? "OK {\"ok\":true}" : "ERR mkdir failed");
        return ok;

    } else if (verb == "remove") {
        bool ok = fs->remove(path);
        apiReply(ok ? "OK {\"ok\":true}" : "ERR remove failed");
        return ok;
    }
    apiReply("ERR unknown fs verb: " + verb);
    return false;
}

uint32_t webuiCallback(cmd *c) {
    Command cmd(c);

    Argument arg = cmd.getArgument("noAp");
    bool noAp = arg.isSet();

    serialDevice->println(String("Starting Web UI ") + !noAp ? "AP" : "STA");
    serialDevice->println("Press ESC to quit");
    startWebUi(!noAp); // MEMO: will quit when check(EscPress)

    return true;
}
#if !defined(LITE_VERSION)
uint32_t scanHostsCallback(cmd *c) {
    esp_netif_t *esp_netinterface = esp_netif_get_handle_from_ifkey("WIFI_STA_DEF");
    if (esp_netinterface == nullptr) {
        Serial.println("Failed to get netif handle\nTry connecting to a network first");
        return false;
    }

    ARPScanner{esp_netinterface};

    return true;
}

uint32_t snifferCallback(cmd *c) {
    sniffer_setup();

    return true;
}

uint32_t listenTCPCallback(cmd *c) {
    if (!wifiConnected) {
        Serial.println("Connect to a WiFi first.");
        return false;
    }

    listenTcpPort();

    return true;
}
#endif
/*
uint32_t responderCallback(cmd *c) {
    if (!wifiConnected) {
        Serial.println("Connect to a WiFi first.");
        return false;
    }

    responder();

    return true;
}
*/

void createWifiCommands(SimpleCLI *cli) {
    Command webuiCmd = cli->addCommand("webui", webuiCallback);
    webuiCmd.addFlagArg("noAp");

    Command wifiCmd = cli->addCommand("wifi", wifiCallback);
    wifiCmd.addPosArg("status");
    wifiCmd.addPosArg("ssid", "");
    wifiCmd.addPosArg("pwd", "");
    wifiCmd.addPosArg("arg2", ""); // optional 2nd feature arg (e.g. deauth_target AP bssid)
    wifiCmd.addFlagArg("hidden"); // companion API: `wifi scan -hidden`

    // Companion file API: `fs <verb> <path> [content]` (app Files screen).
    Command fsCmd = cli->addCommand("fs", fsCallback);
    fsCmd.addPosArg("verb");
    fsCmd.addPosArg("path", "");
    fsCmd.addPosArg("content", "");

#if !defined(LITE_VERSION)

    Command ScanHostsCmd = cli->addCommand("arp", scanHostsCallback);

    Command listenTCPCmd =
        cli->addCommand("listen", listenTCPCallback); // TODO: make possible to select port to open via Serial

    Command snifferCmd =
        cli->addCommand("sniffer", snifferCallback); // TODO: be able to exit from it from Serial

#endif
    // Command responderCmd = cli->addCommand("responder", responderCallback); TODO
}
