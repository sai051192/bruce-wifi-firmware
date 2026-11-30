#include "wifi_api.h"
#include <ArduinoJson.h>
#include <globals.h>

// Attack entrypoints defined in modules/wifi/wifi_atks.cpp (not in its header).
#if !defined(LITE_VERSION)
extern void beaconSpamSingle(String baseSSID);
extern char *randomSSID();
#endif

// Features the runner can start. Extend as each phase lands.
static bool isKnownFeature(const String &f) {
#if !defined(LITE_VERSION)
    return f == "beacon_spam";
#else
    return false;
#endif
}

volatile bool wifiApiActive = false;
static String s_feature, s_arg1, s_arg2;
static String s_running = "";
static TaskHandle_t s_task = NULL;

static void wifiApiTaskRunner(void *pv) {
    EscPress = false;
    returnToMenu = false;
    s_running = s_feature;

#if !defined(LITE_VERSION)
    if (s_feature == "beacon_spam") {
        // arg1 = SSID to broadcast; empty -> a random one. Loops until EscPress.
        if (s_arg1 != "") beaconSpamSingle(s_arg1);
        else beaconSpamSingle(String(randomSSID()));
    }
#endif

    s_running = "";
    wifiApiActive = false;
    s_task = NULL;
    vTaskDelete(NULL);
}

bool wifiApiStart(const String &feature, const String &a1, const String &a2) {
    if (wifiApiActive) return false; // one feature owns the radio at a time
    if (!isKnownFeature(feature)) return false;
    s_feature = feature;
    s_arg1 = a1;
    s_arg2 = a2;
    wifiApiActive = true;
    if (xTaskCreatePinnedToCore(wifiApiTaskRunner, "wifiapi", 8192, NULL, 1, &s_task, 1) != pdPASS) {
        wifiApiActive = false;
        return false;
    }
    return true;
}

void wifiApiStop() {
    EscPress = true;
    returnToMenu = true;
}

bool wifiApiActiveFlag() { return wifiApiActive; }

String wifiApiStatusJson() {
    JsonDocument doc;
    doc["state"] = wifiApiActive ? "running" : "idle";
    if (wifiApiActive && s_running != "") doc["feature"] = s_running;
    String out;
    serializeJson(doc, out);
    return out;
}
