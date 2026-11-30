#ifndef __WIFI_API_H__
#define __WIFI_API_H__

#include <Arduino.h>

// Companion-API attack runner.
//
// The WiFi attack functions block until EscPress and own the TFT, so they
// cannot run inside the serial-command handler (that would wedge the command
// channel and deadlock `stop`). Instead each runs on a dedicated FreeRTOS task
// while the main loop yields without drawing — the same background pattern the
// JS interpreter uses. `stop` sets EscPress, which the attack loop polls.
//
// Reachable identically over USB serial and the BLE NUS pipe.

// Start a feature on the runner task. Returns false if unknown or already busy.
bool wifiApiStart(const String &feature, const String &arg1, const String &arg2);

// Signal the running feature to stop (sets EscPress / returnToMenu).
void wifiApiStop();

// True while a feature is running (the main loop yields on this).
bool wifiApiActiveFlag();

// {"state":"idle"} or {"state":"running","feature":"..."}.
String wifiApiStatusJson();

#endif
