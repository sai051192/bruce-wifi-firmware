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

// Synchronously stop the running feature: signal it (EscPress/returnToMenu) and
// block until its task has actually exited, so the next radio op never overlaps a
// still-running task. Bounded (~3s) so a wedged feature can't wedge stop itself.
void wifiApiStop();

// The single gate every radio op (scan/connect/start) passes through: stop any
// running feature (above), then confirm there's enough contiguous DMA to bring
// Wi-Fi up. Returns false if memory is too low — caller should reply ERR rather
// than touch the radio (bringing a radio op up without headroom half-inits the
// driver and hangs the next op). See core/radio_mem.h.
bool radioPrepareForOp();

// True while a feature is running (the main loop yields on this).
bool wifiApiActiveFlag();

// True once wifiApiStop() has asked the running feature to stop. Feature loops
// poll THIS (not EscPress/returnToMenu, which the menu loop clears every frame)
// so a headless attack actually stops when asked.
bool wifiApiStopRequested();

// {"state":"idle"} or {"state":"running","feature":"..."}.
String wifiApiStatusJson();

// Emit an `EVT {"feature","sent"}` counter line for the running feature on the
// shared serial/BLE stream. The main loop calls this ~1s while a feature runs so
// the companion app gets live frame/packet/handshake/ARP counts (the attack loop
// blocks the runner task, so it can't emit its own). No-op when idle.
void wifiApiEmitTelemetry();

#endif
