#include "settings_commands.h"
#include <globals.h>
#if !defined(LITE_VERSION)
#include "core/settings.h" // enableBLEAPI()
// Companion: toggle the BLE companion API from the serial link. It is OFF by
// default at boot (ble_api_enabled=false) and there was no non-UI way to turn
// it on; this lets a USB-connected host enable BLE so the app can then link
// over BLE. enableBLEAPI() repoints serialDevice to the BLE pipe, so the ack is
// printed to USB Serial directly (the normal reply would go out over BLE).
uint32_t bleApiCallback(cmd *c) {
    // Use the NON-blocking enable: enableBLEAPI() ends with a waitKeyPress banner
    // that would wedge this serial-commands task (so BLE RX is received but never
    // processed). setBLEAPIEnabled(true) does the stack setup + flag only.
    Serial.println("\nOK ble_api enabling (non-blocking; heap prints follow)");
    setBLEAPIEnabled(true);
    return true;
}
#endif

uint32_t settingsCallback(cmd *c) {
    Command cmd(c);

    Argument setting_name_arg = cmd.getArgument("setting_name");
    Argument setting_value_arg = cmd.getArgument("setting_value");
    String setting_name = setting_name_arg.getValue();
    String setting_value = setting_value_arg.getValue();
    setting_name.trim();
    setting_value.trim();

    JsonDocument jsonDoc = bruceConfig.toJson();
    JsonObject setting = jsonDoc.as<JsonObject>();

    if (setting_name.length() == 0 && setting_value.length() == 0) {
        // no args, just prints current config
        serializeJsonPretty(jsonDoc, Serial);
        serialDevice->println("");
        return true;
    }

    // Pin/device settings live in bruceConfigPins, which is not part of
    // bruceConfig.toJson(); handle them before the bruceConfig whitelist check
    // below (otherwise they are wrongly rejected as "Invalid field name").
    {
        bool isPinField = true;
        if (setting_name == "bleName") bruceConfigPins.setBleName(setting_value);
        else if (setting_name == "irTx") bruceConfigPins.setIrTxPin(setting_value.toInt());
        else if (setting_name == "irTxRepeats")
            bruceConfigPins.setIrTxRepeats(static_cast<uint8_t>(setting_value.toInt()));
        else if (setting_name == "irRx") bruceConfigPins.setIrRxPin(setting_value.toInt());
        else if (setting_name == "rfTx") bruceConfigPins.setRfTxPin(setting_value.toInt());
        else if (setting_name == "rfRx") bruceConfigPins.setRfRxPin(setting_value.toInt());
        else if (setting_name == "rfModule")
            bruceConfigPins.setRfModule(static_cast<RFModules>(setting_value.toInt()));
        else if (setting_name == "rfFreq") bruceConfigPins.setRfFreq(setting_value.toFloat());
        else if (setting_name == "rfFxdFreq") bruceConfigPins.setRfFxdFreq(setting_value.toInt());
        else if (setting_name == "rfScanRange") bruceConfigPins.setRfScanRange(setting_value.toInt());
        else if (setting_name == "rfidModule")
            bruceConfigPins.setRfidModule(static_cast<RFIDModules>(setting_value.toInt()));
        else isPinField = false;
        if (isPinField) {
            serialDevice->println(setting_name + " = " + setting_value);
            return true;
        }
    }

    if (setting[setting_name].isNull()) {
        serialDevice->println("Invalid field name: " + setting_name);
        return false;
    }

    if (setting_value.length() == 0) {
        serialDevice->print(setting_name + " = ");
        serialDevice->println(setting[setting_name].as<String>());
        return true;
    }

    // TODO: improve this logic and move to BruceConfig
    if (setting_name == "priColor") bruceConfig.setUiColor(setting_value.toInt());
    if (setting_name == "rot") bruceConfigPins.setRotation(setting_value.toInt());
    if (setting_name == "dimmerSet") bruceConfig.setDimmer(setting_value.toInt());
    if (setting_name == "bright") bruceConfig.setBright(setting_value.toInt());
    if (setting_name == "tmz") bruceConfig.setTmz(setting_value.toFloat());
    if (setting_name == "soundEnabled") bruceConfig.setSoundEnabled(setting_value.toInt());
    if (setting_name == "wifiAtStartup") bruceConfig.setWifiAtStartup(setting_value.toInt());
    if (setting_name == "webUI") {
        bruceConfig.setWebUICreds(
            setting_value.substring(0, setting_value.indexOf(",")),
            setting_value.substring(setting_value.indexOf(",") + 1)
        );
    }
    if (setting_name == "wifiAp") {
        bruceConfig.setWifiApCreds(
            setting_value.substring(0, setting_value.indexOf(",")),
            setting_value.substring(setting_value.indexOf(",") + 1)
        );
    }
    if (setting_name == "wifi") {
        bruceConfig.addWifiCredential(
            setting_value.substring(0, setting_value.indexOf(",")),
            setting_value.substring(setting_value.indexOf(",") + 1)
        );
    }
    if (setting_name == "wigleBasicToken") bruceConfig.setWigleBasicToken(setting_value);
    if (setting_name == "wdgwarsApiKey") bruceConfig.setWdgwarsApiKey(setting_value);
    if (setting_name == "devMode") bruceConfig.setDevMode(setting_value.toInt());
    if (setting_name == "disabledMenus") bruceConfig.addDisabledMenu(setting_value);

    return true;
}

uint32_t factoryResetCallback(cmd *c) {
    bruceConfig.factoryReset();
    serialDevice->println("Factory reset done");
    return true;
}

void createSettingsCommands(SimpleCLI *cli) {
    cli->addCommand("factory_reset", factoryResetCallback);
#if !defined(LITE_VERSION)
    cli->addCommand("ble_api", bleApiCallback); // toggle BLE companion API from serial
#endif

    Command cmd = cli->addCommand("set/tings", settingsCallback);
    cmd.addPosArg("setting_name", "");
    cmd.addPosArg("setting_value", "");
}
