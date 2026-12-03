#ifndef ARP_SCANNER_H
#define ARP_SCANNER_H
#if !defined(LITE_VERSION)
#include "Arduino.h"
#include "IPAddress.h"
#include "modules/wifi/scan_hosts.h"
#include "stdint.h"
#include <set>
#include <vector>

class ARPScanner {
private:
    esp_netif_t *esp_net_interface;
    TickType_t arpRequestDelay =
        20u / portTICK_PERIOD_MS; // can be relatively low, helps to not overwhelm the stream

    void setup();
    void readArpTableETH(netif *iface);
    IPAddress gateway;

    std::vector<Host> hostslist_eth;
    bool scanOnly = false; // headless companion-API sweep: skip the interactive menu
    void afterScanOptions(const Host &host);
    bool macStringToByteArray(const std::string &macStr, uint8_t macArray[6]);

public:
    ARPScanner() {};
    ARPScanner(esp_netif_t *esp_net_interface, bool scanOnly = false);
    ~ARPScanner();

    // Companion API: the hosts found by the sweep, so `wifi hosts` can serialize
    // them to JSON (the on-screen scan still renders to the TFT as before).
    const std::vector<Host> &getHosts() const { return hostslist_eth; }
};

void run_arp_scanner();
#endif // ARP_SCANNER_H
#endif
