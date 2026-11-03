// User settings: the VPN settings of python-proton-vpn-api-core
// (core/settings/settings.py, deleted when signing out) and the GTK app's own
// configuration (auto connect, tray pins, start minimized).
//
// Settings are sparse, as in API core 6.0: settings.json only holds the values
// the user chose, and everything else follows the defaults, some of which depend
// on the plan (NetShield). Files that list every value (API core 5 and this port
// up to 0.1.0~alpha-3) read the same way, with every value counting as chosen.
#pragma once
#include "Json.h"
#include <string>
#include <vector>

namespace pvpn {

extern const char* const kProtocolWireGuard;     // "wireguard"
extern const char* const kProtocolOpenVpnUdp;    // "openvpn-udp"
extern const char* const kProtocolOpenVpnTcp;    // "openvpn-tcp"

enum KillSwitchSetting {
    kKillSwitchOff = 0,
    kKillSwitchStandard = 1,
    kKillSwitchAdvanced = 2,    // permanent
};

enum NetShieldLevel {
    kNetShieldOff = 0,
    kNetShieldMalware = 1,
    kNetShieldAdsTrackersMalware = 2,
};

struct Features {
    int netshield = kNetShieldOff;
    bool moderateNat = false;
    bool vpnAccelerator = true;
    bool portForwarding = false;

    static Features Default(int userTier);
    bool operator==(const Features& other) const;
};

// The values of Settings, as flags for Settings::chosen.
enum SettingKey {
    kSettingProtocol = 1 << 0,
    kSettingKillSwitch = 1 << 1,
    kSettingIpv6 = 1 << 2,
    kSettingCrashReports = 1 << 3,
    kSettingCustomDnsEnabled = 1 << 4,
    kSettingCustomDnsList = 1 << 5,
    kSettingNetShield = 1 << 6,
    kSettingModerateNat = 1 << 7,
    kSettingAccelerator = 1 << 8,
    kSettingPortForwarding = 1 << 9,
};

struct Settings {
    std::string protocol = kProtocolWireGuard;
    int killSwitch = kKillSwitchOff;
    bool customDnsEnabled = false;
    std::vector<std::string> customDns;
    bool ipv6 = true;
    bool anonymousCrashReports = true;
    Features features;
    // SettingKey flags of the values the user chose; the others are defaults.
    unsigned chosen = 0;

    static Settings Default(int userTier);
    // The stored values, with the defaults for the plan in place of the rest.
    static Settings FromJson(const Json& json, int userTier);
    // Sets the values the user did not choose to the defaults for the plan.
    void ApplyDefaults(int userTier);
    // Marks the values that differ from `before` as chosen.
    void MarkChanged(const Settings& before);
    // settings.json: only the chosen values.
    Json ToJson() const;
    // Every value, for display.
    Json ToFullJson() const;
};

struct AppConfig {
    // "" (off), "FASTEST", a server name ("NL#42") or a country code ("US").
    std::string connectAtStartup;
    bool startMinimized = false;
    std::vector<std::string> trayPinnedServers;

    static AppConfig FromJson(const Json& json);
    Json ToJson() const;
};

bool IsValidIpAddress(const std::string& text);
const char* ProtocolTitle(const std::string& protocol);

}  // namespace pvpn
