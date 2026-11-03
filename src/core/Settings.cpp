#include "Settings.h"
#include "Util.h"
#include <arpa/inet.h>

namespace pvpn {

const char* const kProtocolWireGuard = "wireguard";
const char* const kProtocolOpenVpnUdp = "openvpn-udp";
const char* const kProtocolOpenVpnTcp = "openvpn-tcp";


Features Features::Default(int userTier)
{
    Features features;
    features.netshield = userTier < 1 ? kNetShieldOff : kNetShieldMalware;
    return features;
}


bool Features::operator==(const Features& other) const
{
    return netshield == other.netshield && moderateNat == other.moderateNat
        && vpnAccelerator == other.vpnAccelerator && portForwarding == other.portForwarding;
}


Settings Settings::Default(int userTier)
{
    Settings settings;
    settings.ApplyDefaults(userTier);
    return settings;
}


void Settings::ApplyDefaults(int userTier)
{
    // API core 6.1 makes Proton's own protocol (protun, a NetworkManager plugin)
    // the default for free users when it is installed and the
    // LinuxProtunDefaultForFree flag is on. There is no protun on Haiku, so
    // WireGuard stays the default for every plan, as when the plugin is missing.
    Settings defaults;
    Features features = Features::Default(userTier);
    if (!(chosen & kSettingProtocol))
        protocol = defaults.protocol;
    if (!(chosen & kSettingKillSwitch))
        killSwitch = defaults.killSwitch;
    if (!(chosen & kSettingIpv6))
        ipv6 = defaults.ipv6;
    if (!(chosen & kSettingCrashReports))
        anonymousCrashReports = defaults.anonymousCrashReports;
    if (!(chosen & kSettingCustomDnsEnabled))
        customDnsEnabled = defaults.customDnsEnabled;
    if (!(chosen & kSettingCustomDnsList))
        customDns = defaults.customDns;
    if (!(chosen & kSettingNetShield))
        this->features.netshield = features.netshield;
    if (!(chosen & kSettingModerateNat))
        this->features.moderateNat = features.moderateNat;
    if (!(chosen & kSettingAccelerator))
        this->features.vpnAccelerator = features.vpnAccelerator;
    if (!(chosen & kSettingPortForwarding))
        this->features.portForwarding = features.portForwarding;
}


void Settings::MarkChanged(const Settings& before)
{
    if (protocol != before.protocol)
        chosen |= kSettingProtocol;
    if (killSwitch != before.killSwitch)
        chosen |= kSettingKillSwitch;
    if (ipv6 != before.ipv6)
        chosen |= kSettingIpv6;
    if (anonymousCrashReports != before.anonymousCrashReports)
        chosen |= kSettingCrashReports;
    if (customDnsEnabled != before.customDnsEnabled)
        chosen |= kSettingCustomDnsEnabled;
    if (customDns != before.customDns)
        chosen |= kSettingCustomDnsList;
    if (features.netshield != before.features.netshield)
        chosen |= kSettingNetShield;
    if (features.moderateNat != before.features.moderateNat)
        chosen |= kSettingModerateNat;
    if (features.vpnAccelerator != before.features.vpnAccelerator)
        chosen |= kSettingAccelerator;
    if (features.portForwarding != before.features.portForwarding)
        chosen |= kSettingPortForwarding;
}


Settings Settings::FromJson(const Json& json, int userTier)
{
    Settings settings;
    if (json.is_object()) {
        // A value counts as chosen when it is stored (and not null) and usable.
        std::string protocol = JsonString(json, "protocol");
        if (protocol == kProtocolWireGuard || protocol == kProtocolOpenVpnUdp
            || protocol == kProtocolOpenVpnTcp) {
            settings.protocol = protocol;
            settings.chosen |= kSettingProtocol;
        }
        if (JsonMember(json, "killswitch") != nullptr) {
            int killSwitch = (int)JsonInt(json, "killswitch", kKillSwitchOff);
            if (killSwitch >= kKillSwitchOff && killSwitch <= kKillSwitchAdvanced) {
                settings.killSwitch = killSwitch;
                settings.chosen |= kSettingKillSwitch;
            }
        }
        const Json& dns = JsonObject(json, "custom_dns");
        if (JsonMember(dns, "enabled") != nullptr) {
            settings.customDnsEnabled = JsonBool(dns, "enabled", false);
            settings.chosen |= kSettingCustomDnsEnabled;
        }
        if (JsonMember(dns, "ip_list") != nullptr) {
            for (const Json& entry : JsonArray(dns, "ip_list")) {
                std::string ip = entry.is_string() ? entry.get<std::string>()
                    : JsonString(entry, "ip");
                if (IsValidIpAddress(ip))
                    settings.customDns.push_back(ip);
            }
            settings.chosen |= kSettingCustomDnsList;
        }
        if (JsonMember(json, "ipv6") != nullptr) {
            settings.ipv6 = JsonBool(json, "ipv6", true);
            settings.chosen |= kSettingIpv6;
        }
        if (JsonMember(json, "anonymous_crash_reports") != nullptr) {
            settings.anonymousCrashReports = JsonBool(json, "anonymous_crash_reports", true);
            settings.chosen |= kSettingCrashReports;
        }
        const Json& features = JsonObject(json, "features");
        if (JsonMember(features, "netshield") != nullptr) {
            settings.features.netshield = (int)JsonInt(features, "netshield", kNetShieldOff);
            settings.chosen |= kSettingNetShield;
        }
        if (JsonMember(features, "moderate_nat") != nullptr) {
            settings.features.moderateNat = JsonBool(features, "moderate_nat", false);
            settings.chosen |= kSettingModerateNat;
        }
        if (JsonMember(features, "vpn_accelerator") != nullptr) {
            settings.features.vpnAccelerator = JsonBool(features, "vpn_accelerator", true);
            settings.chosen |= kSettingAccelerator;
        }
        if (JsonMember(features, "port_forwarding") != nullptr) {
            settings.features.portForwarding = JsonBool(features, "port_forwarding", false);
            settings.chosen |= kSettingPortForwarding;
        }
    }
    settings.ApplyDefaults(userTier);
    return settings;
}


namespace {

Json DnsList(const std::vector<std::string>& ips)
{
    Json list = Json::array();
    for (const std::string& ip : ips)
        list.push_back({{"ip", ip}, {"enabled", true}});
    return list;
}

}  // namespace


Json Settings::ToJson() const
{
    Json json = Json::object();
    if (chosen & kSettingProtocol)
        json["protocol"] = protocol;
    if (chosen & kSettingKillSwitch)
        json["killswitch"] = killSwitch;
    if (chosen & kSettingIpv6)
        json["ipv6"] = ipv6;
    if (chosen & kSettingCrashReports)
        json["anonymous_crash_reports"] = anonymousCrashReports;
    Json dns = Json::object();
    if (chosen & kSettingCustomDnsEnabled)
        dns["enabled"] = customDnsEnabled;
    if (chosen & kSettingCustomDnsList)
        dns["ip_list"] = DnsList(customDns);
    if (!dns.empty())
        json["custom_dns"] = dns;
    Json features = Json::object();
    if (chosen & kSettingNetShield)
        features["netshield"] = this->features.netshield;
    if (chosen & kSettingModerateNat)
        features["moderate_nat"] = this->features.moderateNat;
    if (chosen & kSettingAccelerator)
        features["vpn_accelerator"] = this->features.vpnAccelerator;
    if (chosen & kSettingPortForwarding)
        features["port_forwarding"] = this->features.portForwarding;
    if (!features.empty())
        json["features"] = features;
    return json;
}


Json Settings::ToFullJson() const
{
    return Json{{"protocol", protocol}, {"killswitch", killSwitch},
        {"custom_dns", {{"enabled", customDnsEnabled}, {"ip_list", DnsList(customDns)}}},
        {"ipv6", ipv6}, {"anonymous_crash_reports", anonymousCrashReports},
        {"features", {{"netshield", features.netshield}, {"moderate_nat", features.moderateNat},
            {"vpn_accelerator", features.vpnAccelerator},
            {"port_forwarding", features.portForwarding}}}};
}


AppConfig AppConfig::FromJson(const Json& json)
{
    AppConfig config;
    config.connectAtStartup = ToUpper(Trim(JsonString(json, "connect_at_app_startup")));
    if (config.connectAtStartup == "OFF")
        config.connectAtStartup.clear();
    config.startMinimized = JsonBool(json, "start_app_minimized");
    for (const Json& pin : JsonArray(json, "tray_pinned_servers")) {
        if (pin.is_string() && !Trim(pin.get<std::string>()).empty())
            config.trayPinnedServers.push_back(ToUpper(Trim(pin.get<std::string>())));
    }
    return config;
}


Json AppConfig::ToJson() const
{
    return Json{{"connect_at_app_startup", connectAtStartup.empty() ? Json() : Json(connectAtStartup)},
        {"start_app_minimized", startMinimized}, {"tray_pinned_servers", trayPinnedServers}};
}


bool IsValidIpAddress(const std::string& text)
{
    unsigned char buffer[16];
    return inet_pton(AF_INET, text.c_str(), buffer) == 1
        || inet_pton(AF_INET6, text.c_str(), buffer) == 1;
}


const char* ProtocolTitle(const std::string& protocol)
{
    if (protocol == kProtocolOpenVpnUdp)
        return "OpenVPN (UDP)";
    if (protocol == kProtocolOpenVpnTcp)
        return "OpenVPN (TCP)";
    return "WireGuard";
}

}  // namespace pvpn
