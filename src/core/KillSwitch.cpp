#include "KillSwitch.h"
#include "Network.h"
#include "Util.h"
#include <sys/socket.h>
#include <unistd.h>
#include <vector>

namespace pvpn {

namespace {

const char* const kHalves[] = {"0.0.0.0/1", "128.0.0.0/1"};
const char* const kHalves6[] = {"::/1", "8000::/1"};
const char kLimitedBroadcast[] = "255.255.255.255";

}  // namespace


struct RouteKillSwitch::Private {
    TunDevice blackhole;
    std::vector<Route> routes;
    Route bypass;
    bool haveBypass = false;
    Route broadcast;
    bool haveBroadcast = false;

    void UpdateBroadcastRoute();
};


// DHCP: limited broadcasts (255.255.255.255) never leave the local link, so
// they may go out through the real interface. Haiku's DHCP client binds its
// socket to the device only for its first request; the requests after a
// reboot or link change (INIT-REBOOT) and when renewing fails (REBINDING), as
// well as the replies of a DHCP server on this machine, are broadcast through
// the routing table, and the 128.0.0.0/1 half would swallow them. API core
// 5.8.8 lets DHCP server broadcasts past the Linux kill switch for the same
// reason (its client traffic was allowed already).
void RouteKillSwitch::Private::UpdateBroadcastRoute()
{
    std::string error;
    Route original;
    if (!FindDefaultRoute(original))
        return;
    if (haveBroadcast) {
        if (broadcast.interface == original.interface)
            return;
        DeleteRoute(broadcast, error);
        haveBroadcast = false;
    }
    Route route;
    route.interface = original.interface;
    route.destination = kLimitedBroadcast;
    route.prefix = 32;
    // A permanent kill switch of an earlier run may have left it in place.
    std::vector<Route> routes;
    bool present = false;
    if (ListRoutes(routes, AF_INET)) {
        for (const Route& existing : routes) {
            if (existing.destination == kLimitedBroadcast && existing.prefix == 32
                && existing.interface == route.interface)
                present = true;
        }
    }
    if (present || AddRoute(route, error)) {
        broadcast = route;
        haveBroadcast = true;
    }
}


RouteKillSwitch::RouteKillSwitch(const std::string& stateFile)
    :
    fStateFile(stateFile),
    fPrivate(new Private)
{
}


namespace {

// The state file: "permanent" or "standard", then the blackhole interface.
bool ReadState(const std::string& path, bool& permanent, std::string& interface)
{
    std::string contents;
    if (!ReadFile(path, contents))
        return false;
    std::vector<std::string> lines = Split(contents, '\n');
    permanent = Trim(lines[0]) == "permanent";
    interface = lines.size() > 1 ? Trim(lines[1]) : "";
    return true;
}

}  // namespace


RouteKillSwitch::~RouteKillSwitch()
{
    // A permanent kill switch outlives the app: its routes stay on the
    // blackhole interface, which keeps existing once our descriptor closes.
    bool permanent = false;
    std::string interface;
    if (!ReadState(fStateFile, permanent, interface) || !permanent)
        Disable();
    else
        fPrivate->blackhole.Release();
    delete fPrivate;
}


bool RouteKillSwitch::Enable(const std::string& serverIp, bool permanent)
{
    std::string error;
    if (!fEnabled) {
        bool wasPermanent;
        std::string previous;
        // Take over the interface a previous run left behind.
        if (!ReadState(fStateFile, wasPermanent, previous) || previous.empty()
            || !fPrivate->blackhole.OpenExisting(previous, error)) {
            if (!fPrivate->blackhole.Open(error))
                return false;
        }
        // Routes need an addressed interface; nothing is ever read from it,
        // so whatever is routed there is dropped.
        fPrivate->blackhole.SetAddress("10.255.255.254", 32, "", error);
        fPrivate->blackhole.Up(error);
        for (const char* half : kHalves) {
            Route route;
            route.interface = fPrivate->blackhole.Name();
            ParseCidr(half, route.destination, route.prefix);
            if (AddRoute(route, error))
                fPrivate->routes.push_back(route);
        }
        Route default6;
        if (FindDefaultRoute6(default6)) {
            for (const char* half : kHalves6) {
                Route route;
                route.interface = fPrivate->blackhole.Name();
                ParseCidr(half, route.destination, route.prefix);
                if (AddRoute(route, error))
                    fPrivate->routes.push_back(route);
            }
        }
        fEnabled = true;
    }
    // Enable runs again for every connection and settings change, which also
    // covers a default route that only appeared later (DHCP at boot).
    fPrivate->UpdateBroadcastRoute();
    // Only the VPN server stays reachable through the real gateway.
    if (serverIp != fServerIp) {
        if (fPrivate->haveBypass) {
            DeleteRoute(fPrivate->bypass, error);
            fPrivate->haveBypass = false;
        }
        Route original;
        if (!serverIp.empty() && FindDefaultRoute(original)) {
            Route bypass;
            bypass.interface = original.interface;
            bypass.destination = serverIp;
            bypass.prefix = 32;
            if (original.gateway != serverIp)
                bypass.gateway = original.gateway;
            if (AddRoute(bypass, error)) {
                fPrivate->bypass = bypass;
                fPrivate->haveBypass = true;
            }
        }
        fServerIp = serverIp;
    }
    WriteFile(fStateFile, std::string(permanent ? "permanent" : "standard") + "\n"
        + fPrivate->blackhole.Name() + "\n", 0644);
    return true;
}


void RouteKillSwitch::RemoveRoutes()
{
    std::string error;
    for (auto it = fPrivate->routes.rbegin(); it != fPrivate->routes.rend(); ++it)
        DeleteRoute(*it, error);
    fPrivate->routes.clear();
    if (fPrivate->haveBypass) {
        DeleteRoute(fPrivate->bypass, error);
        fPrivate->haveBypass = false;
    }
    if (fPrivate->haveBroadcast) {
        DeleteRoute(fPrivate->broadcast, error);
        fPrivate->haveBroadcast = false;
    }
}


void RouteKillSwitch::Disable()
{
    unlink(fStateFile.c_str());
    if (!fEnabled)
        return;
    RemoveRoutes();
    fPrivate->blackhole.Close();
    fEnabled = false;
    fServerIp.clear();
}


void RouteKillSwitch::Restore()
{
    bool permanent = false;
    std::string interface;
    if (!ReadState(fStateFile, permanent, interface))
        return;
    if (permanent) {
        Enable("", true);
        return;
    }
    // A standard kill switch left over from a crash: remove its interface.
    std::string error;
    if (!interface.empty() && fPrivate->blackhole.OpenExisting(interface, error))
        fPrivate->blackhole.Close();
    unlink(fStateFile.c_str());
}

}  // namespace pvpn
