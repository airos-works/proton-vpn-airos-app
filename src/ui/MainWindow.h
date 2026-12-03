// The main window: a menu bar (the GTK app's header menu, plus a Connection
// menu), the notification bar, and one of the login, two-factor, loading or
// VPN screens.
#pragma once
#include "Widgets.h"
#include "core/Account.h"
#include "core/Connector.h"
#include "core/ServerList.h"
#include <Window.h>
#include <memory>

class BCardLayout;
class BMenuBar;
class BMenuItem;
class LoadingView;
class LoginView;
class MobileVpnView;
class TwoFactorView;
class VpnView;
namespace BMobileKit { class MetalBar; }

class MainWindow : public BWindow {
public:
    MainWindow(BRect frame);

    bool QuitRequested() override;
    void MessageReceived(BMessage* message) override;
    void MenusBeginning() override;

    void ShowLogin(bool killSwitchBlocking, const char* username = "");
    void ShowTwoFactor();
    void ShowLoading(const char* text);
    void ShowVpn();
    bool ShowingVpn() const;
    void Notify(const char* text, NotificationKind kind = kNotificationError,
        bigtime_t duration = 10000000);
    void LoginFinished(bool success);
    void TwoFactorFinished(bool success);
    void SetKillSwitchBlocking(bool blocking);

    void SetStatus(const pvpn::VpnStatus& status);
    void SetServers(std::shared_ptr<const pvpn::ServerList> servers, int userTier, bool rescope,
        const pvpn::ClientConfig& config);
    VpnView* Vpn() const { return fVpn; }
    void AccountChanged();

    // air/OS Mobile: the touch layout (MobileView) instead of the menu bar
    // and the desktop VPN screen; the same window, status and server list.
    void SetMobileView(bool mobile);
    bool IsMobileView() const { return fMobile; }
    // The frame to remember: the desktop one while the shell has the window.
    BRect DesktopFrame() const;

private:
    void ShowCard();

    BCardLayout* fCards;
    NotificationBar* fNotification;
    LoginView* fLogin;
    TwoFactorView* fTwoFactor;
    LoadingView* fLoading;
    VpnView* fVpn;
    BMenuItem* fSettingsItem;
    BMenuItem* fSignOutItem;
    BMenuItem* fConnectItem;
    BMenuItem* fDisconnectItem;
    BMenuItem* fFindItem;
    BMenuItem* fRefreshItem;
    pvpn::VpnStatus fStatus;
    BMenuBar* fMenuBar;
    BMobileKit::MetalBar* fMobileBar;
    MobileVpnView* fMobileVpn = nullptr;
    bool fMobile = false;
    bool fShowingVpn = false;
    BRect fDesktopFrame;
    std::shared_ptr<const pvpn::ServerList> fServers;
    int fTier = 0;
    bool fRescope = false;
    pvpn::ClientConfig fConfig;
};
