// The signed-in screen of the mobile presentation (air/OS Mobile, Mobile
// Kit), after the Proton VPN phone and tablet apps: a status page with the
// connection, a map of the servers and the Quick Connect / Disconnect button;
// countries with search and a drill-down to their cities and servers;
// profiles (the fastest server and favourites); and the settings as grouped
// tables. A phone shows one of them at a time with a tab bar at the bottom;
// a tablet keeps the status beside the other three. See docs/mobile.md.
#pragma once
#include "core/Account.h"
#include "core/Connector.h"
#include "core/ServerList.h"
#include <GroupView.h>
#include <memory>
#include <string>
#include <vector>

class BCardLayout;
class BMessageRunner;
class BStringView;
class VpnView;
class MobileStatusPanel;
class ConnectionStrip;

namespace BMobileKit {
class MetalBar;
class MetalButton;
class SearchField;
class SegmentedControl;
class TableView;
class TitleView;
class NavigationView;
}

// Selects a tab ("index": 0 status, 1 countries, 2 profiles, 3 settings).
const uint32 kMsgMobileTab = 'mTab';

class MobileVpnView : public BGroupView {
public:
    // The desktop VpnView keeps the free plan's Change server cooldown.
    explicit MobileVpnView(VpnView* desktop);
    ~MobileVpnView() override;

    void AttachedToWindow() override;
    void FrameResized(float width, float height) override;
    void MessageReceived(BMessage* message) override;

    void SetStatus(const pvpn::VpnStatus& status);
    void SetServers(std::shared_ptr<const pvpn::ServerList> servers, int userTier, bool rescope,
        const pvpn::ClientConfig& config);
    // After signing in again: back to the status (phone) or countries.
    void Reset();
    void AccountChanged();

private:
    enum Tab {
        kTabStatus,
        kTabCountries,
        kTabProfiles,
        kTabSettings,
        kTabCount
    };
    enum PageKind {
        kPageCountries,
        kPageCountry,
        kPageProfiles,
        kPageAddFavourite,
        kPageSettings,
        kPageChoice,
        kPageDns,
        kPageAutoConnect,
    };
    struct Page {
        PageKind kind;
        std::string argument;      // a country code, a choice
        std::string title;
        BMobileKit::TableView* table = nullptr;
        BView* view = nullptr;
    };

    void SetTablet(bool tablet);
    void SelectTab(int tab);
    void UpdateBars();
    void Push(int tab, Page page);
    void Back();
    Page* Top(int tab);
    void Refill(Page& page);
    void RefillAll();

    void FillCountries(BMobileKit::TableView* table);
    void FillSearch(BMobileKit::TableView* table, const std::string& text);
    void FillCountry(BMobileKit::TableView* table, const std::string& code);
    void FillProfiles(BMobileKit::TableView* table);
    void FillSettings(BMobileKit::TableView* table);
    void FillChoice(BMobileKit::TableView* table, const std::string& which);
    void FillDns(BMobileKit::TableView* table);
    void FillAutoConnect(BMobileKit::TableView* table);

    BView* MakeTablePage(const char* name, BMobileKit::TableView** table, BView* header = nullptr);
    BView* MakeEntryPage(const char* name, const char* label, const char* help, uint32 what,
        BMobileKit::TableView** table);
    void ApplyChoice(const std::string& which, const std::string& value);
    void ToggleSetting(const std::string& key);
    void ShowMore();
    void Toast(const char* text);
    std::vector<std::string> Favourites() const;
    void SetFavourites(const std::vector<std::string>& favourites);
    bool Connected() const;
    void UpdateChangeServer();

    VpnView* fDesktop;
    BMessageRunner* fTicker = nullptr;
    bool fTablet = false;
    bool fSized = false;
    int fTab = kTabStatus;
    int fLastListTab = kTabCountries;
    std::vector<Page> fStacks[kTabCount];
    bool fEditingFavourites = false;
    std::string fSearchText;

    BGroupView* fLeft;
    BMobileKit::MetalBar* fLeftBar;
    MobileStatusPanel* fPanel;
    BGroupView* fRight;
    BMobileKit::MetalBar* fRightBar;
    BMobileKit::MetalButton* fBack;
    BMobileKit::TitleView* fTitle;
    BMobileKit::SegmentedControl* fTabletTabs;
    BMobileKit::MetalButton* fAction;
    BView* fCards;
    BCardLayout* fCardLayout;
    BMobileKit::NavigationView* fNavs[kTabCount];
    BMobileKit::SearchField* fSearch;
    ConnectionStrip* fStrip;
    BMobileKit::MetalBar* fBottomBar;
    BMobileKit::SegmentedControl* fPhoneTabs;

    pvpn::VpnStatus fStatus;
    std::shared_ptr<const pvpn::ServerList> fServers;
    int fTier = 0;
    bool fRescope = false;
    pvpn::ClientConfig fConfig;
};
