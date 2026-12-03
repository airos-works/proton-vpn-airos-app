#include "MobileView.h"
#include "App.h"
#include "Icons.h"
#include "MainWindow.h"
#include "Messages.h"
#include "SettingsWindow.h"
#include "StatusView.h"
#include "VpnView.h"
#include "Widgets.h"
#include "core/Countries.h"
#include "core/Settings.h"
#include "core/Util.h"
#include "mobile-kit/MobileKit.h"
#include <Alert.h>
#include <CardLayout.h>
#include <Clipboard.h>
#include <Invoker.h>
#include <LayoutBuilder.h>
#include <MessageRunner.h>
#include <ScrollBar.h>
#include <StringView.h>
#include <TextControl.h>
#include <Window.h>
#include <algorithm>
#include <cmath>
#include <map>
#include <set>
#include <thread>

using namespace pvpn;
namespace mk = BMobileKit;

namespace {

enum {
    kMobTab = kMsgMobileTab,      // "index" (phone tabs: status first)
    kMobTabletTab = 'mTbt',       // "index" (tablet tabs: countries first)
    kMobBack = 'mBck',
    kMobAction = 'mAct',
    kMobMore = 'mMor',
    kMobSearch = 'mSrc',          // "text"
    kMobOpenCountry = 'mOcy',     // "code"
    kMobForward = 'mFwd',         // "message": a command for the window
    kMobConnectCode = 'mCcd',     // "code"
    kMobUpgrade = 'mUpg',
    kMobLocked = 'mLck',          // "text": why the row cannot change now
    kMobToggle = 'mTgl',          // "key"
    kMobOpenChoice = 'mOch',      // "which"
    kMobChoice = 'mCho',          // "which", "value"
    kMobConfirmed = 'mCnf',       // BAlert reply: "which", "value"
    kMobOpenPage = 'mOpg',        // "page" (PageKind)
    kMobEntry = 'mEnt',           // a text page's Add/Set
    kMobRemoveDns = 'mRdn',       // "ip"
    kMobRemoveFavourite = 'mRfv', // "code"
    kMobOpenUrl = 'mUrl',         // "url"
    kMobRefreshAccount = 'mRac',
    kMobAccountRefreshed = 'mRad',
    kMobPortCopied = 'mPcp',
    kMobTick = 'mTck',
    kMobSpin = 'mSpn',
};

const char kPricingUrl[] = "https://protonvpn.com/pricing";
const char kUpgradeUrl[] = "https://account.protonvpn.com/";

const char* const kNetShieldTitles[] = {
    "Off",
    "Block malware",
    "Block ads, trackers and malware",
};

struct Choice {
    const char* value;
    const char* title;
};

const Choice kProtocolChoices[] = {
    {"wireguard", "WireGuard"},
    {"openvpn-udp", "OpenVPN (UDP)"},
    {"openvpn-tcp", "OpenVPN (TCP)"},
};

const Choice kKillModeChoices[] = {
    {"standard", "Standard"},
    {"advanced", "Advanced"},
};

Client& TheClient()
{
    return ProtonApp::Get()->Client();
}


bool Busy(const VpnStatus& status)
{
    return status.state == VpnState::Connecting || status.state == VpnState::Disconnecting
        || (status.state == VpnState::Disconnected && status.reconnecting);
}


BMessage* Forward(BMessage* command)
{
    BMessage* message = new BMessage(kMobForward);
    message->AddMessage("message", command);
    delete command;
    return message;
}


BMessage* Upgrade()
{
    return new BMessage(kMobUpgrade);
}


BMessage* Locked(const char* text)
{
    BMessage* message = new BMessage(kMobLocked);
    message->AddString("text", text);
    return message;
}


std::string FeatureText(uint32 features, bool smartRouting)
{
    std::vector<std::string> parts;
    if (features & kFeatureSecureCore)
        parts.push_back("Secure Core");
    if (features & kFeatureP2P)
        parts.push_back("P2P");
    if (features & kFeatureTor)
        parts.push_back("Tor");
    if (smartRouting)
        parts.push_back("Smart routing");
    return Join(parts, " \xC2\xB7 ");
}


std::string Joined(const std::string& a, const std::string& b)
{
    if (a.empty())
        return b;
    if (b.empty())
        return a;
    return a + " \xC2\xB7 " + b;
}


rgb_color LoadColor(int load)
{
    if (load > 90)
        return DangerColor();
    if (load > 75)
        return WarningColor();
    return SuccessColor();
}


// The MobileVpnView a panel or strip belongs to.
BMessenger OwnerOf(BView* view)
{
    for (BView* parent = view->Parent(); parent != nullptr; parent = parent->Parent()) {
        if (dynamic_cast<MobileVpnView*>(parent) != nullptr)
            return BMessenger(parent);
    }
    return BMessenger();
}


// A server: its name and features, with a load bar and percentage at the
// right, as the Proton apps show them.
class ServerTableRow : public mk::TableRow {
public:
    ServerTableRow(const char* title, const char* detail, BMessage* message, int load)
        : TableRow(title, detail, message), fLoad(load)
    {
    }

    void DrawItem(BView* owner, BRect frame, bool complete) override
    {
        float unit = be_plain_font->Size();
        float width = fLoad >= 0 ? unit * 6.5f : 0;
        BRect text = frame;
        text.right -= width;
        TableRow::DrawItem(owner, text, complete);
        if (fLoad < 0)
            return;
        BRect area(text.right + 1, frame.top, frame.right, frame.bottom);
        owner->PushState();
        rgb_color background = ui_color(B_LIST_BACKGROUND_COLOR);
        rgb_color color = ui_color(B_LIST_ITEM_TEXT_COLOR);
        if (IsSelected()) {
            const mk::Skin& skin = mk::CurrentSkin();
            mk::FillGradient(owner, area, skin.fillTop, skin.fillBottom);
            color = make_color(255, 255, 255);
        } else {
            owner->SetHighColor(background);
            owner->FillRect(area);
        }
        owner->SetHighColor(Icons::Mix(background, ui_color(B_LIST_ITEM_TEXT_COLOR), 0.16f));
        owner->StrokeLine(area.LeftBottom(), area.RightBottom());
        float middle = floorf((area.top + area.bottom) / 2);
        std::string percent = std::to_string(std::max(0, std::min(fLoad, 100))) + "%";
        owner->SetFont(be_plain_font);
        font_height height;
        be_plain_font->GetHeight(&height);
        float right = area.right - unit;
        float textWidth = owner->StringWidth(percent.c_str());
        owner->SetDrawingMode(B_OP_OVER);
        owner->SetHighColor(color);
        owner->DrawString(percent.c_str(), BPoint(right - textWidth,
            floorf(middle + (height.ascent - height.descent) / 2)));
        right -= owner->StringWidth("100%") + unit * 0.4f;
        BRect bar(area.left + unit * 0.2f, middle - 2, right, middle + 2);
        owner->SetHighColor(Icons::Mix(background, ui_color(B_LIST_ITEM_TEXT_COLOR), 0.15f));
        owner->FillRoundRect(bar, 2, 2);
        BRect filled = bar;
        filled.right = bar.left + bar.Width() * std::min(fLoad, 100) / 100.0f;
        owner->SetHighColor(LoadColor(fLoad));
        owner->FillRoundRect(filled, 2, 2);
        owner->PopState();
    }

private:
    int fLoad;
};


mk::TableRow* Header(const char* title)
{
    mk::TableRow* row = new mk::TableRow(title);
    row->SetHeader(true);
    return row;
}


mk::TableRow* Row(const char* title, const char* detail, BMessage* message,
    mk::RowAccessory accessory = mk::B_ROW_NO_ACCESSORY)
{
    mk::TableRow* row = new mk::TableRow(title, detail, message);
    row->SetAccessory(accessory);
    return row;
}


mk::TableRow* SwitchRow(const char* title, const char* detail, BMessage* message, bool on)
{
    mk::TableRow* row = Row(title, detail, message, mk::B_ROW_SWITCH);
    row->SetSwitch(on);
    return row;
}


// Free plans see the paid features with "VPN Plus" and an upgrade link.
mk::TableRow* PaidSwitch(bool free, const char* title, const char* key, bool on)
{
    if (free)
        return Row(title, "Available with VPN Plus", Upgrade(), mk::B_ROW_CHEVRON);
    BMessage* message = new BMessage(kMobToggle);
    message->AddString("key", key);
    return SwitchRow(title, nullptr, message, on);
}

}  // namespace


// --- The status panel --------------------------------------------------------

// The connection as the Proton apps' home screen shows it: a map with the
// server locations (the connected one lit), the shield and state, the server,
// the exit IP and the forwarded port (tap to copy), Change server for free
// plans and the large Quick Connect / Disconnect button.
class MobileStatusPanel : public BView {
public:
    MobileStatusPanel()
        : BView("status panel", B_WILL_DRAW | B_FULL_UPDATE_ON_RESIZE | B_FRAME_EVENTS)
    {
        SetExplicitMinSize(BSize(mk::TargetSize() * 6, mk::TargetSize() * 7));
    }

    ~MobileStatusPanel() override { delete fSpinner; }

    void AttachedToWindow() override
    {
        BView::AttachedToWindow();
        SetViewColor(B_TRANSPARENT_COLOR);
        UpdateSpinner();
    }

    void DetachedFromWindow() override
    {
        delete fSpinner;
        fSpinner = nullptr;
        BView::DetachedFromWindow();
    }

    void SetStatus(const VpnStatus& status, int tier, bool rescope)
    {
        fStatus = status;
        fTier = tier;
        fRescope = rescope;
        UpdateSpinner();
        Invalidate();
    }

    void SetServers(std::shared_ptr<const ServerList> servers)
    {
        fPoints.clear();
        if (servers) {
            std::set<std::pair<int, int>> seen;
            for (const LogicalServer& server : servers->Servers()) {
                if (server.latitude == 0 && server.longitude == 0)
                    continue;
                auto key = std::make_pair((int)roundf(server.latitude * 2),
                    (int)roundf(server.longitude * 2));
                if (seen.insert(key).second)
                    fPoints.push_back(BPoint(server.longitude, server.latitude));
            }
        }
        Invalidate();
    }

    void SetChangeServer(bool shown, bool enabled, const char* label)
    {
        if (shown == fChangeShown && enabled == fChangeEnabled && fChangeLabel == label)
            return;
        fChangeShown = shown;
        fChangeEnabled = enabled;
        fChangeLabel = label;
        Invalidate();
    }

    void MessageReceived(BMessage* message) override
    {
        if (message->what == kMobSpin) {
            fPhase = (fPhase + 1) % 12;
            Invalidate(fShield);
            return;
        }
        BView::MessageReceived(message);
    }

    void Draw(BRect update) override
    {
        const mk::Skin& skin = mk::CurrentSkin();
        BRect bounds = Bounds();
        float unit = be_plain_font->Size();
        rgb_color panel = ui_color(B_PANEL_BACKGROUND_COLOR);
        rgb_color text = ui_color(B_PANEL_TEXT_COLOR);
        bool connected = fStatus.state == VpnState::Connected;
        bool unprotected = fStatus.state == VpnState::Disconnected && !fStatus.reconnecting;
        rgb_color stateColor = connected ? SuccessColor() : unprotected ? DangerColor() : text;
        SetHighColor(panel);
        FillRect(update);

        // From the bottom up: the button, Change server, port, details, the
        // server, the state; the map takes what is left at the top.
        float margin = ceilf(unit * 1.4f);
        float target = mk::TargetSize();
        float width = std::min(bounds.Width() - 2 * margin, unit * 30);
        float left = floorf((bounds.left + bounds.right - width) / 2);
        float y = bounds.bottom - margin;
        fButton = BRect(left, y - ceilf(target * 1.2f), left + width, y);
        y = fButton.top - unit;
        fChange = BRect();
        if (fChangeShown) {
            fChange = BRect(left, y - target, left + width, y);
            y = fChange.top - unit * 0.6f;
        }
        BFont plain(be_plain_font), bold(be_bold_font), title(be_bold_font);
        title.SetSize(ceilf(unit * 1.9f));
        bold.SetSize(ceilf(unit * 1.15f));
        font_height plainHeight, boldHeight, titleHeight;
        plain.GetHeight(&plainHeight);
        bold.GetHeight(&boldHeight);
        title.GetHeight(&titleHeight);
        float plainRow = ceilf(plainHeight.ascent + plainHeight.descent + plainHeight.leading);
        float boldRow = ceilf(boldHeight.ascent + boldHeight.descent + boldHeight.leading);
        float titleRow = ceilf(titleHeight.ascent + titleHeight.descent);

        // The lines under the state, top to bottom.
        std::vector<std::pair<std::string, bool>> lines;    // text, weak
        std::string heading, subtitle;
        std::string flag;
        bool showServer = fStatus.hasServer && (fStatus.state != VpnState::Disconnected
            || fStatus.reconnecting);
        if (showServer) {
            const LogicalServer& server = fStatus.server.logical;
            heading = CountryName(server.exitCountry);
            flag = server.exitCountry;
            if (server.Has(kFeatureSecureCore))
                subtitle = "Via " + CountryName(server.entryCountry) + " \xC2\xB7 " + server.name;
            else
                subtitle = Joined(server.Location(), server.name);
        } else if (fTier == kTierFree) {
            heading = "Fastest free server";
            subtitle = "Auto-selected from free locations";
        } else {
            heading = "Fastest country";
            subtitle = "The fastest server for your location";
        }
        std::string detail = StatusErrorDetail(fStatus);
        if (connected) {
            std::string ip = fStatus.deviceIp.empty() ? "" : "IP " + fStatus.deviceIp;
            detail = Joined(ip, ProtocolTitle(fStatus.server.protocol));
        }
        fPort = BRect();
        std::string port;
        if (connected && fStatus.forwardedPort != 0)
            port = "Active port " + std::to_string(fStatus.forwardedPort) + (fCopied ? "  Copied!" : "  (tap to copy)");

        float block = titleRow + unit * 0.8f + boldRow + plainRow;
        if (!detail.empty())
            block += plainRow + unit * 0.3f;
        if (!port.empty())
            block += plainRow + unit * 0.3f;
        float shieldSize = ceilf(target * 1.6f);
        block += shieldSize + unit;
        float top = y - block;

        // The map: as wide as the panel allows and no taller than the
        // grid needs (plus its caption), in the middle of the space left.
        float mapWidth = std::min(bounds.Width() - 2 * margin, unit * 60);
        float mapLeft = floorf((bounds.left + bounds.right - mapWidth) / 2);
        float space = top - unit - (bounds.top + margin);
        float mapHeight = std::min(space, ceilf(mapWidth * 140 / 360 + unit * 3.5f));
        // What the map leaves is shared out above it, between it and the
        // state, and between the state and the button.
        float leftover = std::max(0.0f, space - mapHeight);
        top -= floorf(leftover * 0.3f);
        float mapTop = floorf(bounds.top + margin + leftover * 0.35f);
        BRect map(mapLeft, mapTop, mapLeft + mapWidth, mapTop + mapHeight);
        if (map.Height() > target * 2)
            DrawMap(map, skin);
        else
            map = BRect();

        // The shield (or a spinner) above the state.
        float cx = floorf((bounds.left + bounds.right) / 2);
        fShield = BRect(cx - shieldSize / 2, top, cx + shieldSize / 2, top + shieldSize);
        if (Busy(fStatus)) {
            DrawSpinner(fShield);
        } else if (connected || unprotected) {
            Icons::Draw(this, Icons::Get(connected ? "protected" : "unprotected"), fShield);
        } else {
            Icons::Draw(this, Icons::Get("state-error"), fShield);
        }
        y = fShield.bottom + unit;

        SetDrawingMode(B_OP_ALPHA);
        SetFont(&title);
        const char* state = StatusTitle(fStatus);
        DrawCenteredText(state, y + titleHeight.ascent, stateColor, bounds);
        y += titleRow + unit * 0.8f;

        SetFont(&bold);
        float flagWidth = flag.empty() ? 0 : ceilf(unit * 2);
        float headingWidth = std::min(StringWidth(heading.c_str()), width - flagWidth);
        float x = floorf(cx - (headingWidth + flagWidth + (flag.empty() ? 0 : unit * 0.5f)) / 2);
        if (!flag.empty()) {
            float flagHeight = ceilf(flagWidth * 2 / 3);
            Icons::DrawFlag(this, flag, BRect(x, y + (boldRow - flagHeight) / 2,
                x + flagWidth - 1, y + (boldRow - flagHeight) / 2 + flagHeight - 1));
            x += flagWidth + unit * 0.5f;
        }
        BString shown(heading.c_str());
        TruncateString(&shown, B_TRUNCATE_END, width - flagWidth);
        SetHighColor(text);
        DrawString(shown.String(), BPoint(x, y + boldHeight.ascent));
        y += boldRow;
        SetFont(&plain);
        DrawCenteredText(subtitle.c_str(), y + plainHeight.ascent, WeakTextColor(), bounds);
        y += plainRow;
        if (!detail.empty()) {
            y += unit * 0.3f;
            DrawCenteredText(detail.c_str(), y + plainHeight.ascent, WeakTextColor(), bounds);
            y += plainRow;
        }
        if (!port.empty()) {
            y += unit * 0.3f;
            DrawCenteredText(port.c_str(), y + plainHeight.ascent,
                fCopied ? SuccessColor() : AccentColor(), bounds);
            float portWidth = StringWidth(port.c_str());
            fPort = BRect(cx - portWidth / 2 - unit, y - unit * 0.5f, cx + portWidth / 2 + unit,
                y + plainRow + unit * 0.5f);
        }

        // Change server (free plans), then the main button.
        if (fChangeShown) {
            DrawButton(fChange, fChangeLabel.String(),
                fChangeEnabled ? skin.controlTop : Icons::Mix(skin.controlTop, panel, 0.5f),
                fChangeEnabled ? skin.controlBottom : Icons::Mix(skin.controlBottom, panel, 0.5f),
                fChangeEnabled ? skin.controlText : Icons::Mix(skin.controlText, panel, 0.5f),
                skin.controlEmboss, fPressed == 2, unit);
        }
        rgb_color base = fStatus.state == VpnState::Disconnected && !fStatus.reconnecting
            ? AccentColor() : DangerColor();
        DrawButton(fButton, ButtonLabel(), Icons::Mix(base, make_color(255, 255, 255), 0.25f),
            Icons::Mix(base, make_color(0, 0, 0), 0.15f), make_color(255, 255, 255),
            make_color(0, 0, 0, 90), fPressed == 1, unit * 1.15f);
        SetDrawingMode(B_OP_COPY);
    }

    void MouseDown(BPoint where) override
    {
        fPressed = 0;
        if (fButton.Contains(where))
            fPressed = 1;
        else if (fChangeShown && fChangeEnabled && fChange.Contains(where))
            fPressed = 2;
        else if (fPort.IsValid() && fPort.Contains(where))
            CopyPort();
        if (fPressed != 0) {
            SetMouseEventMask(B_POINTER_EVENTS, B_NO_POINTER_HISTORY);
            Invalidate();
        }
    }

    void MouseUp(BPoint where) override
    {
        int pressed = fPressed;
        fPressed = 0;
        if (pressed == 0)
            return;
        Invalidate();
        if (pressed == 1 && fButton.Contains(where)) {
            bool disconnected = fStatus.state == VpnState::Disconnected && !fStatus.reconnecting;
            Window()->PostMessage(disconnected ? kMsgQuickConnect : kMsgDisconnect);
        } else if (pressed == 2 && fChange.Contains(where)) {
            Window()->PostMessage(kMsgChangeServer);
        }
    }

    void PortCopied(bool copied)
    {
        fCopied = copied;
        Invalidate();
    }

private:
    const char* ButtonLabel() const
    {
        switch (fStatus.state) {
            case VpnState::Disconnected:
                return fStatus.reconnecting ? "Cancel" : "Quick Connect";
            case VpnState::Connected:
                return "Disconnect";
            case VpnState::Disconnecting:
                return "Disconnecting...";
            default:
                return "Cancel Connection";
        }
    }

    void DrawCenteredText(const char* text, float baseline, rgb_color color, BRect bounds)
    {
        BString shown(text);
        TruncateString(&shown, B_TRUNCATE_END, bounds.Width() - be_plain_font->Size() * 2);
        SetHighColor(color);
        DrawString(shown.String(), BPoint(floorf((bounds.left + bounds.right
            - StringWidth(shown.String())) / 2), baseline));
    }

    void DrawButton(BRect rect, const char* label, rgb_color top, rgb_color bottom,
        rgb_color textColor, rgb_color emboss, bool pressed, float fontSize)
    {
        if (pressed) {
            top = Icons::Mix(top, make_color(0, 0, 0), 0.2f);
            bottom = Icons::Mix(bottom, make_color(0, 0, 0), 0.2f);
        }
        mk::DrawPlate(this, rect, rect.Height() / 2, top, bottom);
        BFont font(be_bold_font);
        font.SetSize(ceilf(fontSize));
        SetFont(&font);
        mk::DrawCentered(this, label, rect, textColor, emboss);
    }

    void DrawSpinner(BRect rect)
    {
        BPoint center((rect.left + rect.right) / 2, (rect.top + rect.bottom) / 2);
        float outer = rect.Width() / 2 - 1, inner = outer * 0.45f;
        PushState();
        SetDrawingMode(B_OP_ALPHA);
        SetBlendingMode(B_CONSTANT_ALPHA, B_ALPHA_OVERLAY);
        SetPenSize(std::max(2.0f, outer / 6));
        SetLineMode(B_ROUND_CAP, B_ROUND_JOIN);
        rgb_color color = AccentColor();
        for (int i = 0; i < 12; i++) {
            color.alpha = (uint8)(255 - ((fPhase - i + 12) % 12) * 18);
            SetHighColor(color);
            float angle = i * M_PI / 6;
            StrokeLine(BPoint(center.x + inner * sinf(angle), center.y - inner * cosf(angle)),
                BPoint(center.x + outer * sinf(angle), center.y - outer * cosf(angle)));
        }
        PopState();
    }

    // An LCD with a latitude/longitude grid and a dot for every server
    // location (equirectangular, 80 N to 60 S); the connected one is lit.
    void DrawMap(BRect rect, const mk::Skin& skin)
    {
        float radius = ceilf(be_plain_font->Size() * 0.6f);
        BRect face = mk::DrawPlate(this, rect, radius, skin.displayTop, skin.displayBottom);
        float aspect = 360.0f / 140.0f;
        BRect map = face.InsetByCopy(radius, radius);
        map.bottom -= ceilf(be_plain_font->Size() * 1.3f);     // the caption
        if (map.Width() / map.Height() > aspect) {
            float w = map.Height() * aspect;
            map.left = floorf((map.left + map.right - w) / 2);
            map.right = map.left + w;
        } else {
            float h = map.Width() / aspect;
            map.top = floorf((map.top + map.bottom - h) / 2);
            map.bottom = map.top + h;
        }
        auto project = [&](float longitude, float latitude) {
            return BPoint(map.left + (longitude + 180) / 360 * map.Width(),
                map.top + (80 - latitude) / 140 * map.Height());
        };
        PushState();
        BRegion clip(face);
        ConstrainClippingRegion(&clip);
        SetDrawingMode(B_OP_ALPHA);
        SetBlendingMode(B_CONSTANT_ALPHA, B_ALPHA_OVERLAY);
        rgb_color grid = skin.displaySecondary;
        grid.alpha = 60;
        SetHighColor(grid);
        for (int longitude = -180; longitude <= 180; longitude += 30)
            StrokeLine(project(longitude, 80), project(longitude, -60));
        for (int latitude = -60; latitude <= 80; latitude += 20)
            StrokeLine(project(-180, latitude), project(180, latitude));
        grid.alpha = 120;
        SetHighColor(grid);
        StrokeLine(project(-180, 0), project(180, 0));
        float dot = std::max(2.0f, ceilf(be_plain_font->Size() * 0.22f));
        rgb_color point = skin.displayText;
        point.alpha = 200;
        SetHighColor(point);
        for (const BPoint& location : fPoints) {
            BPoint p = project(location.x, location.y);
            FillEllipse(p, dot, dot);
        }
        bool showServer = fStatus.hasServer && fStatus.state != VpnState::Disconnected;
        if (showServer) {
            const LogicalServer& server = fStatus.server.logical;
            BPoint p = project(server.longitude, server.latitude);
            rgb_color lit = fStatus.state == VpnState::Connected ? SuccessColor()
                : skin.displayActive;
            lit.alpha = 90;
            SetHighColor(lit);
            FillEllipse(p, dot * 4, dot * 4);
            lit.alpha = 255;
            SetHighColor(lit);
            FillEllipse(p, dot * 1.8f, dot * 1.8f);
        }
        PopState();
        // Its caption, engraved in the display.
        BFont font(be_plain_font);
        font.SetSize(ceilf(be_plain_font->Size() * 0.85f));
        SetFont(&font);
        font_height height;
        font.GetHeight(&height);
        std::string caption = std::to_string(fPoints.size()) + " server locations";
        mk::DrawEngraved(this, caption.c_str(), BPoint(face.left + radius,
            face.bottom - radius * 0.6f - height.descent), skin.displaySecondary,
            skin.controlEmboss);
    }

    void UpdateSpinner()
    {
        bool busy = Busy(fStatus);
        if (busy && fSpinner == nullptr && Window() != nullptr) {
            BMessage pulse(kMobSpin);
            fSpinner = new BMessageRunner(BMessenger(this), &pulse, 80000);
        } else if (!busy && fSpinner != nullptr) {
            delete fSpinner;
            fSpinner = nullptr;
        }
    }

    void CopyPort()
    {
        std::string port = std::to_string(fStatus.forwardedPort);
        if (be_clipboard->Lock()) {
            be_clipboard->Clear();
            be_clipboard->Data()->AddData("text/plain", B_MIME_TYPE, port.c_str(), port.size());
            be_clipboard->Commit();
            be_clipboard->Unlock();
        }
        OwnerOf(this).SendMessage(kMobPortCopied);
    }

    VpnStatus fStatus;
    int fTier = 0;
    bool fRescope = false;
    std::vector<BPoint> fPoints;     // longitude, latitude
    BRect fButton;
    BRect fChange;
    BRect fPort;
    BRect fShield;
    int fPressed = 0;
    bool fCopied = false;
    bool fChangeShown = false;
    bool fChangeEnabled = false;
    BString fChangeLabel;
    int fPhase = 0;
    BMessageRunner* fSpinner = nullptr;
};


// --- The connection strip (phones, above the tab bar) -------------------------

class StripLabel : public BView {
public:
    StripLabel() : BView("strip label", B_WILL_DRAW | B_FULL_UPDATE_ON_RESIZE) {}

    void SetStatus(const VpnStatus& status)
    {
        fStatus = status;
        Invalidate();
    }

    BSize MinSize() override { return BSize(mk::TargetSize() * 3, mk::TargetSize()); }
    BSize MaxSize() override { return BSize(B_SIZE_UNLIMITED, mk::TargetSize()); }

    void Draw(BRect update) override
    {
        mk::FillBarBehind(this, update);
        const mk::Skin& skin = mk::CurrentSkin();
        BRect bounds = Bounds();
        float unit = be_plain_font->Size();
        float icon = ceilf(unit * 1.8f);
        BRect shield(bounds.left, floorf((bounds.top + bounds.bottom - icon) / 2),
            bounds.left + icon - 1, floorf((bounds.top + bounds.bottom - icon) / 2) + icon - 1);
        bool connected = fStatus.state == VpnState::Connected;
        bool unprotected = fStatus.state == VpnState::Disconnected && !fStatus.reconnecting;
        if (connected || unprotected)
            Icons::Draw(this, Icons::Get(connected ? "protected" : "unprotected"), shield);
        else
            Icons::Draw(this, Icons::Get("state-error"), shield);
        float left = shield.right + unit * 0.6f;
        BFont bold(be_bold_font);
        SetFont(&bold);
        font_height height;
        bold.GetHeight(&height);
        std::string server;
        if (fStatus.hasServer && !unprotected)
            server = fStatus.server.logical.name;
        float middle = (bounds.top + bounds.bottom) / 2;
        rgb_color color = connected ? SuccessColor() : unprotected ? DangerColor()
            : skin.controlText;
        float baseline = server.empty() ? floorf(middle + (height.ascent - height.descent) / 2)
            : floorf(middle - unit * 0.1f);
        mk::DrawEngraved(this, StatusTitle(fStatus), BPoint(left, baseline), color,
            skin.controlEmboss);
        if (!server.empty()) {
            SetFont(be_plain_font);
            BString shown(server.c_str());
            TruncateString(&shown, B_TRUNCATE_END, bounds.right - left);
            mk::DrawEngraved(this, shown.String(), BPoint(left, baseline + unit * 1.2f),
                skin.controlText, skin.controlEmboss);
        }
    }

    void MouseDown(BPoint where) override
    {
        BMessage tab(kMobTab);
        tab.AddInt32("index", 0);
        OwnerOf(this).SendMessage(&tab);
    }

private:
    VpnStatus fStatus;
};


class ConnectionStrip : public mk::MetalBar {
public:
    ConnectionStrip() : MetalBar("connection strip", mk::B_MOBILE_BOTTOM_BAR)
    {
        fLabel = new StripLabel();
        fButton = new mk::MetalButton("strip connect", "Connect", new BMessage(kMsgQuickConnect),
            mk::B_PILL_BUTTON);
        BLayoutBuilder::Group<>(this).Add(fLabel, 1).Add(fButton);
    }

    void AttachedToWindow() override
    {
        MetalBar::AttachedToWindow();
        fButton->SetTarget(Window());
    }

    void SetStatus(const VpnStatus& status)
    {
        fLabel->SetStatus(status);
        bool disconnected = status.state == VpnState::Disconnected && !status.reconnecting;
        fButton->SetLabel(disconnected ? "Connect" : status.state == VpnState::Connected
            ? "Disconnect" : "Cancel");
        fButton->SetMessage(new BMessage(disconnected ? kMsgQuickConnect : kMsgDisconnect));
    }

private:
    StripLabel* fLabel;
    mk::MetalButton* fButton;
};


// --- The view ------------------------------------------------------------------

MobileVpnView::MobileVpnView(VpnView* desktop)
    :
    BGroupView("mobile vpn", B_HORIZONTAL, 0),
    fDesktop(desktop)
{
    SetFlags(Flags() | B_FRAME_EVENTS);

    // Left column: the status (a page of its own on phones).
    fLeftBar = new mk::MetalBar("status bar");
    mk::MetalButton* more = new mk::MetalButton("more", nullptr, new BMessage(kMobMore),
        mk::B_PLAIN_BUTTON, mk::B_GLYPH_MORE);
    BLayoutBuilder::Group<>(fLeftBar)
        .AddStrut(mk::TargetSize() * 1.1f)
        .Add(new mk::TitleView("status title", "Proton VPN"), 1)
        .Add(more);
    fPanel = new MobileStatusPanel();
    fLeft = new BGroupView("status column", B_VERTICAL, 0);
    BLayoutBuilder::Group<>(fLeft).Add(fLeftBar).Add(fPanel, 1);

    // Right column: countries, profiles and settings, each a navigation stack.
    fRightBar = new mk::MetalBar("page bar");
    fBack = new mk::MetalButton("back", "Back", new BMessage(kMobBack), mk::B_BACK_BUTTON);
    fTitle = new mk::TitleView("page title", "Countries");
    fTabletTabs = new mk::SegmentedControl("tablet tabs", new BMessage(kMobTabletTab));
    fTabletTabs->AddSegment("Countries");
    fTabletTabs->AddSegment("Profiles");
    fTabletTabs->AddSegment("Settings");
    fAction = new mk::MetalButton("action", nullptr, new BMessage(kMobAction), mk::B_PLAIN_BUTTON,
        mk::B_GLYPH_RELOAD);
    BLayoutBuilder::Group<>(fRightBar)
        .Add(fBack)
        .Add(fTitle, 1)
        .Add(fTabletTabs)
        .Add(fAction);

    fCards = new BView("pages", 0);
    fCardLayout = new BCardLayout();
    fCards->SetLayout(fCardLayout);
    fNavs[kTabStatus] = nullptr;
    for (int tab = kTabCountries; tab < kTabCount; tab++) {
        fNavs[tab] = new mk::NavigationView("navigation");
        fCardLayout->AddView(fNavs[tab]);
    }
    fCardLayout->SetVisibleItem((int32)0);

    fSearch = new mk::SearchField("search", "Search countries, cities, servers",
        new BMessage(kMobSearch));
    fStrip = new ConnectionStrip();
    fBottomBar = new mk::MetalBar("tab bar", mk::B_MOBILE_BOTTOM_BAR);
    fPhoneTabs = new mk::SegmentedControl("phone tabs", new BMessage(kMobTab));
    fPhoneTabs->AddSegment("Status");
    fPhoneTabs->AddSegment("Countries");
    fPhoneTabs->AddSegment("Profiles");
    fPhoneTabs->AddSegment("Settings");
    fPhoneTabs->SetExplicitMaxSize(BSize(B_SIZE_UNLIMITED, B_SIZE_UNSET));
    BLayoutBuilder::Group<>(fBottomBar).Add(fPhoneTabs, 1);

    fRight = new BGroupView("pages column", B_VERTICAL, 0);
    BLayoutBuilder::Group<>(fRight).Add(fRightBar).Add(fCards, 1).Add(fStrip);

    BGroupView* columns = new BGroupView("columns", B_HORIZONTAL, 0);
    BLayoutBuilder::Group<>(columns).Add(fLeft, 0.42f).Add(fRight, 0.58f);
    GroupLayout()->SetOrientation(B_VERTICAL);
    BLayoutBuilder::Group<>(this).Add(columns, 1).Add(fBottomBar);
    // The window's card layout asks this layout for its minimum: keep it
    // small, so that the hidden card does not widen the desktop window.
    GroupLayout()->SetExplicitMinSize(BSize(mk::TargetSize() * 6, mk::TargetSize() * 8));
}


MobileVpnView::~MobileVpnView()
{
    delete fTicker;
}


void MobileVpnView::AttachedToWindow()
{
    BGroupView::AttachedToWindow();
    for (BControl* control : std::initializer_list<BControl*>{fBack, fAction, fTabletTabs,
            fPhoneTabs})
        control->SetTarget(this);
    if (BControl* more = dynamic_cast<BControl*>(fLeftBar->FindView("more")))
        more->SetTarget(this);
    fSearch->SetTarget(BMessenger(this));
    if (fStacks[kTabCountries].empty()) {
        Page countries{kPageCountries, "", "Countries"};
        Push(kTabCountries, countries);
        Page profiles{kPageProfiles, "", "Profiles"};
        Push(kTabProfiles, profiles);
        Page settings{kPageSettings, "", "Settings"};
        Push(kTabSettings, settings);
    }
    if (fTicker == nullptr) {
        BMessage tick(kMobTick);
        fTicker = new BMessageRunner(BMessenger(this), &tick, 1000000);
    }
    BRect bounds = Bounds();
    fSized = false;
    FrameResized(bounds.Width(), bounds.Height());
}


void MobileVpnView::FrameResized(float width, float height)
{
    BGroupView::FrameResized(width, height);
    if (width < 1)
        return;
    // A tablet needs room for the status column (about 7 targets) beside a
    // readable list: a 720 pixel phone in portrait stays a phone.
    bool tablet = width >= 18 * mk::TargetSize();
    if (fSized && tablet == fTablet)
        return;
    fSized = true;
    SetTablet(tablet);
}


void MobileVpnView::SetTablet(bool tablet)
{
    fTablet = tablet;
    if (tablet && fTab == kTabStatus)
        fTab = fLastListTab;
    SelectTab(fTab);
}


void MobileVpnView::SelectTab(int tab)
{
    if (tab < 0 || tab >= kTabCount)
        return;
    fTab = tab;
    if (tab != kTabStatus) {
        fLastListTab = tab;
        fCardLayout->SetVisibleItem((int32)(tab - kTabCountries));
    }
    // Phones: one column; tablets: the status beside the pages.
    SetVisible(fLeft, fTablet || tab == kTabStatus);
    SetVisible(fRight, fTablet || tab != kTabStatus);
    SetVisible(fBottomBar, !fTablet);
    SetVisible(fStrip, !fTablet && tab != kTabStatus);
    SetVisible(fTabletTabs, fTablet);
    fPhoneTabs->Select(tab);
    fTabletTabs->Select(std::max(0, tab - kTabCountries));
    if (Page* page = Top(tab))
        Refill(*page);
    UpdateBars();
}


MobileVpnView::Page* MobileVpnView::Top(int tab)
{
    if (tab <= kTabStatus || tab >= kTabCount || fStacks[tab].empty())
        return nullptr;
    return &fStacks[tab].back();
}


void MobileVpnView::UpdateBars()
{
    int tab = fTab == kTabStatus ? fLastListTab : fTab;
    std::vector<Page>& stack = fStacks[tab];
    if (stack.empty())
        return;
    const Page& page = stack.back();
    fTitle->SetTitle(page.title.c_str());
    bool back = stack.size() > 1;
    if (back)
        fBack->SetLabel(stack[stack.size() - 2].title.c_str());
    SetVisible(fBack, back);
    // The page's own button at the right.
    bool action = true;
    switch (page.kind) {
        case kPageCountries:
            fAction->SetLabel(nullptr);
            fAction->SetGlyph(mk::B_GLYPH_RELOAD);
            fAction->SetHighlighted(false);
            fAction->SetToolTip("Refresh server list");
            break;
        case kPageCountry: {
            std::vector<std::string> favourites = Favourites();
            bool favourite = std::find(favourites.begin(), favourites.end(), page.argument)
                != favourites.end();
            fAction->SetLabel(nullptr);
            fAction->SetGlyph(mk::B_GLYPH_STAR);
            fAction->SetHighlighted(favourite);
            fAction->SetToolTip(favourite ? "Remove from favourites" : "Add to favourites");
            action = !fRescope;
            break;
        }
        case kPageProfiles:
            fAction->SetGlyph(mk::B_GLYPH_NONE);
            fAction->SetLabel(fEditingFavourites ? "Done" : "Edit");
            fAction->SetHighlighted(false);
            fAction->SetToolTip((const char*)nullptr);
            action = !fRescope && !Favourites().empty();
            break;
        default:
            action = false;
            break;
    }
    SetVisible(fAction, action);
}


BView* MobileVpnView::MakeTablePage(const char* name, mk::TableView** table, BView* header)
{
    mk::TableView* list = new mk::TableView(name);
    BGroupView* page = new BGroupView(name, B_VERTICAL, 0);
    BGroupLayout* layout = page->GroupLayout();
    if (header != nullptr)
        layout->AddView(header);
    layout->AddView(mk::Scroll("scroll", list), 1);
    *table = list;
    return page;
}


BView* MobileVpnView::MakeEntryPage(const char* name, const char* label, const char* help,
    uint32 what, mk::TableView** table)
{
    float spacing = be_plain_font->Size();
    BTextControl* field = mk::TextField("entry", nullptr, "", new BMessage(what));
    field->SetExplicitMaxSize(BSize(B_SIZE_UNLIMITED, B_SIZE_UNSET));
    mk::MetalButton* add = new mk::MetalButton("add", label, new BMessage(what),
        mk::B_ROUNDED_BUTTON);
    BStringView* note = new BStringView("note", help);
    note->SetHighColor(WeakTextColor());
    BGroupView* entry = new BGroupView("entry group", B_VERTICAL, spacing / 2);
    BLayoutBuilder::Group<>(entry)
        .SetInsets(spacing)
        .AddGroup(B_HORIZONTAL, spacing)
            .Add(field, 1)
            .Add(add)
        .End()
        .Add(note);
    return MakeTablePage(name, table, entry);
}


void MobileVpnView::Push(int tab, Page page)
{
    mk::TableView* table = nullptr;
    BView* view = nullptr;
    switch (page.kind) {
        case kPageCountries: {
            mk::MetalBar* bar = new mk::MetalBar("search bar");
            BLayoutBuilder::Group<>(bar).Add(fSearch, 1);
            view = MakeTablePage("countries", &table, bar);
            break;
        }
        case kPageAddFavourite:
            view = MakeEntryPage("add favourite", "Add", "A country (US) or a server (NL#42)",
                kMobEntry, &table);
            break;
        case kPageDns:
            view = MakeEntryPage("dns", "Add", "An IPv4 or IPv6 address", kMobEntry, &table);
            break;
        case kPageAutoConnect:
            view = MakeEntryPage("auto connect", "Set", "Or a country (US) or a server (NL#42)",
                kMobEntry, &table);
            break;
        default:
            view = MakeTablePage(page.title.c_str(), &table);
            break;
    }
    page.table = table;
    page.view = view;
    fNavs[tab]->Push(view);
    table->SetTarget(this);
    if (BControl* add = dynamic_cast<BControl*>(view->FindView("add")))
        add->SetTarget(this);
    if (BTextControl* field = dynamic_cast<BTextControl*>(view->FindView("entry")))
        field->SetTarget(this);
    fStacks[tab].push_back(page);
    Refill(fStacks[tab].back());
    if (tab == fTab || (fTab == kTabStatus && tab == fLastListTab))
        UpdateBars();
}


void MobileVpnView::Back()
{
    int tab = fTab == kTabStatus ? fLastListTab : fTab;
    if (fStacks[tab].size() < 2)
        return;
    fNavs[tab]->Back();
    fStacks[tab].pop_back();
    Refill(fStacks[tab].back());
    UpdateBars();
}


void MobileVpnView::Refill(Page& page)
{
    if (page.table == nullptr)
        return;
    mk::TableView* table = page.table;
    float scroll = table->Bounds().top;
    table->RemoveRows();
    switch (page.kind) {
        case kPageCountries:
            if (Trim(fSearchText).empty())
                FillCountries(table);
            else
                FillSearch(table, Trim(fSearchText));
            break;
        case kPageCountry:
            FillCountry(table, page.argument);
            break;
        case kPageProfiles:
            FillProfiles(table);
            break;
        case kPageAddFavourite:
            table->SetEmptyText("");
            break;
        case kPageSettings:
            FillSettings(table);
            break;
        case kPageChoice:
            FillChoice(table, page.argument);
            break;
        case kPageDns:
            FillDns(table);
            break;
        case kPageAutoConnect:
            FillAutoConnect(table);
            break;
    }
    if (BScrollBar* bar = table->ScrollBar(B_VERTICAL))
        bar->SetValue(scroll);
}


void MobileVpnView::RefillAll()
{
    for (int tab = kTabCountries; tab < kTabCount; tab++) {
        if (Page* page = Top(tab))
            Refill(*page);
    }
    UpdateBars();
}


// --- Countries ---------------------------------------------------------------

void MobileVpnView::FillCountries(mk::TableView* table)
{
    table->SetEmptyText(fServers ? "No servers" : "Loading servers...");
    if (!fServers)
        return;
    bool free = fTier == kTierFree;
    std::vector<CountryGroup> countries = fServers->GroupByCountry(fTier);
    int section = -1;
    for (const CountryGroup& country : countries) {
        bool upgrade = free && (fRescope || !country.summary.free);
        int kind = !free ? 0 : upgrade ? 2 : 1;
        if (kind != section) {
            section = kind;
            std::string title = kind == 0 ? "All countries (" + std::to_string(countries.size()) + ")"
                : kind == 1 ? "Free locations" : "Plus locations";
            table->AddItem(Header(title.c_str()));
        }
        std::string detail;
        if (country.summary.underMaintenance) {
            detail = "Under maintenance";
        } else {
            size_t places = country.locations.size();
            detail = places > 1 ? std::to_string(places) + " cities"
                : std::to_string(country.servers.size())
                    + (country.servers.size() == 1 ? " server" : " servers");
            detail = Joined(detail, FeatureText(country.summary.features,
                country.summary.smartRouting));
            if (upgrade)
                detail = Joined("VPN Plus", detail);
        }
        BMessage* open = new BMessage(kMobOpenCountry);
        open->AddString("code", country.code.c_str());
        mk::TableRow* row = Row(country.name.c_str(), detail.c_str(), open, mk::B_ROW_CHEVRON);
        row->SetIcon(Icons::Flag(country.code));
        table->AddItem(row);
    }
}


void MobileVpnView::FillSearch(mk::TableView* table, const std::string& needle)
{
    table->SetEmptyText("No results found");
    if (!fServers)
        return;
    const size_t kMax = 50;
    std::vector<CountryGroup> countries = fServers->GroupByCountry(fTier);
    std::vector<mk::TableRow*> countryRows, locationRows;
    std::vector<const LogicalServer*> servers;
    for (const CountryGroup& country : countries) {
        if (FoldedContains(country.name, needle) || ToUpper(needle) == country.code) {
            BMessage* open = new BMessage(kMobOpenCountry);
            open->AddString("code", country.code.c_str());
            mk::TableRow* row = Row(country.name.c_str(), country.summary.underMaintenance
                ? "Under maintenance" : nullptr, open, mk::B_ROW_CHEVRON);
            row->SetIcon(Icons::Flag(country.code));
            countryRows.push_back(row);
        }
        for (const LocationGroup& location : country.locations) {
            if (!FoldedContains(location.name, needle) || location.summary.underMaintenance)
                continue;
            bool upgrade = fTier == kTierFree && (fRescope || !location.summary.free);
            BMessage* message = upgrade ? Upgrade() : nullptr;
            if (!upgrade) {
                BMessage* connect = new BMessage(kMsgConnectLocation);
                connect->AddString("code", country.code.c_str());
                connect->AddString("location", location.name.c_str());
                message = Forward(connect);
            }
            mk::TableRow* row = Row((location.name + ", " + country.name).c_str(),
                upgrade ? "VPN Plus" : "Connect to the fastest server", message);
            row->SetIcon(Icons::Flag(country.code));
            locationRows.push_back(row);
        }
        if (fRescope)
            continue;
        for (const LogicalServer* server : country.servers) {
            if (server->tier <= fTier && server->Enabled() && FoldedContains(server->name, needle))
                servers.push_back(server);
        }
    }
    std::sort(servers.begin(), servers.end(), [](const LogicalServer* a, const LogicalServer* b) {
        return NaturalLess(a->name, b->name);
    });
    auto section = [&](const char* title, std::vector<mk::TableRow*>& rows) {
        if (rows.empty())
            return;
        table->AddItem(Header((std::string(title) + " (" + std::to_string(rows.size()) + ")").c_str()));
        for (size_t i = 0; i < rows.size(); i++) {
            if (i < kMax)
                table->AddItem(rows[i]);
            else
                delete rows[i];
        }
    };
    section("Countries", countryRows);
    section("Cities", locationRows);
    std::vector<mk::TableRow*> serverRows;
    for (const LogicalServer* server : servers) {
        BMessage* connect = new BMessage(kMsgConnectServer);
        connect->AddString("name", server->name.c_str());
        connect->AddString("id", server->id.c_str());
        connect->AddString("code", server->exitCountry.c_str());
        mk::TableRow* row = new ServerTableRow(server->name.c_str(),
            Joined(CountryName(server->exitCountry), server->Location()).c_str(),
            Forward(connect), server->load);
        row->SetIcon(Icons::Flag(server->exitCountry));
        serverRows.push_back(row);
    }
    section("Servers", serverRows);
}


void MobileVpnView::FillCountry(mk::TableView* table, const std::string& code)
{
    table->SetEmptyText("This country has no servers now");
    if (!fServers)
        return;
    std::vector<CountryGroup> countries = fServers->GroupByCountry(fTier);
    auto it = std::find_if(countries.begin(), countries.end(),
        [&](const CountryGroup& c) { return c.code == code; });
    if (it == countries.end())
        return;
    const CountryGroup& country = *it;
    bool free = fTier == kTierFree;
    auto upgradeFor = [&](bool kindCountry, bool isFree) {
        if (!free)
            return false;
        if (fRescope)
            return kindCountry ? !isFree : true;
        return !isFree;
    };

    // The fastest server of the country.
    bool upgrade = upgradeFor(true, country.summary.free);
    BMessage* fastest = nullptr;
    const char* detail = "Connect to the fastest server";
    if (country.summary.underMaintenance) {
        detail = "Under maintenance";
    } else if (upgrade) {
        fastest = Upgrade();
        detail = "Available with VPN Plus";
    } else {
        BMessage* connect = new BMessage(kMsgConnectCountry);
        connect->AddString("code", code.c_str());
        fastest = Forward(connect);
    }
    mk::TableRow* row = Row(("Fastest in " + country.name).c_str(), detail, fastest);
    row->SetIcon(Icons::Get("fastest"));
    table->AddItem(row);

    auto addServer = [&](const LogicalServer* server, bool secureCore) {
        std::string title = secureCore ? "Via " + CountryName(server->entryCountry) : server->name;
        std::string text;
        BMessage* message = nullptr;
        bool serverUpgrade = upgradeFor(false, server->Free());
        if (!server->Enabled()) {
            text = "Under maintenance";
        } else if (serverUpgrade) {
            text = "VPN Plus";
            message = Upgrade();
        } else {
            BMessage* connect = new BMessage(kMsgConnectServer);
            connect->AddString("name", secureCore ? server->name.c_str() : server->name.c_str());
            connect->AddString("id", server->id.c_str());
            connect->AddString("code", code.c_str());
            message = Forward(connect);
        }
        text = Joined(secureCore ? server->name : "", Joined(text,
            FeatureText(server->features & ~kFeatureSecureCore, server->SmartRouting())));
        mk::TableRow* serverRow = new ServerTableRow(title.c_str(), text.c_str(), message,
            server->Enabled() ? server->load : -1);
        if (secureCore)
            serverRow->SetIcon(Icons::Flag(server->entryCountry));
        table->AddItem(serverRow);
    };

    for (const LocationGroup& location : country.locations) {
        table->AddItem(Header(location.name.c_str()));
        if (country.locations.size() > 1) {
            bool locationUpgrade = upgradeFor(false, location.summary.free);
            BMessage* message = nullptr;
            const char* text = "Connect to the fastest server";
            if (location.summary.underMaintenance) {
                text = "Under maintenance";
            } else if (locationUpgrade) {
                message = Upgrade();
                text = "Available with VPN Plus";
            } else {
                BMessage* connect = new BMessage(kMsgConnectLocation);
                connect->AddString("code", code.c_str());
                connect->AddString("location", location.name.c_str());
                message = Forward(connect);
            }
            mk::TableRow* fastestRow = Row(("Fastest in " + location.name).c_str(), text, message);
            fastestRow->SetIcon(Icons::Get("fastest"));
            table->AddItem(fastestRow);
        }
        for (const LogicalServer* server : location.servers)
            addServer(server, false);
    }
    if (!country.secureCore.empty()) {
        table->AddItem(Header("Via Secure Core"));
        for (const LogicalServer* server : country.secureCore)
            addServer(server, true);
    }
}


// --- Profiles ------------------------------------------------------------------

std::vector<std::string> MobileVpnView::Favourites() const
{
    return TheClient().GetAppConfig().trayPinnedServers;
}


void MobileVpnView::SetFavourites(const std::vector<std::string>& favourites)
{
    AppConfig config = TheClient().GetAppConfig();
    config.trayPinnedServers = favourites;
    TheClient().SetAppConfig(config);
}


void MobileVpnView::FillProfiles(mk::TableView* table)
{
    table->SetEmptyText("");
    table->AddItem(Header("Quick connect"));
    mk::TableRow* fastest = Row(fTier == kTierFree ? "Fastest free server" : "Fastest server",
        "The fastest server for your location", Forward(new BMessage(kMsgQuickConnect)));
    fastest->SetIcon(Icons::Get("fastest"));
    table->AddItem(fastest);

    table->AddItem(Header("Favourites"));
    if (fRescope) {
        table->AddItem(Row("Favourites need VPN Plus",
            "Connect to chosen countries and servers with one tap", Upgrade(), mk::B_ROW_CHEVRON));
        table->SetEditing(false);
        return;
    }
    std::vector<std::string> favourites = Favourites();
    for (const std::string& code : favourites) {
        BMessage* connect = new BMessage(kMobConnectCode);
        connect->AddString("code", code.c_str());
        std::string country = code;
        std::string title, detail;
        if (IsCountryCode(code)) {
            title = CountryName(code);
            detail = "The fastest server in the country";
        } else {
            title = code;
            const LogicalServer* server = fServers ? fServers->ByName(code) : nullptr;
            if (server != nullptr) {
                country = server->exitCountry;
                detail = Joined(CountryName(country), server->Location());
            } else {
                country = code.substr(0, 2);
                detail = "Server";
            }
        }
        mk::TableRow* row = Row(title.c_str(), detail.c_str(), connect);
        row->SetIcon(Icons::Flag(country));
        BMessage* remove = new BMessage(kMobRemoveFavourite);
        remove->AddString("code", code.c_str());
        row->SetDeleteMessage(remove);
        table->AddItem(row);
    }
    BMessage* add = new BMessage(kMobOpenPage);
    add->AddInt32("page", kPageAddFavourite);
    mk::TableRow* addRow = Row("Add a favourite", favourites.empty()
        ? "Or tap the star on a country" : nullptr, add, mk::B_ROW_CHEVRON);
    addRow->SetGlyph(mk::B_GLYPH_ADD, AccentColor());
    table->AddItem(addRow);
    table->SetEditing(fEditingFavourites && !favourites.empty());
}


// --- Settings ------------------------------------------------------------------

bool MobileVpnView::Connected() const
{
    return !(fStatus.state == VpnState::Disconnected && !fStatus.reconnecting);
}


void MobileVpnView::FillSettings(mk::TableView* table)
{
    Client& client = TheClient();
    Settings settings = client.GetSettings();
    AppConfig config = client.GetAppConfig();
    bool free = fTier == kTierFree;
    bool locked = Connected();
    auto choice = [](const char* which) {
        BMessage* message = new BMessage(kMobOpenChoice);
        message->AddString("which", which);
        return message;
    };
    auto toggle = [](const char* key) {
        BMessage* message = new BMessage(kMobToggle);
        message->AddString("key", key);
        return message;
    };
    auto url = [](const char* address) {
        BMessage* message = new BMessage(kMobOpenUrl);
        message->AddString("url", address);
        return message;
    };

    table->AddItem(Header("Account"));
    std::string plan = "VPN plan: " + client.PlanTitle();
    table->AddItem(Row(client.AccountName().c_str(), plan.c_str(), nullptr));
    table->AddItem(Row("Manage account", nullptr, url("https://account.protonvpn.com/account"),
        mk::B_ROW_CHEVRON));
    table->AddItem(Row("Refresh account details", nullptr, new BMessage(kMobRefreshAccount)));

    table->AddItem(Header("Features"));
    int netshield = std::max(0, std::min(settings.features.netshield, 2));
    table->AddItem(Row("NetShield", free ? "Available with VPN Plus" : kNetShieldTitles[netshield],
        free ? Upgrade() : choice("netshield"), mk::B_ROW_CHEVRON));
    const char* lockedKillSwitch = "Kill switch can only be changed when VPN is disconnected.";
    table->AddItem(SwitchRow("Kill switch", nullptr,
        locked ? Locked(lockedKillSwitch) : toggle("killswitch"),
        settings.killSwitch != kKillSwitchOff));
    if (settings.killSwitch != kKillSwitchOff) {
        table->AddItem(Row("Kill switch mode", settings.killSwitch == kKillSwitchAdvanced
            ? "Advanced: blocks the internet while disconnected" : "Standard",
            locked ? Locked(lockedKillSwitch) : choice("killmode"), mk::B_ROW_CHEVRON));
    }
    table->AddItem(PaidSwitch(free, "Port forwarding", "portforwarding",
        settings.features.portForwarding));

    table->AddItem(Header("Connection"));
    table->AddItem(Row("Protocol", ProtocolTitle(settings.protocol),
        locked ? Locked("Protocol can only be changed when VPN is disconnected.")
            : choice("protocol"), mk::B_ROW_CHEVRON));
    table->AddItem(PaidSwitch(free, "VPN Accelerator", "accelerator",
        settings.features.vpnAccelerator));
    table->AddItem(PaidSwitch(free, "Moderate NAT", "moderatenat", settings.features.moderateNat));
    table->AddItem(SwitchRow("IPv6", nullptr, toggle("ipv6"), settings.ipv6));
    table->AddItem(PaidSwitch(free, "Custom DNS servers", "customdns", settings.customDnsEnabled));
    if (settings.customDnsEnabled && !free) {
        BMessage* dns = new BMessage(kMobOpenPage);
        dns->AddInt32("page", kPageDns);
        std::string list = settings.customDns.empty() ? "None yet" : Join(settings.customDns, ", ");
        table->AddItem(Row("DNS servers", list.c_str(), dns, mk::B_ROW_CHEVRON));
    }

    table->AddItem(Header("General"));
    BMessage* autoConnect = new BMessage(kMobOpenPage);
    autoConnect->AddInt32("page", kPageAutoConnect);
    std::string start = config.connectAtStartup.empty() ? "Off"
        : config.connectAtStartup == "FASTEST" ? "Fastest" : config.connectAtStartup;
    table->AddItem(Row("Auto connect", fRescope ? "Available with VPN Plus" : start.c_str(),
        fRescope ? Upgrade() : autoConnect, mk::B_ROW_CHEVRON));
    table->AddItem(SwitchRow("Start app minimized", nullptr, toggle("startminimized"),
        config.startMinimized));
    table->AddItem(SwitchRow("Share anonymous crash reports", nullptr, toggle("crashreports"),
        settings.anonymousCrashReports));

    table->AddItem(Header("Proton VPN"));
    table->AddItem(Row("Release notes", nullptr, Forward(new BMessage(kMsgShowReleaseNotes)),
        mk::B_ROW_CHEVRON));
    table->AddItem(Row("Report an issue", nullptr, Forward(new BMessage(kMsgShowBugReport)),
        mk::B_ROW_CHEVRON));
    table->AddItem(Row("About Proton VPN", nullptr, Forward(new BMessage(kMsgShowAbout)),
        mk::B_ROW_CHEVRON));
    mk::TableRow* signOut = Row("Sign out", nullptr, Forward(new BMessage(kMsgSignOut)));
    signOut->SetDestructive(true);
    table->AddItem(signOut);
}


void MobileVpnView::FillChoice(mk::TableView* table, const std::string& which)
{
    Settings settings = TheClient().GetSettings();
    auto add = [&](const char* value, const char* title, const char* detail, bool chosen) {
        BMessage* message = new BMessage(kMobChoice);
        message->AddString("which", which.c_str());
        message->AddString("value", value);
        table->AddItem(Row(title, detail, message, chosen ? mk::B_ROW_CHECK
            : mk::B_ROW_NO_ACCESSORY));
    };
    if (which == "netshield") {
        table->AddItem(Header("Protect yourself from ads, malware and trackers"));
        const char* details[] = {nullptr, "Blocks malicious websites",
            "Blocks malware, ads and trackers"};
        for (int i = 0; i < 3; i++)
            add(std::to_string(i).c_str(), kNetShieldTitles[i], details[i],
                settings.features.netshield == i);
    } else if (which == "protocol") {
        table->AddItem(Header("Protocol"));
        for (const Choice& choice : kProtocolChoices)
            add(choice.value, choice.title, nullptr, settings.protocol == choice.value);
    } else if (which == "killmode") {
        table->AddItem(Header("Kill switch"));
        add("standard", "Standard",
            "Disconnects from the internet if the VPN connection is lost",
            settings.killSwitch != kKillSwitchAdvanced);
        add("advanced", "Advanced",
            "Only allows internet access while connected, even after a restart",
            settings.killSwitch == kKillSwitchAdvanced);
    }
}


void MobileVpnView::FillDns(mk::TableView* table)
{
    Settings settings = TheClient().GetSettings();
    table->SetEmptyText("No DNS servers yet");
    if (!settings.customDns.empty())
        table->AddItem(Header("Custom DNS servers"));
    for (const std::string& ip : settings.customDns) {
        mk::TableRow* row = Row(ip.c_str(), nullptr, nullptr);
        BMessage* remove = new BMessage(kMobRemoveDns);
        remove->AddString("ip", ip.c_str());
        row->SetDeleteMessage(remove);
        table->AddItem(row);
    }
    table->SetEditing(true);
}


void MobileVpnView::FillAutoConnect(mk::TableView* table)
{
    AppConfig config = TheClient().GetAppConfig();
    auto add = [&](const char* value, const char* title, const char* detail) {
        BMessage* message = new BMessage(kMobChoice);
        message->AddString("which", "autoconnect");
        message->AddString("value", value);
        bool chosen = config.connectAtStartup == value;
        mk::TableRow* row = Row(title, detail, message, chosen ? mk::B_ROW_CHECK
            : mk::B_ROW_NO_ACCESSORY);
        table->AddItem(row);
        return row;
    };
    table->AddItem(Header("Connect when Proton VPN starts"));
    add("", "Off", nullptr);
    add("FASTEST", "Fastest server", nullptr);
    std::vector<std::string> favourites = Favourites();
    bool listed = config.connectAtStartup.empty() || config.connectAtStartup == "FASTEST";
    for (const std::string& code : favourites) {
        mk::TableRow* row = add(code.c_str(), IsCountryCode(code) ? CountryName(code).c_str()
            : code.c_str(), "Favourite");
        row->SetIcon(Icons::Flag(code.substr(0, 2)));
        listed = listed || config.connectAtStartup == code;
    }
    if (!listed)
        add(config.connectAtStartup.c_str(), config.connectAtStartup.c_str(), nullptr);
}


// --- Changes ----------------------------------------------------------------------

void MobileVpnView::ApplyChoice(const std::string& which, const std::string& value)
{
    Client& client = TheClient();
    Settings settings = client.GetSettings();
    if (which == "netshield") {
        int level = atoi(value.c_str());
        if (level != kNetShieldOff && settings.customDnsEnabled) {
            BAlert* alert = new BAlert("Enable NetShield",
                "Enable NetShield?\n\nThis will disable custom DNS.", "Cancel", "Enable");
            BMessage* reply = new BMessage(kMobConfirmed);
            reply->AddString("setting", "netshield");
            reply->AddString("value", value.c_str());
            alert->Go(new BInvoker(reply, this));
            return;
        }
        SaveSettings(SettingsWithNetShield(settings, level));
    } else if (which == "protocol") {
        settings.protocol = value;
        SaveSettings(settings);
    } else if (which == "killmode") {
        settings.killSwitch = value == "advanced" ? kKillSwitchAdvanced : kKillSwitchStandard;
        SaveSettings(settings);
    } else if (which == "autoconnect") {
        AppConfig config = client.GetAppConfig();
        config.connectAtStartup = ToUpper(Trim(value)) == "OFF" ? "" : ToUpper(Trim(value));
        client.SetAppConfig(config);
    }
    Back();
}


void MobileVpnView::ToggleSetting(const std::string& key)
{
    Client& client = TheClient();
    Settings settings = client.GetSettings();
    bool connected = fStatus.state == VpnState::Connected;
    MainWindow* window = static_cast<MainWindow*>(Window());
    if (key == "killswitch") {
        settings.killSwitch = settings.killSwitch == kKillSwitchOff ? kKillSwitchStandard
            : kKillSwitchOff;
        SaveSettings(settings);
    } else if (key == "portforwarding") {
        settings.features.portForwarding = !settings.features.portForwarding;
        SaveSettings(settings);
    } else if (key == "accelerator") {
        settings.features.vpnAccelerator = !settings.features.vpnAccelerator;
        SaveSettings(settings);
    } else if (key == "moderatenat") {
        settings.features.moderateNat = !settings.features.moderateNat;
        SaveSettings(settings);
    } else if (key == "ipv6") {
        settings.ipv6 = !settings.ipv6;
        SaveSettings(settings);
        window->Notify(kReconnectText, kNotificationInfo);
    } else if (key == "customdns") {
        bool enabled = !settings.customDnsEnabled;
        if (enabled && settings.features.netshield != kNetShieldOff) {
            BAlert* alert = new BAlert("Enable Custom DNS",
                "Enable Custom DNS?\n\nThis will disable NetShield.", "Cancel", "Enable");
            BMessage* reply = new BMessage(kMobConfirmed);
            reply->AddString("setting", "customdns");
            reply->AddString("value", "1");
            alert->Go(new BInvoker(reply, this));
            return;
        }
        SaveSettings(SettingsWithCustomDns(settings, enabled));
        if (connected && !settings.customDns.empty())
            window->Notify(kReconnectText, kNotificationInfo);
    } else if (key == "startminimized") {
        AppConfig config = client.GetAppConfig();
        config.startMinimized = !config.startMinimized;
        client.SetAppConfig(config);
    } else if (key == "crashreports") {
        settings.anonymousCrashReports = !settings.anonymousCrashReports;
        SaveSettings(settings);
    }
    if (Page* page = Top(kTabSettings))
        Refill(*page);
}


void MobileVpnView::ShowMore()
{
    // The sheet answers its owner, the window, which passes these on.
    mk::ActionSheet* sheet = new mk::ActionSheet(Window(), "Proton VPN");
    sheet->AddAction("Refresh server list", BMessage(kMsgRefreshServers));
    BMessage settings(kMsgMobileTab);
    settings.AddInt32("index", kTabSettings);
    sheet->AddAction("Settings", settings);
    sheet->AddAction("Release notes", BMessage(kMsgShowReleaseNotes));
    sheet->AddAction("Report an issue", BMessage(kMsgShowBugReport));
    sheet->AddAction("About Proton VPN", BMessage(kMsgShowAbout));
    sheet->AddAction("Sign out", BMessage(kMsgSignOut), mk::B_ACTION_DESTRUCTIVE);
    sheet->Open();
}


void MobileVpnView::Toast(const char* text)
{
    mk::ShowToast(Window(), text, mk::B_GLYPH_CHECK);
}


void MobileVpnView::UpdateChangeServer()
{
    if (fDesktop == nullptr)
        return;
    bool shown = false, enabled = false;
    BString label;
    fDesktop->ChangeServerState(&shown, &enabled, &label);
    fPanel->SetChangeServer(shown, enabled, label.String());
}


void MobileVpnView::MessageReceived(BMessage* message)
{
    switch (message->what) {
        case kMobTab:
            if (fTablet && message->GetInt32("index", 0) == kTabStatus)
                break;
            SelectTab(message->GetInt32("index", 0));
            break;
        case kMobTabletTab:
            SelectTab(kTabCountries + message->GetInt32("index", 0));
            break;
        case kMobBack:
            Back();
            break;
        case kMobAction: {
            int tab = fTab == kTabStatus ? fLastListTab : fTab;
            Page* page = Top(tab);
            if (page == nullptr)
                break;
            if (page->kind == kPageCountries) {
                be_app->PostMessage(kMsgRefreshServers);
            } else if (page->kind == kPageCountry) {
                std::vector<std::string> favourites = Favourites();
                auto it = std::find(favourites.begin(), favourites.end(), page->argument);
                if (it != favourites.end()) {
                    favourites.erase(it);
                    Toast("Removed from favourites");
                } else {
                    favourites.push_back(page->argument);
                    Toast("Added to favourites");
                }
                SetFavourites(favourites);
                if (Page* profiles = Top(kTabProfiles))
                    Refill(*profiles);
                UpdateBars();
            } else if (page->kind == kPageProfiles) {
                fEditingFavourites = !fEditingFavourites;
                Refill(*page);
                UpdateBars();
            }
            break;
        }
        case kMobMore:
            ShowMore();
            break;
        case kMobSearch:
            fSearchText = message->GetString("text", "");
            if (!fStacks[kTabCountries].empty())
                Refill(fStacks[kTabCountries].front());
            break;
        case kMobOpenCountry: {
            Page page{kPageCountry, message->GetString("code", ""), ""};
            page.title = CountryName(page.argument);
            int tab = fTab == kTabStatus ? kTabCountries : fTab;
            Push(tab, page);
            break;
        }
        case kMobForward: {
            BMessage command;
            if (message->FindMessage("message", &command) != B_OK)
                break;
            if (command.what == kMsgRefreshServers)
                be_app->PostMessage(&command);
            else
                Window()->PostMessage(&command);
            if (command.what == kMsgConnectServer || command.what == kMsgConnectCountry
                || command.what == kMsgConnectLocation) {
                std::string name = command.GetString("name", "");
                if (name.empty())
                    name = command.GetString("location", "");
                if (name.empty())
                    name = CountryName(command.GetString("code", ""));
                Toast(("Connecting to " + name).c_str());
            }
            break;
        }
        case kMsgRefreshServers:
            be_app->PostMessage(message);
            break;
        case kMobConnectCode: {
            BMessage connect(kMsgConnectCode);
            connect.AddString("code", message->GetString("code", ""));
            be_app->PostMessage(&connect);
            Toast((std::string("Connecting to ") + message->GetString("code", "")).c_str());
            break;
        }
        case kMobUpgrade: {
            // Say why the row does not connect, and offer the upgrade.
            mk::ActionSheet* sheet = new mk::ActionSheet(Window(),
                "Available with VPN Plus");
            BMessage open(kMsgOpenUrl);
            open.AddString("url", fTier == kTierFree ? kPricingUrl : kUpgradeUrl);
            sheet->AddAction("Upgrade to VPN Plus", open);
            sheet->Open();
            break;
        }
        case kMobOpenUrl:
            OpenUrl(message->GetString("url", ""));
            break;
        case kMobLocked:
            static_cast<MainWindow*>(Window())->Notify(message->GetString("text", ""),
                kNotificationInfo, 4000000);
            break;
        case kMobToggle:
            ToggleSetting(message->GetString("key", ""));
            break;
        case kMobOpenChoice: {
            std::string which = message->GetString("which", "");
            Page page{kPageChoice, which, which == "netshield" ? "NetShield"
                : which == "protocol" ? "Protocol" : "Kill switch"};
            Push(kTabSettings, page);
            break;
        }
        case kMobChoice:
            ApplyChoice(message->GetString("which", ""), message->GetString("value", ""));
            break;
        case kMobConfirmed: {
            // BAlert's reply carries the button as "which".
            std::string which = message->GetString("setting", "");
            bool yes = message->GetInt32("which", 0) == 1;
            if (!yes)
                break;
            Settings settings = TheClient().GetSettings();
            if (which == "netshield") {
                SaveSettings(SettingsWithNetShield(settings,
                    atoi(message->GetString("value", "0"))));
                Back();
            } else if (which == "customdns") {
                SaveSettings(SettingsWithCustomDns(settings, true));
                if (Page* page = Top(kTabSettings))
                    Refill(*page);
            }
            break;
        }
        case kMobOpenPage: {
            PageKind kind = (PageKind)message->GetInt32("page", kPageDns);
            int tab = kind == kPageAddFavourite ? kTabProfiles : kTabSettings;
            Page page{kind, "", kind == kPageAddFavourite ? "Add favourite"
                : kind == kPageDns ? "DNS servers" : "Auto connect"};
            Push(tab, page);
            break;
        }
        case kMobEntry: {
            int tab = fTab == kTabStatus ? fLastListTab : fTab;
            Page* page = Top(tab);
            if (page == nullptr || page->view == nullptr)
                break;
            BTextControl* field = dynamic_cast<BTextControl*>(page->view->FindView("entry"));
            if (field == nullptr)
                break;
            std::string text = Trim(field->Text());
            if (text.empty())
                break;
            MainWindow* window = static_cast<MainWindow*>(Window());
            if (page->kind == kPageDns) {
                if (!IsValidIpAddress(text)) {
                    window->Notify("Enter a valid IPv4 or IPv6 address", kNotificationError, 4000000);
                    break;
                }
                Settings settings = TheClient().GetSettings();
                if (std::find(settings.customDns.begin(), settings.customDns.end(), text)
                        == settings.customDns.end())
                    settings.customDns.push_back(text);
                SaveSettings(settings);
                field->SetText("");
                if (fStatus.state == VpnState::Connected)
                    window->Notify(kReconnectText, kNotificationInfo);
                Refill(*page);
            } else if (page->kind == kPageAddFavourite) {
                std::vector<std::string> favourites = Favourites();
                std::string code = ToUpper(text);
                if (std::find(favourites.begin(), favourites.end(), code) == favourites.end())
                    favourites.push_back(code);
                SetFavourites(favourites);
                field->SetText("");
                Toast("Added to favourites");
                Back();
            } else if (page->kind == kPageAutoConnect) {
                ApplyChoice("autoconnect", text);
            }
            break;
        }
        case kMobRemoveDns: {
            Settings settings = TheClient().GetSettings();
            std::string ip = message->GetString("ip", "");
            settings.customDns.erase(std::remove(settings.customDns.begin(),
                settings.customDns.end(), ip), settings.customDns.end());
            SaveSettings(settings);
            if (Page* page = Top(kTabSettings))
                Refill(*page);
            break;
        }
        case kMobRemoveFavourite: {
            std::vector<std::string> favourites = Favourites();
            std::string code = message->GetString("code", "");
            favourites.erase(std::remove(favourites.begin(), favourites.end(), code),
                favourites.end());
            SetFavourites(favourites);
            if (favourites.empty())
                fEditingFavourites = false;
            if (Page* page = Top(kTabProfiles))
                Refill(*page);
            UpdateBars();
            break;
        }
        case kMobRefreshAccount: {
            BMessenger target(this);
            std::thread([target]() {
                BMessage reply(kMobAccountRefreshed);
                reply.AddBool("ok", TheClient().RefreshAccountInfo().Ok());
                target.SendMessage(&reply);
            }).detach();
            break;
        }
        case kMobAccountRefreshed:
            if (message->GetBool("ok", false)) {
                Toast("Account refreshed");
                RefillAll();
            } else {
                static_cast<MainWindow*>(Window())->Notify("Account info refresh failed, check "
                    "your connection and try again", kNotificationError);
            }
            break;
        case kMobPortCopied:
            fPanel->PortCopied(true);
            Toast("Port copied");
            break;
        case kMobTick:
            UpdateChangeServer();
            break;
        default:
            BGroupView::MessageReceived(message);
    }
}


void MobileVpnView::SetStatus(const VpnStatus& status)
{
    bool lockChanged = Connected() != !(status.state == VpnState::Disconnected
        && !status.reconnecting);
    if (status.forwardedPort != fStatus.forwardedPort)
        fPanel->PortCopied(false);
    fStatus = status;
    fPanel->SetStatus(status, fTier, fRescope);
    fStrip->SetStatus(status);
    UpdateChangeServer();
    // The kill switch and protocol rows lock while connected.
    if (lockChanged) {
        if (Page* page = Top(kTabSettings))
            Refill(*page);
    }
}


void MobileVpnView::SetServers(std::shared_ptr<const ServerList> servers, int userTier,
    bool rescope, const ClientConfig& config)
{
    bool changed = servers != fServers || userTier != fTier || rescope != fRescope;
    fServers = servers;
    fTier = userTier;
    fRescope = rescope;
    fConfig = config;
    fPanel->SetServers(servers);
    fPanel->SetStatus(fStatus, fTier, fRescope);
    if (changed && Window() != nullptr)
        RefillAll();
}


void MobileVpnView::AccountChanged()
{
    if (Window() != nullptr)
        RefillAll();
}


void MobileVpnView::Reset()
{
    fEditingFavourites = false;
    fSearchText = "";
    fSearch->SetText("");
    for (int tab = kTabCountries; tab < kTabCount; tab++) {
        while (fStacks[tab].size() > 1) {
            fNavs[tab]->Back();
            fStacks[tab].pop_back();
        }
    }
    fTab = fTablet ? kTabCountries : kTabStatus;
    if (Window() != nullptr)
        SelectTab(fTab);
}
