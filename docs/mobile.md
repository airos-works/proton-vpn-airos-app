# Mobile view (air/OS Mobile)

Proton VPN declares Mobile Kit support (`resource(1, "Mobile Kit") #'MOBV'` in
`resources/ProtonVPN.rdef`), so `MobileShell` lists it and adopts its main
window as a primary window: borderless, filling the work area between the
shell's bars. The window switches between the desktop and the mobile
presentation whenever the shell starts or quits (`B_MOBILE_VIEW_CHANGED`),
with the app running; the connection, the account and the settings are the
same in both.

The header is a pinned copy in `third_party/mobile-kit/` (see `UPSTREAM.md`),
so the app builds with SDKs that predate Mobile Kit.

## Code

| File | What |
|------|------|
| `src/ui/MobileView.{h,cpp}` | `MobileVpnView`, the signed-in screen of the mobile presentation: status panel, tabs, navigation stacks and table pages |
| `src/ui/MainWindow.cpp` | `SetMobileView()`: hides the menu bar, lifts the size limits, swaps the VPN card for `MobileVpnView`, puts a title bar over the signed-out screens and restores everything for the desktop |
| `src/ui/LoginViews.cpp` | `SetTouch()` on the sign-in and two-factor views: touch-size fields and buttons, a centred column on tablets |
| `src/ui/SettingsWindow.cpp` | `SettingsWithNetShield()`, `SettingsWithCustomDns()`, `SaveSettings()`: the settings rules shared by the desktop window and the mobile pages |
| `src/ui/VpnView.cpp` | `ChangeServerState()`: the free plan's Change server cooldown, shared with the mobile status panel |

The mobile pages hold no settings logic of their own: every switch and choice
goes through the same functions as the desktop Settings window and is applied
at once, as there.

## Layouts

The layout follows the window's width: below 17 x `TargetSize()` (765 pixels
at the default font) it is a phone, wider a tablet. It changes on
`FrameResized`, so rotation and the on-screen keyboard re-lay it out.

### Phone (one column)

- A bottom bar with a segmented control: **Status**, **Countries**,
  **Profiles**, **Settings**. Each tab keeps its own navigation stack.
- **Status**: a title bar with a More button (an action sheet: Refresh server
  list, Settings, Release notes, Report an issue, About, Sign out); a display
  "map" with a latitude/longitude grid and a dot for every server location
  (the connected one lit); the shield, the state (Unprotected / Connecting /
  Protected), the server, IP and protocol, the forwarded port (tap to copy);
  Change server on the free plan when the server offers it; and the big
  **Quick Connect** / **Disconnect** / **Cancel Connection** pill.
- On the other tabs a strip above the tab bar shows the state with a
  Connect / Disconnect button; tapping the state goes to Status.
- **Countries**: a search field (countries, cities and servers, grouped) and a
  table of countries with flags, cities or servers and features; free plans
  see "Free locations" and "Plus locations". A country drills down to
  "Fastest in ...", each city with its own fastest row and servers (load bar
  and percentage), and "Via Secure Core". The star in the bar adds or removes
  the country as a favourite. Locked rows open an "Available with VPN Plus"
  sheet with Upgrade.
- **Profiles**: Fastest server and the favourites (the same list as the
  tray's pinned servers), Edit to delete them, "Add a favourite" for a country
  code, city or server name.
- **Settings**: grouped tables. Account (plan, Manage account, Refresh);
  Features (NetShield page, Kill switch switch and mode page, Port forwarding);
  Connection (Protocol page, VPN Accelerator, Moderate NAT, IPv6, Custom DNS
  switch and servers page); General (Auto connect page, Start minimized, crash
  reports); Release notes, Report an issue, About and Sign out. Paid features
  show "Available with VPN Plus" on the free plan; settings that cannot change
  while connected say why.

### Tablet (two columns)

The status (map, state and the Quick Connect button) is a column on the left
with its own title bar; the right column has a bar with Back, the page title,
a segmented control (Countries / Profiles / Settings) and the page's action,
and the pages below it. No bottom bar.

### Signed out

The sign-in, two-factor and loading screens keep their desktop views under a
title bar, with touch-size fields and buttons; on a tablet the form is a
centred column. Notifications show as the desktop banner; successes also as a
toast.

## Testing

Use the fake Proton backend (`tools/fake-proton.sh`, see `docs/TESTING.md`),
never a real account. In the mobile test VM:

1. Start the fake backend on the host and set the guest environment as
   `tools/vm-fakeenv.sh` does (`PROTON_VPN_API_URL=http://10.0.2.2:18080`,
   `PROTON_VPN_API_PINS=none` and the CA files).
2. Quit an installed Proton VPN, copy the build to
   `~/config/non-packaged/apps/ProtonVPN/` (with `helpers/`), start it, then
   start `MobileShell`.
3. Sign in as `demo`/`demo` (Plus), `free`/`free` or `twofa`/`twofa` (code
   `123456`). Check phone (720x1280) and tablet (1280x800), connect and
   disconnect, then quit the shell and check that the desktop window comes
   back at its old frame.

## Known gaps

- The map is a grid with server dots, not a drawn world map (no map data in
  the app).
- Profiles are the favourites the app already keeps; there are no editable
  connection profiles as in the Proton phone apps.
- Release notes, Report an issue and About still open their desktop windows
  (they fit a phone but are not touch-sized).
- MobileShell keeps its navigation bar laid out for the old screen size after
  a mode change (a shell issue, not the app's).
