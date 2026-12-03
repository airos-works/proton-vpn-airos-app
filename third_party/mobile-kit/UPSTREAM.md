# air/OS Mobile Kit

`MobileKit.h` is Mobile Kit version 3 from the air/OS Haiku fork, distributed
under the MIT license. A pinned copy lets Proton VPN build with Haiku SDKs that
predate Mobile Kit; on air/OS the system header is the same file.

[Upstream header at 1b43406](https://github.com/airos-works/haiku/blob/1b434062978aed74ffa79a062faaf4d28b8966b5/headers/os/MobileKit.h)

Local change, from upstream commit 610010f56c (branch mobile-shell-prefs-a,
not yet on master): `TableView::Invoke()` sends a row's message only for
`B_CONTROL_INVOKED`, so that a tap no longer sends it twice (once when the
selection changes, once on release). Drop it when the pinned copy is updated.
