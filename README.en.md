<p align="center">
  <img src="docs/assets/rdx-banner.svg" width="100%" alt="RDX VPN™">
</p>

<p align="center">
  <a href="README.md">فارسی</a> · <strong>English</strong> ·
  <a href="https://github.com/Hosin-rd-x/RdxVpn/releases/latest">Download stable</a> ·
  <a href="https://github.com/Hosin-rd-x/RdxVpn/releases">All releases and betas</a>
</p>

# RDX VPN™ for Android

Manage subscriptions and individual VPN or proxy profiles, compare servers and choose which apps use the tunnel. The interface supports English and Persian, with light and dark themes.

## Install and connect

1. Choose **Download stable** for everyday use. To test a beta, open **All releases and betas** and look for a `Pre-release` with `beta` in its version.
2. Under **Assets**, download the APK, not a source archive. Beta builds require an `arm64-v8a` device running Android 7 or later.
3. Install the APK. In Servers, add a subscription link, scan a QR code or choose a built-in group. Select a server, connect and approve Android’s VPN prompt the first time.

## Connection options

- **Built-in groups:** `RDX - CF` for Cloudflare profiles, `RDX - SERVER` and the `SSTP` list.
- **Foxy:** Firefox relays have their own section. Country flags next to server names help you choose a location.
- **Aether:** start in automatic mode or edit the route settings manually.
- **Psiphon:** available as a standalone connection.
- **Your own profiles:** import share links, Xray and sing-box JSON, OpenVPN `.ovpn` files or Amnezia `vpn://` links. Other options include WireGuard, AmneziaWG, SSH, OpenConnect, IKEv2 and DNS tunnels.

Use **Auto-select** to switch between servers in a group as conditions change. The speed test, MTU finder and live log help diagnose connection problems.

## Upgrading from an earlier beta

Back up your profiles before updating. If you used Psiphon as a second hop after Aether, run **Aether without that hop** or select **standalone Psiphon** instead. Root-based SNI spoofing has been removed. The Android app does not include Tor.

## Beta builds and release branches

Build beta APKs for `arm64-v8a` only, using [GitHub Actions](https://github.com/Hosin-rd-x/RdxVpn/actions). With workflow access, select [android-release](.github/workflows/android-release.yml), choose **Run workflow** and select `beta`. For a test build without publication, set `publish_release` to `false`. Download the `arm64-v8a` output under **Artifacts** on the successful run.

- `feature/*` isolates individual changes. Merge them into `develop` for integration testing.
- `beta` is for pre-release testing. Beta releases do not replace the stable **Latest** download.
- `main` carries stable releases. Merge approved changes without rewriting stable history or moving published tags.

## Credits

RDX VPN™ is a fork of [ZedSecure (ZedSource)](https://github.com/CluvexStudio/ZedSecure) by
CluvexStudio, reused here under AGPL-3.0. The design, most of the code and the engines listed below
come from that project — thanks to its authors.

The DNSTT and VayDNS modes of the DNS tunnel are built with the
[VayDNS](https://github.com/net2share/vaydns) library, a fork of [dnstt](https://www.bamsoftware.com/software/dnstt/). The MasterDNS mode is a separate engine, credited below.

The main ideas of the tunnel come from [SlipNet](https://github.com/anonvector/SlipNet) by anonvector: DNS over plain TCP (VayDNS does not have this by itself), the fan-out and round-robin resolver modes with spread count, the DNS pool that picks the fastest resolvers on each connect, the global resolver override and prevent-DNS-fallback settings, and the design and text of the DNS and SSH settings.

Versions before 3.0.9 used SlipNet's own engine, including its TCP transport, inside the core. Since 3.0.9, the engine is `zeddns`, written for this app. It has the same features, but with its own code.

RDX VPN™ stands on [Xray-core](https://github.com/XTLS/Xray-core), [sing-box](https://github.com/SagerNet/sing-box), [MasterDnsVPN](https://github.com/masterking32/MasterDnsVPN), [AmneziaWG](https://github.com/amnezia-vpn/amneziawg-go), [OpenConnect](https://www.infradead.org/openconnect/), [hev-socks5-tunnel](https://github.com/heiher/hev-socks5-tunnel), and [zeptun](https://github.com/Noisemux/zeptun). Their licences are in [NOTICE](NOTICE).

## License

[AGPL-3.0](LICENSE). The core also links sing-box, Psiphon and sing-openvpn, which are GPL-3.0;
section 13 of GPL-3.0 allows combining them with AGPL-3.0 code, and each keeps its own licence.

[Copyright](COPYRIGHT) · [Aether notice](AETHER-NOTICE.md) · [Open-SSTP-Client license](third_party_Open-SSTP-Client-LICENSE.txt)
