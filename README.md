# GamePath

**Bring your own VPN configs. Choose your apps. Keep your routes working together.**

GamePath is an early-stage Windows gaming tunnel client built with Electron, React,
and Rust. Import WireGuard, OpenVPN (TCP or UDP), L2TP/IPsec, or UDP-capable SOCKS5 nodes and
choose which apps use them. Use one VPN node directly, or
combine paths through an authenticated relay on your own Debian or Ubuntu VPS.

[Download releases](https://github.com/primemb/gamepath/releases) |
[Report a problem](https://github.com/primemb/gamepath/issues) |
[Relay setup](deploy/README.md)

## Get started

1. Install the Windows x64 installer from Releases, when available.
2. Import a WireGuard or OpenVPN config, or add an L2TP/IPsec login. For SOCKS5, use a proxy with working
   `UDP ASSOCIATE` support and select relay mode.
3. Choose **Direct** for one tunnelling node without a VPS, or **Relay** to use
   multiple nodes with a VPS you control.
4. Add the games or programs you want to tunnel, enable your nodes, and connect.

GamePath is alpha software. Multiple routes can help with individual path
failures, but they still share your internet connection. It cannot guarantee
lower ping or prevent interruptions when every available path is affected.

The running app keeps the original GamePath icon and adds a small status badge
in the taskbar and notification area. A grey power badge means both are off,
a blue shield means VPN only, a green controller means Game only, and a shield
with a controller means both are on.
A clock marks connecting or retrying, an amber warning marks unavailable paths,
pause bars mark a VPN paused for Game, and a red cross marks a connection error.
Hover over the tray icon or open its menu for the separate Game and VPN status.
These indicators keep updating when the app is minimized or hidden in the tray.

## Requirements

- Windows x64, with administrator access for the network service and packet capture.
- Your own compatible node configurations; VPN subscriptions are not included.
- For relay mode: a Debian 13+ or Ubuntu 22.04+ VPS with root access for setup.
- To build from source: Node.js 24 LTS, npm, Rust 1.91 or newer with the MSVC toolchain,
  and Visual Studio Build Tools with Desktop development with C++ and a Windows SDK.
  CI uses Windows Server 2022 runners.

## Credits

Created by **primemb**. Discord: **prime_lifesoul**.
Project: https://github.com/primemb/gamepath

## Run the client

```powershell
npm ci
npm run dev
```

Build the Windows installer with:

```powershell
npm run package:windows
```

Packaging removes its temporary staging files after success or failure. Before
packaging, it also clears GamePath build folders older than 24 hours, skipping
folders owned by a running build. Electron and builder download caches are kept
so repeat builds do not need to download them again.

The installer is written to `release\GamePath-Setup-<version>.exe`. It installs
and starts the network service automatically, and the application requests
administrator access at launch. Its uninstaller removes the Windows service,
privileged runtime, control token, routes, and local app data. Settings includes
a manual service reinstall action for repair.

Imported VPN configurations, L2TP/IPsec pre-shared keys and login passwords, and SOCKS5 proxy passwords are encrypted with Electron `safeStorage`, backed by Windows cryptography. Only non-secret metadata is sent to the renderer.

To copy the privileged runtime without starting packet capture, use `deploy\install-windows-service.ps1 -LeaveStopped`. Running the installer from Settings installs and starts the service normally.

## Validate

```powershell
npm run check
cargo test --locked --manifest-path engine/Cargo.toml
cargo test --locked --manifest-path service/Cargo.toml
cargo test --locked --manifest-path relay/Cargo.toml
```

## Current scope

- Import any number of WireGuard `.conf` files.
- Import any number of OpenVPN `.ovpn` files, over UDP or TCP, and run several at once without an adapter or a driver.
- Add L2TP/IPsec nodes backed by the native Windows RAS client, and test the real connection before saving.
- Add any number of SOCKS5 proxy nodes, alone or beside WireGuard routes, and test each one for real UDP support before saving it.
- Use another VPN app's connection, such as Windscribe, as a node: GamePath sends traffic out through that app's network adapter, so its own protocol and anti-censorship carry it, UDP included.
- Share a running session with a console, phone or second PC through a built-in SOCKS5 and HTTP proxy on the local network.
- Enable, disable, and remove individual routes.
- Choose all-system traffic or split-tunnel rules.
- Add split rules for executables, folders, hostnames, and IP ranges.
- Choose relay mode, which adaptively selects paths through a relay you own, or direct mode, which needs no VPS and routes through one WireGuard, OpenVPN or L2TP/IPsec node.
- Configure and test an authenticated relay in a location you choose.
- Add any number of relay locations and enable zero or one at a time.
- Manage enrolled clients from **Game → Connection → More → Manage access** using the VPS's root or sudo SSH login. Revoke a selected client's credential without restarting the relay or interrupting other users; the recognized credential for this PC is protected against accidental revocation. New invitations retain the friend's display name on the server.
- Share a relay with a friend using a personal invitation link or `.gprelay` file. In **Game → Connection**, the owner chooses **Share** and signs in to the VPS over SSH to create separate access; the friend chooses **Import shared relay**, imports from their clipboard or a file, and confirms the endpoint. Each friend still needs their own supported VPN/proxy nodes. New clients are loaded while existing sessions keep running. Older relays need a one-time **More → Update VPS** between games to enable this. Send invitations privately: they contain access credentials.
- Provision or remove a Debian 13+ or Ubuntu 22.04+ VPS over password-authenticated SSH from the client; SSH passwords remain transient and host fingerprints are pinned after first use.
- Start and monitor the Rust engine through private JSON-line IPC.
- Review daily, weekly, monthly, yearly, all-time, or custom-date tunnel usage and reset its local history.
- Detect the installed WireGuard client and active interfaces.
- Validate complete session plans before any route mutation.
- Compile application, folder, hostname, and IP targets into a process-aware WFP interception plan.
- Compute adaptive route decisions in the Rust engine.
- Load and verify the WinDivert WFP capture runtime before activation.
- Encrypt and send sequenced frames through WireGuard, OpenVPN TCP/UDP, Windows L2TP/IPsec, and UDP-capable SOCKS5 paths.
- Monitor provider routes with authenticated probes and check the local uplink separately.
- Duplicate authenticated IP frames across the live paths and verify the complete Windows-to-relay-TUN return loop.
- Detect configs that resolve to the same WireGuard endpoint and reuse the same client identity, then hold overlaps as standby instead of allowing their handshakes to replace each other.
- Hold a second node pointed at one SOCKS5 proxy as standby, since two associations on the same proxy carry no extra path.
- Install an authenticated Windows network service that owns the Wintun and WinDivert data planes and contains its engine in a kill-on-close Job Object.
- Provision an idempotent Debian 13+ or Ubuntu 22.04+ relay with systemd, nftables NAT, TUN forwarding, per-client enrollment, authenticated probes, replay protection, and multipath reply fan-out.

All-traffic mode captures and reinjects IPv4 through Wintun. IPv6 is not carried: on a dual-stack connection, IPv6 keeps using your normal route while a session runs, and the client warns when it detects one.

Split mode compiles IP and CIDR targets straight into the WinDivert kernel filter, so unrelated traffic never leaves the kernel. Executable, folder and hostname targets cannot be expressed in a filter that is fixed when the handle opens, so those plans admit all outbound IPv4 and classify in user space, reinjecting what was not selected — a compatibility backend with a measurable cost, reported as `captureScope` in capture diagnostics. Exact hostnames resolve in the background after capture is ready; a copy-only DNS observer learns later addresses and wildcard subdomains. Capture replacement preserves learned addresses for unchanged hostname rules, so starting or stopping the game beside the VPN does not wait for DNS resolution.

### Gateway pings

By default, GamePath routes public IPv4 pings from all apps through the Game session first. If only VPN is connected, it handles the pings. With both off, Windows routes them normally. Games can measure gateway latency before opening a game connection, without a list of gateway IPs. Split mode keeps LAN pings and GamePath's own uplink and MTU checks on their original paths.

Turn off **Settings > Automatic ICMP routing** to let normal routing and explicit IP or hostname rules handle pings in split mode. This affects both sessions within a few seconds without reconnecting. All-traffic mode is unchanged.

Relay, WireGuard and OpenVPN carry ICMP packets. A VPN app adapter sends a real echo from its own address. Direct SOCKS5 cannot carry ICMP, so unanswered pings time out. Native L2TP/IPsec uses Windows routes, so split mode covers its configured destinations only. VPN direct-list exceptions still apply.

### Name resolution

Both modes send DNS through the tunnel. This is not only about privacy: where DNS answers are filtered by name, a game resolves its own servers to a dead address while the tunnel beside it is perfectly healthy, which looks like the tunnel failing and is not.

All-traffic mode points the tunnel adapter at a resolver reachable through the session. It prefers the relay's own resolver, whose address exists only inside the tunnel and so cannot leak by any route, and falls back to a public resolver reached through the tunnel when the relay has none — a relay installed before this existed keeps working, it just resolves further away. The chosen servers are logged and reported as `dnsServers`. They are cleared when capture stops.

**Remote DNS never falls back to local DNS.** With the option on, lookups assigned to a session resolve through its nodes and, in relay mode, its relay. A timeout or failed transport leaves the lookup on that remote path or fails it; it never sends it to the LAN/ISP resolver, even with the general kill switch off. Split mode redirects UDP and TCP lookups aimed at a router, ISP or loopback resolver to `8.8.8.8` through the tunnel and rewrites replies to appear from the resolver Windows asked. Public-resolver queries stay tunnelled too. This includes local names and private reverse lookups: they may fail remotely instead of leaking locally. Turning remote DNS off permits normal DNS.

While Game and VPN run together, shared Windows DNS follows the game because Windows' DNS Client service does not expose the requesting application. Identifiable app-owned DNS follows its game rule first, otherwise its selected VPN rule; unrelated identifiable apps can use normal DNS. If ownership cannot be separated, the game resolver is the fallback. All-traffic and native L2TP sessions guard against Windows racing a local resolver against the tunnel resolver. Native L2TP installs explicit routes for its remote DNS servers. Unsupported IPv6 classic DNS assigned to an IPv4-only session is blocked instead of sent locally.

Tunnel/proxy bootstrap lookups needed to connect the nodes are kept outside their own tunnel to avoid a resolution loop. Application-managed encrypted DNS follows the application's traffic rules; GamePath does not inspect HTTPS/TLS to identify it. These transport/bootstrap boundaries and the IPv6 traffic limitation below still apply; the remote DNS option is not a claim that every kind of traffic is leak-free.

**Optimistic DNS** (Settings, on by default) answers a repeated lookup at once from an answer the tunnel already brought back, and refreshes it in the background. A recently expired answer — expired by less than its own TTL, between 30 seconds and 5 minutes — is still served at once with a 5-second TTL while its refresh is out, so revisited sites and launchers do not wait a tunnel round trip per name. An older one is only a fallback: the lookup goes to the resolver first, and gets the older answer if the resolver fails or has not answered within 1.5 seconds (up to 1 hour past expiry for the game, 24 hours for the VPN), so lookups keep working through a brief reconnect or path failover without handing out addresses that may have moved. Answers are kept per session and per node, never come from the local resolver, and fake-IP, failed, truncated and zero-TTL answers are never reused. It covers UDP lookups in split and all-traffic sessions; native L2TP sessions resolve through Windows directly. Settings shows each running session's share of lookups served from the cache. The choice applies when a session connects.

To resolve inside the relay rather than through a public resolver, reinstall the relay with `deploy/install-relay.sh`; it configures a resolver bound to the tunnel address only, and refuses port 53 on the public interface so the relay never becomes an open resolver.

Targets and rule-group changes made during a connected split session take effect immediately. GamePath replaces only the capture policy and keeps the encrypted relay paths and session keys alive; newly selected TCP applications use the tunnel for new connections, while UDP sockets already open when the rule is added are discovered automatically.

The repository includes the official signed Wintun 0.14.1 AMD64 DLL and its redistribution license under `vendor/wintun`. The downloaded archive is verified against the SHA-256 published by the Wintun project before the binary is copied into the project.

The WFP prototype backend uses the upstream WinDivert 2.2.2-A x64 runtime under `vendor/windivert`. Its signed driver, user-mode DLL, license, package source, and recorded hashes are included.

See `docs/architecture.md` for the WFP, Winsock, Wintun, and optional WireSock backend design.
See `docs/relay-security.md` and `deploy/README.md` for the encrypted overlay and one-command relay installation.

### Usage statistics

Statistics are stored locally in daily SQLite buckets under the client's app-data directory. Overall sent and received totals count each selected IPv4 packet once; each node reports the bytes carried by its own transport, including relay copies and protocol overhead. Node totals can therefore exceed the overall total. The statistics screen provides calendar-day, current-week, current-month, current-year, all-time, and custom date ranges, plus a reset action. The VPN screen also shows the current session's total, uploaded, and downloaded bytes; these counters begin again when a new VPN session connects.

Application totals come from process-owned split-tunnel flows. Traffic whose process cannot be identified is shown as **Unattributed**. All-traffic mode and native direct L2TP/IPsec do not identify individual applications. Direct L2TP totals come from Windows RAS connection counters, which can include connection overhead and any traffic on that VPN interface. Regular untunnelled traffic is never included; engine-managed totals are IPv4-only.

## Connection modes

**Relay mode** keeps eligible enabled nodes connected to a relay you run. The
adaptive scheduler proactively duplicates sealed packets across the two best
suitable routes, so backup copies are already travelling when a path fails.
Smart adds suitable routes while a carrying route is unstable, then returns
to two after clean probes confirm recovery. Manual uses every healthy enabled route.
Smart prefers comparable routes to different VPN server IPv4 addresses, since
two configurations on the same server can share its stalls.
Latency, jitter, and probe loss affect selection; a severely slower backup or
substantial degradation on both candidates reduces outbound traffic to one
route. The latency and loss shown for a route are current smoothed measures
rather than session averages, so a route that had a bad minute and recovered
reads as recovered. Other enabled paths keep probing and can replace a failed route.
The first authenticated copy wins in each direction, without waiting for the
other paths. Return copies are deduplicated before entering the client queue;
a reply can still rescue a lost packet even if its path is no longer selected
for outgoing traffic. Multiple enabled nodes do not mean every outbound packet
travels through every node. Updated relays send data replies only to the client's
selected routes. Loss repairs in either direction take one healthy standby
when available, otherwise one carrying route. Standby paths keep health probes
and may carry a loss-repair packet, so their traffic counters need not be zero.
Older relays still fan replies out to every recently authenticated endpoint;
update the VPS to apply Smart selection in both directions. This mode
needs a VPS and adds bandwidth overhead for redundancy.

Relay mode also sends **loss repair** in both directions: a small repair packet
that lets the other end rebuild a packet lost on every path, including the
common case where one Wi-Fi or ISP hiccup takes both duplicate copies. With two
or more healthy routes actually carrying data there is one repair per four packets, or per two when
every carrying route has been losing packets for a while; with one carrying route every
packet gets its own. The size switches on the next packet when a route fails or
recovers, while the four-to-two step waits until the loss is sustained and
steps back only after a longer clean spell. Packets are never delayed to build repairs; only a
lost packet waits, a few milliseconds, for its rebuild. It needs an updated
relay, and the dashboard shows **Update the relay to enable** until the relay
supports it.

Failover preserves the relay session and public source address. Its quality
still depends on a usable alternative: a slower backup can increase ping, and
paths sharing an ISP bottleneck or the same relay cannot bypass failure of that
shared segment. Direct mode does not provide multipath failover.

**Automatic relay failover** covers that last case, the relay itself. It is off
by default; turn it on in Settings and pick a standby relay, ideally on a
different provider. A session moves to the standby only when GamePath is sure
the relay is gone: every node has been unable to reach it for 30 seconds while
your own internet is up, and, where this PC can reach the relay directly,
direct probes go unanswered too. Without that direct check the wait is 60
seconds. A relay that freezes and comes back within that time keeps its
session. Moving restarts the session on the standby, so the game sees a new
address and rejoins. The session never moves back by itself: the next session
starts on your selected relay again.

**Direct mode** is for people who have no server to run a relay on. Selected
traffic goes through one WireGuard, OpenVPN or L2TP/IPsec node, which routes it
onward as a normal VPN would. Nothing is duplicated and there is no second path
to fall back on. WireGuard and OpenVPN accept every split selector; native L2TP
split routing accepts IPv4 ranges and exact hostnames, while its all-traffic
mode accepts everything.

Direct mode takes a tunnelling node: WireGuard, OpenVPN or L2TP/IPsec. A SOCKS5 proxy
forwards connections and datagrams; it cannot route the raw packets GamePath
captures, so it needs a relay on the other side to do that. Exactly one node is
used, because combining nodes is the relay's job.

Switching modes needs no provider-side reconfiguration beyond choosing the node.

## L2TP/IPsec nodes

In relay mode, other nodes carry the session while Windows connects L2TP.
Failed dials retry up to five times, showing the latest Windows error and
attempt count. Stopping the session cancels pending dials and their retries.

L2TP/IPsec uses the Windows RAS client. GamePath creates a temporary VPN profile,
dials it from the privileged network service, and removes the connection,
profile and routes on disconnect or lease expiry. In relay mode only the relay
socket uses that adapter; ordinary connections to the same VPS, including SSH,
keep their normal uplink. If RAS drops, the privileged engine redials
that profile without restarting the other relay paths. In direct all-traffic
mode Windows owns the VPN default route. Direct split mode installs IPv4 routes
for CIDRs and the current A records of exact hostnames; application, folder,
wildcard-hostname and IPv6 split targets are not supported. Use all-traffic mode
or a WireGuard/OpenVPN node for the application, folder and wildcard-hostname
selectors.

The service derives the L2TP interface MTU from the uplink route before traffic
starts — 1384 bytes on an ordinary 1500-byte link, and never below 1280 — and
uses an interface-pinned DNS probe for live latency and loss. The probe requires
no permanent route of its own, so direct split mode carries only the targets the
user selected. IPv6 diagnostics follow the machine's preferred public IPv6
route and distinguish traffic carried by the VPN from traffic bypassing it.

## OpenVPN nodes

GamePath speaks OpenVPN itself, in user space, the same way it speaks WireGuard.
There is no separate OpenVPN adapter or driver to install and no `openvpn.exe` to
supervise, so several OpenVPN nodes run side by side in one session and mix
freely with WireGuard and SOCKS5 nodes. Import a provider's `.ovpn` file, enter
the username and password it asks for, and it becomes a node like any other.

**A TCP configuration still carries your game's UDP traffic.** This is worth
being clear about, because it is the opposite of how a TCP-only SOCKS5 proxy
behaves. OpenVPN over TCP is a full IP tunnel: whole packets, UDP included,
travel inside the stream. So one WireGuard node on UDP beside one OpenVPN node
on TCP is a working pair, and both deliver UDP frames to the relay.

The trade-off is that TCP retransmits in order, so a lost segment holds up every
packet behind it — which hurts most on exactly the bad networks a TCP
configuration is chosen for. Prefer a UDP configuration where one works.

**A UDP configuration can retry TCP on the same port.** Some connections
drop the large packets an OpenVPN server sends during its handshake; the server
then retransmits the same oversized packet forever and nothing completes. When
that happens GamePath retries the same server over TCP rather than failing, and
the node list says which transport a node settled on. This succeeds only if the
provider also accepts OpenVPN TCP on that port.

What a configuration may contain:

- `remote` lines over UDP or TCP, including several, and `<connection>` blocks.
- Inline `<ca>`, and either `auth-user-pass` or an inline `<cert>` and `<key>`.
- `tls-auth` or `tls-crypt`, inline, with either key direction.
- `AES-256-GCM`, `AES-128-GCM` or `CHACHA20-POLY1305`, negotiated or named.
- `AES-128-CBC`, `AES-192-CBC` or `AES-256-CBC` with `auth` `MD5`, `SHA1`, `SHA256` or `SHA512`,
  for servers that cannot negotiate a cipher, such as MikroTik RouterOS. When the server pushes
  no `cipher`, GamePath runs the cipher and digest the server announces in its options string.

What is refused, by name and with the reason:

- `dev tap`, which carries Ethernet frames rather than IP packets.
- `ca`, `cert`, `key`, `tls-auth`, `tls-crypt` or `pkcs12` kept in a separate
  file; the block has to be inline, since GamePath stores one self-contained file.
- `tls-crypt-v2`, and `secret` static-key mode.
- Compression of any kind, which leaks information about traffic and adds
  latency. A `no`, `stub` or `stub-v2` stub is accepted.
- `--fragment`, `http-proxy`, `socks-proxy` and `static-challenge`.
- Certificate pinning, revocation or script checks using `peer-fingerprint`, `verify-hash`,
  `crl-verify` or `tls-verify`. GamePath cannot enforce them, so it refuses the file rather than
  silently connecting without them.

The server's certificate is checked against the `<ca>` in the file, inside its
validity dates, and must be marked for server use. The hostname is deliberately
not checked: OpenVPN does not authenticate a server that way, servers are
routinely reached by bare IP, and their certificates routinely carry a name that
matches nothing. Verification itself is never skipped. When the file carries
`verify-x509-name`, the server certificate's subject is checked the way the
reference client checks it, with the `subject`, `name` and `name-prefix` types.

The file and its credentials are encrypted by Windows secure storage and are
decrypted only in the privileged process, at the moment the engine needs them.

## SOCKS5 nodes

A relay session can mix WireGuard, OpenVPN, L2TP/IPsec, and SOCKS5 nodes. GamePath carries game TCP _and_ UDP inside its own authenticated UDP
frames, so a SOCKS5 node only has to move datagrams: the proxy must support
`UDP ASSOCIATE`. Proxies that speak only `CONNECT`, including SSH dynamic
forwarding, cannot be used. Accepting the association is not sufficient either,
so **Test UDP** sends an authenticated frame and waits for the relay's reply
through the proxy before the node is saved.

Beware of testing a proxy with a DNS query. Clients built on sing-box and Xray
— Throne, NekoBox, v2rayN and the rest — answer DNS from their own resolver
instead of forwarding the datagram, so a DNS round trip succeeds even when the
proxy relays no UDP at all. Aim a query at `192.0.2.1`, which is reserved and
routes nowhere: a reply can only have come from the proxy intercepting it.
**Test UDP** does exactly this before reporting a result, and says so when it
finds a proxy in that state. Such a proxy usually needs UDP enabled on its
outbound _and_ on the server it connects to, plus no routing rule blocking UDP
other than port 53.

A SOCKS5 hop adds no encryption of its own. Frames stay sealed and replay
protected end to end, so the proxy operator cannot read or forge game traffic,
but it does see the relay address and the traffic timing that WireGuard hides.

A proxy running on this PC is refused in all-traffic mode: the tunnel would own
the default route the proxy itself needs, and its forwarded traffic would be
captured and looped back. Split-tunnel mode captures only the chosen targets, so
a local proxy is fine there.

## VPN app nodes

Another VPN app on this PC (Windscribe, or any app that leaves a Windows network adapter behind) can be a node.
GamePath binds its sockets to that adapter's address and pins them to it with `IP_UNICAST_IF`, so they leave
through the app's own connection whatever the routing table says. The app keeps its own protocol, server and
anti-censorship settings; GamePath only uses the connection it made. Unlike the app's SOCKS5 proxy gateway, this
carries UDP: Windscribe's gateway refuses `UDP ASSOCIATE`, while its adapter answers STUN.

- **Named, not numbered.** The node stores the adapter's name, or the start of it. `Windscribe` matches
  `WindscribeOpenVPN`, `WindscribeWireguard` or `Windscribe IKEv2`, whichever is connected, and the adapter is
  looked up again whenever the app reconnects with a new address.
- **Test** opens a TCP connection through the adapter and sends a STUN request, which only real UDP forwarding
  answers, and shows the address traffic leaves from.
- **In relay mode** the node is one more route to your relay, wrapped in the app's tunnel. **In the VPN section**
  it carries selected apps, sites and IP ranges, TCP and UDP alike, with name lookups sent through it as well.
  A direct game session cannot use it: GamePath can open connections through another app's adapter but not put
  captured packets into it, so game traffic would have to be re-sent rather than routed.
- **Split-tunnel mode only.** All-traffic mode would capture the app's own connection to its server and loop it
  back into the node.
- Keep the app connected. When it drops, the node stops answering and comes back as soon as the app reconnects.

## Console sharing

Turn on **Console sharing** and every session also opens a proxy on this PC's local network address,
port 1080 by default, so a device that cannot run GamePath can still use the tunnel. The screen shows the
address and port to enter, which devices are connected, what each one is doing now, and their totals;
Statistics keeps per-device usage alongside nodes and applications.

- **SOCKS5** carries TCP (`CONNECT`) and UDP (`UDP ASSOCIATE`). A hostname the client sends is resolved
  through the tunnel, never by this PC's resolver, and UDP DNS queries travel through it like any other
  datagram.
- **HTTP** proxying (`CONNECT` and plain requests) answers on the same port, because that is the only kind
  of proxy PlayStation and Nintendo Switch let you configure. It carries TCP only: sign-in, the store,
  downloads and most matchmaking. Game traffic those consoles send over UDP still leaves directly; a SOCKS5
  client on a router in front of the console carries it too. Xbox has no proxy setting at all.
- **Split-tunnel rules do not apply.** Proxied traffic is carried by the engine's own network stack straight
  into the session, so it is tunnelled in split mode and all-traffic mode alike. With native L2TP/IPsec,
  where Windows routes the VPN itself, the proxy sends through sockets pinned to the VPN adapter instead.
- A login is optional and off by default. When set, it is required by both protocols, and the password is
  encrypted with the other secrets. Changing any setting restarts only the proxy, never the session.
- Only devices on private, link-local and carrier-grade NAT addresses are accepted, and the Windows
  firewall rule the engine adds is limited to the local subnet. If the port is taken, the next free one is
  used and the screen says so.

## VPN

The **VPN** section is a second connection for everyday apps, running beside the game session and never in its
way: a browser, a chat client or a launcher's store can use a VPN while the game uses its own tunnel, and
everything else keeps the normal connection.

- **A default node, connected directly.** WireGuard, OpenVPN, L2TP/IPsec, SOCKS5 or another VPN app's adapter. Nothing is duplicated and
  no relay is involved. Save multiple nodes and choose which is the default; choosing another reconnects a
  running VPN through it. Removing an unused node leaves the connection alone.
- **Its own targets.** Applications, folders, websites and IP ranges, exactly like the game's split rules, or
  all traffic except the game. Edits apply live, without reconnecting.
- **Each target can use its own node.** In split mode, pick a node beside any target: Chrome through a SOCKS5
  proxy, Discord through WireGuard, everything else through the default node. Up to eight nodes run at once,
  each with its own tunnel, and a connection stays on the node it started on. Moving a target between nodes
  already in use applies live; bringing a node in or leaving one unused reconnects the VPN. A website or IP
  rule applies in every app, so it wins over an app rule for that site. A node that stops answering is shown
  on its own targets and dialled again in the background; the other nodes keep running. L2TP/IPsec is
  routed by Windows for the whole VPN, so it can only be used alone.
- **Names resolve through the target's node.** A website's lookups go through its node from any app. Apps that
  look names up themselves (Chrome, Edge, Discord and other Chromium apps) resolve through their own node.
  Windows' resolver answers for most other apps and does not say which app asked, so those lookups go through
  the default node, or through the game's route while a game session runs. Remote DNS stays fail closed on
  every node.
- **The game always comes first.** Whatever the game session selects goes through the game, even if the VPN
  lists it too; such a target is marked **Game rule wins**. A game session in all-traffic mode pauses the VPN,
  which resumes by itself when that session stops or switches to split mode. Starting the game is never
  refused because of the VPN.
- **SOCKS5 forwards everything.** TCP is carried with `CONNECT` and UDP with `UDP ASSOCIATE`; if the proxy has
  no UDP support, its UDP traffic is lost, and nothing is ever sent around the proxy instead. Name lookups go
  over TCP through it, so they work through TCP-only proxies too. **Test proxy** logs in and opens a
  connection through it, with no relay needed.
- **L2TP/IPsec routes by address.** In split mode it carries websites and IP ranges, not individual apps; use
  all-traffic mode or another kind of node for those, as with direct game sessions.
- **Kill switch** (off by default). While the node is not answering, selected apps are blocked instead of
  using the normal connection. Remote DNS fails closed independently of this setting. During an automatic reconnect there is a gap
  of a second or two where it cannot hold traffic.
- **It stays up.** A dropped VPN reconnects on its own, quickly at first and then every 30 s, and right away
  after the PC wakes from sleep. A VPN left on when the app quits comes back on at the next launch. The tray
  menu has a **Connect VPN** / **Disconnect VPN** item for use while a game is fullscreen.
- Its traffic is counted apart from the game's, under **VPN** on the Statistics screen.

### Direct sites

**VPN → Direct sites** lets local sites skip the VPN and use the normal connection, as Throne's **Bypass Iran**
route profile does. Domestic sites then load at local speed, and services that refuse foreign visitors (banks,
payment gateways, government sites) keep working while everything else uses the VPN.

- **Downloaded lists, not bundled data.** **Download** fetches the two lists Throne uses, from
  [Chocolate4U/Iran-clash-rules](https://github.com/Chocolate4U/Iran-clash-rules) in plain text:
  **Iran IP ranges** (`geoip:ir`, about 2,200 IPv4 ranges) and **Iranian websites** (`geosite:category-ir`,
  every `.ir` name plus about 57,000 Iranian sites on other domains). jsDelivr is tried first, then GitHub.
  A download that is not a real list, such as a filter's block page, is rejected and the previous copy is
  kept. **Update** fetches a fresh copy, and lists in use refresh themselves once they are a week old. If
  every mirror is filtered, turn the VPN on in all-traffic mode and download again.
- **Your own sites and addresses.** Add a website (it includes its subdomains), a pasted link (only its site
  is kept), or an IPv4 address or range.
- **Live.** Turning the feature, a list or an entry on or off applies to a running VPN without reconnecting.
- **All-traffic mode** routes the listed ranges around the tunnel through the physical gateway, so direct
  traffic never leaves the kernel. **Split mode** leaves listed destinations out of the apps the VPN carries.
- **Names still resolve through the VPN.** A listed website's addresses become direct as its answer arrives.
  A connection already open through the VPN stays on it, so nothing is cut mid-transfer.
- **The game is never affected.** Only the VPN has a direct list; the game's capture still takes what it
  selects first.
- L2TP/IPsec nodes are routed by Windows and cannot leave sites out; use a WireGuard, OpenVPN or SOCKS5 node.
  A site sharing a CDN address with a listed site also goes direct; IPv6 is not carried either way.

Turning the VPN off ends its existing TCP connections so apps can reconnect over your normal route.
If a SOCKS5 proxy returns fake-IP DNS answers, an app's own DNS cache can retain them; use real-IP DNS in the
proxy to avoid needing to restart that app after disconnecting.

IPv6 is not carried, as for the game: on a dual-stack connection, a selected app can still reach a site over
IPv6 directly. `npm run vpn:coexist-test` checks both sessions together on a real machine.

SOCKS5 VPN health probes require a matching DNS response through the proxy, rather than just acceptance of
a local SOCKS connection. Three missed probes report an outage; remote DNS stays inside the VPN until you
disconnect or the path recovers. A proxy that synthesizes DNS locally can still answer while its remote
transport is down, so this is not a guarantee that every website or game is reachable.

## CI and tagged releases

[GitHub Actions](.github/workflows/ci.yml) runs on pull requests, pushes to
`main` or `master`, version tags beginning with `v`, and manual runs.

- **Windows:** formatting, JavaScript tests, frontend build, native builds,
  and Rust engine/service tests.
- **Linux:** relay tests and a release build on Ubuntu 22.04.
- **Version tag push:** after both jobs pass, publish a GitHub Release containing
  `GamePath-Setup-<version>.exe` and `SHA256SUMS.txt`, with generated release notes.
  Tags with a prerelease suffix, such as `v0.1.16-beta.1`, create prereleases.

The tag must exactly match `v` plus the version in `package.json`. For example,
from a clean checkout after committing your changes:

```powershell
npm version 0.1.16
git push origin HEAD
git push origin v0.1.16
```

`npm version` updates `package.json` and `package-lock.json`, creates a commit,
and creates the matching tag. Replace the example with the next unused version.
Commit and push the workflow before pushing a release tag. Do not move a
published tag: use a new version instead. Existing releases are never overwritten.

The workflow uses GitHub's automatic `GITHUB_TOKEN`; no personal access token is
required. Repository policy must allow GitHub Actions and the release job's
`contents: write` permission. Pull-request and build jobs have read-only access.
Manual runs validate the code; publication requires a tag push.

Installers are **not code-signed** by this workflow. Bundled upstream drivers
retain their own signatures. Compare the installer SHA-256 against the checksum
in the same release. No VPS credentials are used by CI, and releasing a new
installer does not update a deployed relay automatically. Update your relay
through the client or the [deployment script](deploy/README.md) when required.

Tests that need a real VPN provider, relay, or privileged packet capture are not
run on hosted CI. Test a release with real connections before recommending it
for regular use.
