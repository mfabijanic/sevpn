# sevpn – SoftEther VPN client manager for Linux

![sevpn main window with a connected VPN](docs/screenshot.png)

This is an independent project. It is not affiliated with or endorsed by the SoftEther VPN
Project.

- **sevpnd** – system service (D-Bus `net.sevpn.Manager1`). It controls the SoftEther
  `vpnclient`, and NetworkManager configures IP, routes (including DHCP option 121) and DNS
  on the `vpn_<nic>` interface. Without NetworkManager it falls back to dhclient with
  systemd-resolved or resolv.conf.
- **sevpnctl** – command line tool: `list`, `up`, `down`, `status`, `watch`, `diag`, `log`,
  `import-vpn`, `import-legacy`, `export-vpn`, `export-legacy`, `password`, `bypass`. Tab completion in bash needs the
  `bash-completion` package.
- **sevpn-gui** – GTK 4 / libadwaita window and tray icon (StatusNotifierItem).

The interface language follows the system locale (English, Croatian), and it can be changed
in Preferences. On Omarchy the window takes the colors of the active theme and follows theme
changes; "Omarchy theme colors" in Preferences switches this off.

## Requirements

- SoftEther VPN Client (`vpnclient`, `vpncmd`), preferably from a package: on Arch Linux and
  Omarchy the AUR package `softethervpn` (`yay -S softethervpn`). Leave its
  `softethervpn-client.service` disabled: sevpnd starts and stops `vpnclient` itself. The client
  is detected in the package locations (`/usr/lib/softethervpn`, `/usr/libexec/softether`,
  `/usr/lib/softether`), then in `/opt/softether/vpnclient`, `/opt/vpnclient`,
  `/usr/local/vpnclient` and `PATH`, or in the directory set as `vpnclient_dir` in
  `/etc/sevpn/daemon.toml`. sevpnd runs it as root, so it uses only a client that root owns and
  that is not writable by others (also every directory above it); a client unpacked by hand into
  a directory you own is skipped with a warning in the journal.
- GTK ≥ 4.16 and libadwaita ≥ 1.6, polkit, D-Bus. NetworkManager is recommended.

## Build and install

On Arch Linux / Omarchy (x86_64) the [releases](https://github.com/mfabijanic/sevpn/releases)
carry a ready package. It is built from the tag by the Release workflow, which also publishes
a build provenance attestation:

```sh
sha256sum -c SHA256SUMS
gh attestation verify sevpn-*.pkg.tar.zst --repo mfabijanic/sevpn   # optional
sudo pacman -U sevpn-*.pkg.tar.zst
```

To build it yourself, or on other distributions:

```sh
# Arch Linux / Omarchy
cd packaging/arch && makepkg -si

# Ubuntu 26.04 / Debian: built in an Ubuntu container (podman or docker)
scripts/build-deb.sh && sudo apt install ./target/ubuntu/sevpn_*.deb

# Fedora / openSUSE: built in a Fedora container
scripts/build-rpm.sh && sudo dnf install ./target/fedora/sevpn-*.rpm

# Without a package
cargo build --release --workspace && sudo scripts/install.sh
```

`build-deb.sh` and `build-rpm.sh` build inside a container of the target distribution, so the
binaries link against its libraries. Use `--local` to build on the current system instead
(needs `cargo install cargo-deb` or `cargo-generate-rpm`).

Connecting needs no administrator password for the active local user (polkit
`net.sevpn.connect`). Editing, importing and setting passwords do (`net.sevpn.configure`).

When the VPN server rejects the login, connecting stops at once with "The VPN server rejected
the login" instead of trying again: set the password again (`sevpnctl -c <name> password`, or edit
the connection) and check the authentication type (`auth_type`: `standard` for a password the VPN
server checks, `radius` for RADIUS or a Windows domain). `sevpnctl -c <name> diag` shows the
authentication type and the last failure the SoftEther VPN Client reported.

The status shows whether SoftEther's UDP acceleration is in use. It is allowed by default. For
up to 30 seconds after connecting the status may say that it is being checked: the session starts
on TCP and moves to UDP once SoftEther has confirmed that UDP works. When the status then says it
is allowed on the server but UDP does not get through, a firewall or NAT in front of the server
(or on the local network) passes only the TCP connection. The session then stays on TCP and
works; UDP gives lower latency and better throughput on lossy links (Wi-Fi, mobile), and only the
network or the server's administrator can open it.

## Connections

Connections are stored in `/etc/sevpn/connections/<name>.toml`. You can create them in the
GUI, or import them from a `.vpn` file exported by the Windows SoftEther VPN Client Manager:

```sh
sevpnctl import-vpn my.vpn
sevpnctl -c my password
sevpnctl -c my up
sevpnctl -c my diag
```

A connection can be exported in the same formats (also from the GUI connection menu):
`sevpnctl -c my export-vpn -o my.vpn` writes the SoftEther account without the saved
password (set it again after importing), and `sevpnctl -c my export-legacy -o my.conf`
writes every sevpn setting (routes, DNS, kill switch, …) as `KEY="value"` lines, which
`import-legacy` reads back.

## Status bars

`sevpnctl list --json` prints the connections as JSON. `sevpnctl monitor` prints the same list
as one JSON line on start, on every state change, when a connection is saved, deleted or
imported, when the daemon comes or goes, and every 30 seconds (`-n`). It ends when its reader closes. The Omarchy bar plugin `sevpn-omarchy` is built
on this.

## Local networks

With all traffic through the VPN, networks behind your local router (other subnets at home)
are not reachable. "Allow local network" in the connection editor sends them past the VPN:

```toml
allow_lan = true
local_networks = ["192.0.2.10", "198.51.100.0/24"]
```

With the kill switch on, `allow_lan` also lets through the directly connected private network.
Changes apply to an active connection within seconds. On another network the listed addresses
go to that network's router, so switch it off where you do not need it.

## Kill switch

`killswitch = true` ("Kill switch" in the connection editor) blocks all outgoing traffic that
does not go through the VPN, with nftables. It takes effect while connecting and stays when the
VPN drops, until the VPN is up again or you lift the block:

- GUI and tray: **Unblock**
- command line: `sevpnctl -c my down`
- if the service does not respond: `sudo nft delete table inet sevpn_killswitch_my`
  (characters other than letters and digits in the name become `_`)

If the very first connection attempt fails, nothing stays blocked. Stopping the `sevpnd` service
also lifts the block. While DNS is blocked, reconnecting uses the last known server addresses; if
the server has moved, unblock first and connect again.

Forwarded traffic, such as that of containers and virtual machines, is not blocked.

## Internet bypass

The internet bypass is a temporary split tunnel. Internet traffic and DNS go out through the
local network (Wi-Fi or Ethernet), as they did before connecting. The VPN stays connected, and
the networks it routes (pushed routes and `routes`) stay reachable through it. Switch it on with
**Internet bypass** on the connection page or in the tray menu, or on the command line:

```sh
sevpnctl -c my bypass on
sevpnctl -c my bypass off
```

While the bypass is on, the VPN's default route and DNS settings are removed. The local default
route then carries internet traffic, and local DNS servers resolve all names, including internal
ones. Connections opened before the switch that used the VPN address break, and applications
reconnect.

The bypass is off by default and has these limits:

- **The connection must allow it.** A connection allows the bypass only with
  `allow_bypass = true` ("Allow internet bypass" in the connection editor; changing it needs
  the administrator password). Allow it only where company policy permits internet access and
  external DNS outside the VPN. With the bypass on, the company's DNS and firewall no longer
  see or filter that traffic, so it is also a way for data to leave.
- **Never with the kill switch.** The service refuses the bypass while the kill switch is on.
  The bypass also ends when the kill switch is switched on.
- **It does not last.** It is never saved. It ends when you disconnect, when the VPN drops and
  reconnects, and when the `sevpnd` service restarts.

## IPv6

- **IPv6 mode `auto` (default).** Like the Windows client, the VPN interface takes IPv6
  (SLAAC/DHCPv6) when the virtual hub offers it. A VPN without IPv6 still connects.
  `ipv6 = "disabled"` switches IPv6 off on the VPN interface.
- **Routes and DNS servers.** `routes` and `dns_servers` accept IPv4 and IPv6. Host routes to
  the VPN server are added for its A and AAAA records.
- **IPv6 leak protection** (`block_ipv6_leak`, on by default). While the IPv4 default route goes
  through the VPN, IPv6 traffic that would not go through the VPN is rejected (nftables
  table `sevpn_v6leak_<name>`). IPv6 through the VPN itself is not affected.
- **Without NetworkManager.** The kernel configures IPv6 from router advertisements. IPv6 DNS
  servers announced in router advertisements (RDNSS) are not used; list them in
  `dns_servers` instead.

## Security notes

- **Server certificate.** sevpn does not turn on SoftEther's verification of the server
  certificate, which is off by default. Without it, someone who controls the network can pose as
  the VPN server. With RADIUS / NT domain authentication they can then read your password. You can
  turn it on with `vpncmd` (`AccountServerCertEnable`).
- **NetworkManager connectivity check.** When NetworkManager's connectivity check fails on the
  VPN interface, NetworkManager adds 20000 to the metric of the VPN default route, and internet
  traffic would leave through the local network. This happens when the network blocks the
  check URL, and for a short time after the internet bypass. sevpn then keeps internet traffic
  in the VPN with the routes `0.0.0.0/1` and `128.0.0.0/1` (`::/1` and `8000::/1` for IPv6),
  until the metric is normal again. `sevpnctl diag` shows them.
- **Other local users.** Any user of the computer can list the connections and their status
  (server, hub, user name, addresses). Passwords are stored by the SoftEther VPN Client and are
  never shown.

## Development

```sh
cargo run -p sevpnd -- --session --no-polkit --config dev/daemon.toml   # session bus
SEVPN_BUS=session cargo run -p sevpnctl -- list
SEVPN_BUS=session cargo run -p sevpn-gui
```

Tests that need a network namespace (netlink and nftables against the kernel, without root):

```sh
unshare -rn cargo test -p sevpnd -- --ignored netns
```

Put local test data (real connections, `.vpn` exports) only in `local/`, which is not
committed. `scripts/check-no-local-data.sh` checks the sources and built packages against the
strings listed in `local/forbidden-patterns.txt` and runs automatically during packaging.
