<div align="center">

# minecraft-xdp-guard

**DDoS protection for Minecraft servers that runs inside your network card.**
Java, Bedrock, NetherNet, Simple Voice Chat and IPv6. Floods are dropped
before the kernel, your proxy or your server spends anything on them.

[![Release](https://img.shields.io/github/v/release/regksemx/minecraft-xdp-guard?label=release)](../../releases/latest)
[![Servers](https://img.shields.io/endpoint?url=https%3A%2F%2Fstats.olune.me%2Fv1%2Fbadge%2Fservers)](https://stats.olune.me/)
[![Players](https://img.shields.io/endpoint?url=https%3A%2F%2Fstats.olune.me%2Fv1%2Fbadge%2Fplayers)](https://stats.olune.me/)
![Kernel](https://img.shields.io/badge/linux-5.11%2B-informational)
![License](https://img.shields.io/badge/license-BSD--3--Clause%20%2F%20GPL--2.0-blue)

[Quick start](#quick-start) ·
[Under attack](#under-attack) ·
[How it works](#how-it-works) ·
[Operating](#operating) ·
[FAQ](#faq) ·
[All options](docs/configuration.md) ·
[Live stats](https://stats.olune.me/)

</div>

<a href="https://stats.olune.me/">
<picture>
  <source media="(prefers-color-scheme: dark)" srcset="https://stats.olune.me/v1/chart.svg?theme=dark">
  <img alt="Servers protected, players connected and packets dropped today, live" src="https://stats.olune.me/v1/chart.svg">
</picture>
</a>

## Why

- **Cheap enough to win.** 16-29 ns per packet on every path. On the same
  machine the kernel alone runs out of CPU at 1.9 million SYNs per second;
  with the filter it takes in 9 million.
- **Covers what a public server exposes.** Java handshakes and logins, Bedrock
  RakNet, NetherNet (Bedrock 26.x), Simple Voice Chat, any other TCP or UDP
  port, over IPv4 and IPv6.
- **Players do not notice.** Players who have been online for a few minutes
  skip the attack budgets, restarts and upgrades keep every connection, and a
  crashed loader leaves the filter running.

Based on [Outfluencer/Minecraft-XDP-eBPF](https://github.com/Outfluencer/Minecraft-XDP-eBPF),
which filters Minecraft Java over IPv4. All of its inspection is still here.

## Quick start

One command on the server (Linux 5.11+, x86_64, root):

```bash
curl -fsSL https://raw.githubusercontent.com/regksemx/minecraft-xdp-guard/main/install.sh | sudo bash
```

```
minecraft-xdp-guard installer
  ✓ Linux 6.12.38+deb13-amd64, x86_64, root, /sys/fs/bpf mounted
  ✓ interface: eth0, driver igb (--interface to change)
  found listening:
    tcp 25565 java (v6)
    udp 19132 bedrock (v4)
    udp 24454 voice chat (v4)
  Host names players connect with, comma separated (empty: any): play.example.com, *.example.com
  ✓ downloaded 1.0.2, sha256 ok
  ✓ /etc/minecraft-xdp/config.toml written (hosts: play.example.com, *.example.com)
  ✓ the kernel accepts the filter (--check)
  ✓ installed /usr/local/sbin/xdp-loader
  ✓ minecraft-xdp.service enabled and started
```

It finds the interface and the game ports that listen on the machine
(Java 25565, Bedrock 19132, NetherNet signaling, Simple Voice Chat 24454),
turns on protection for each, inspects IPv6 when they listen on it, switches
to adopting forwarded connections when Docker publishes them, and writes a
documented `/etc/minecraft-xdp/config.toml`. Then it installs the latest
release (checked against its SHA-256) as a systemd service and runs the
doctor.

**Run it again to upgrade**: the config stays, and the new binary takes over
the running filter without disconnecting anybody. Options: `--yes` (no
questions), `--hosts a,b`, `--interface eth0`, `--telemetry` /
`--no-telemetry` (answer the [telemetry](#telemetry) question up front),
`--version v1.0.2`, `--uninstall` (`--purge` removes config and state too).

Every download is checked against the release's SHA256SUMS, and, when an
authenticated `gh` is on the machine, against its build attestation from
GitHub Actions. To check by hand, see [SECURITY.md](SECURITY.md#verifying-a-release).

### The doctor

`sudo xdp-loader doctor` checks the kernel, the interface, the config and the
running filter against what actually listens on the machine, and says what
to change:

```
minecraft-xdp-guard 1.0.2 doctor
  ✓ kernel 6.12.38+deb13-amd64
  ✓ the kernel accepts the filter with this configuration
  ✓ attached to eth0 in native driver mode
  ✓ players right now: 412 Java, 57 Bedrock, 9 NetherNet, 130 voice chat
  ✗ udp 24454 (Simple Voice Chat) is listening but not protected
      → add start_port = 24454 and end_port = 24454 to [voice]
  ✗ protected ports listen on IPv6, but ipv6 = "pass" lets IPv6 floods around the filter
      → set [xdp] ipv6 = "inspect"
  ! [java] hosts is empty: handshakes for the bare IP or any name get through to inspection
      → list the names players connect with, e.g. hosts = ["play.example.com", "*.example.com"]
```

Edit `/etc/minecraft-xdp/config.toml`, then `systemctl reload minecraft-xdp`.

<details>
<summary><b>Install by hand</b></summary>

Download the static binary (x86_64, no dependencies, the BPF program built
in) and try it:

```bash
curl -fLo xdp-loader https://github.com/regksemx/minecraft-xdp-guard/releases/latest/download/xdp-loader
chmod +x xdp-loader
sudo ./xdp-loader --check    # does this kernel accept the filter?
sudo ./xdp-loader eth0       # the interface players arrive on
```

The first start writes a `config.toml` with every option documented and
protects Java on port 25565. Add the names players connect with, so that
everything aimed at the bare address is dropped:

```toml
[java]
hosts = ["play.example.com", "*.example.com"]
```

To keep it running, install the [systemd unit](deploy/minecraft-xdp.service):

```bash
sudo install -m 755 xdp-loader /usr/local/sbin/xdp-loader
sudo install -d /etc/minecraft-xdp /var/log/minecraft-xdp
sudo install -m 644 config.toml /etc/minecraft-xdp/config.toml
sudo install -m 644 deploy/minecraft-xdp.service /etc/systemd/system/   # set your interface in ExecStart
sudo systemctl enable --now minecraft-xdp
```
</details>

### Recipes

The installer sets these up for the ports it finds. By hand, add the blocks
for what your server runs; ports are the usual defaults.

<details>
<summary><b>Bedrock through Geyser</b> (RakNet, udp 19132)</summary>

```toml
[bedrock]
start_port = 19132
end_port = 19132
# answer server list pings from the filter with the real server's pong
pong_from = "127.0.0.1:19132"
```
</details>

<details>
<summary><b>NetherNet</b> (Bedrock 26.x: signaling on tcp 19132, WebRTC on udp)</summary>

```toml
[tcp_guard]
start_port = 19132
end_port = 19132

[nethernet]
ice_start_port = 27020
ice_end_port = 27029
```
</details>

<details>
<summary><b>Simple Voice Chat</b> (udp 24454)</summary>

```toml
[voice]
start_port = 24454
end_port = 24454
```
</details>

<details>
<summary><b>IPv6</b></summary>

```toml
[xdp]
# "inspect": the same rules as IPv4. "drop" if players never use IPv6,
# so that it is no way around the filter.
ipv6 = "inspect"
```
</details>

<details>
<summary><b>Attack budgets</b> for a 1 Gbit/s port</summary>

```toml
[attack]
retry_table_slots = 16777216
syn_budget = 6000
login_budget = 300
status_budget = 1500
ping_budget = 3000
udp_session_budget = 300
```

Budgets fitted to your own traffic beat these numbers: run with
`[metrics] enabled = true` for a few days, then let the loader pick them
from the peaks it saw without an attack:

```
$ sudo xdp-loader tune
minecraft-xdp-guard 1.0.5 tune
  6 days of traffic: 5 d 22 h sampled without a flood, 14 min of floods left out

                         peak/s  on                now  suggested
  syn_budget                212  2026-11-29        off        850
  login_budget               14  2026-11-30        off         56
  status_budget              33  2026-11-29        off        140
  retry_table_slots                            1048576   16777216  eth0 at 1 Gbit/s, 128 MiB

$ sudo xdp-loader tune --apply && sudo systemctl reload minecraft-xdp
```

A full example for a Java + Bedrock + NetherNet entry node:
[`deploy/config.edge.toml`](deploy/config.edge.toml).
</details>

## Under attack

Eight kinds of spoofed floods at 1.49 million packets per second, the rate of
a saturated 1 Gbit/s port, against a test server with and without the filter:

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/charts/flood-reach-dark.svg">
  <img alt="Packets per second reaching the server during eight floods: 1.49 million without the filter, about a hundred with it" src="docs/charts/flood-reach-light.svg">
</picture>

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/charts/flood-cpu-dark.svg">
  <img alt="Busy cores per flood at 1.49 Mpps, with and without the filter" src="docs/charts/flood-cpu-light.svg">
</picture>

A Bedrock player loses half of their packets during a UDP flood without the
filter and none with it. The price: while a flood of unknown addresses is on,
a player connecting from an address the filter has never seen gets in about a
second later. All numbers, the method and how to reproduce them:
[docs/benchmarks.md](docs/benchmarks.md).

In production: a SYN flood of up to 92,000 dropped packets per second hit a
network with 2,500 players online, and the player count did not move.
[The write-up](docs/incidents/2026-11-29-syn-flood.md).

## How it works

| Protected | Transport | What a client has to prove |
|-----------|-----------|----------------------------|
| Minecraft Java | TCP | TCP handshake, valid Minecraft handshake, then status + ping or a login |
| Bedrock (RakNet) | UDP | OpenConnectionRequest 1 and 2 from the same address |
| NetherNet data channels | UDP | STUN binding request first, then only STUN and DTLS |
| TCP guard (NetherNet signaling, others) | TCP | TCP handshake, then a TLS ClientHello or an HTTP request |
| Simple Voice Chat | UDP | the frame of its packets: magic byte, connection id, a payload length that matches the datagram |
| UDP guard (anything else) | UDP | a minimum size and optionally a fixed first byte; the limits do the rest |

Everything else aimed at a protected port is dropped. A connection that
passed costs one hash lookup per packet from then on.

```mermaid
flowchart TD
    P([packet]) --> PORT{protected port?}
    PORT -- no --> PASS0([pass])
    PORT -- yes --> FLOW{verified connection?}
    FLOW -- yes --> RATE{within its packet rate?}
    RATE -- yes --> PASS1([pass: one hash lookup])
    RATE -- no --> DROP1([drop])
    FLOW -- no --> LIST{allow / deny list}
    LIST -- denied --> DROP2([drop])
    LIST -- allowed --> PASS2([pass])
    LIST -- neither --> KNOWN{seen this IP before?}
    KNOWN -- yes --> LIMIT{per-IP limit}
    LIMIT -- exceeded --> DROP3([drop])
    KNOWN -- "no, and a flood is on" --> CHAL{retransmit of a dropped opener?}
    CHAL -- "no, first try" --> DROP4([drop, the client retries by itself])
    CHAL -- yes --> BUDGET
    KNOWN -- "no, quiet times" --> BUDGET
    LIMIT -- ok --> BUDGET{proven player, or budget left this second?}
    BUDGET -- no --> DROP5([drop])
    BUDGET -- yes --> INSPECT{"protocol inspection<br/>handshake, host, login / RakNet / STUN / TLS"}
    INSPECT -- invalid --> DROP6([drop])
    INSPECT -- valid --> TRACK([pass and remember as verified])
```

A spoofed flood never retransmits, so during an attack it is stopped by the
challenge at the cost of one array access per packet and leaves nothing in
the tables. Bots with real addresses are held back by the per-IP limits and
the budgets, which proven players do not spend. All state expires lazily
inside the program: no timers, no userspace round trips, preallocated LRU
tables.

<details>
<summary><b>Compared to upstream</b></summary>

| | Upstream | This fork |
|---|:---:|:---:|
| Java handshake / status / login inspection | ✅ | ✅ |
| SYN throttle per IP | ✅ | ✅ plus status, ping and session limits |
| Different login names per IP (bots on proxy addresses) | | ✅ |
| Host name filter (`play.example.com`, `*.example.com`) | | ✅ |
| Bedrock RakNet, pings answered by the filter | | ✅ |
| Bedrock NetherNet (WebRTC data channels, signaling) | | ✅ |
| Simple Voice Chat, generic TCP / UDP guards | | ✅ |
| IPv6 | | ✅ |
| Retransmit challenge, per-second budgets, proven players | | ✅ |
| Allow / deny lists, bans without a restart | | ✅ |
| Restart and upgrade without a gap, filter survives a loader crash | | ✅ |
| `--check` against the verifier before deploying | | ✅ |
| Prometheus metrics | ✅ | ✅ plus Grafana dashboard and alert rules |
| Tests | C unit tests | + in-kernel, end-to-end and load tests with spoofed floods |
</details>

## Operating

**Configuration** lives in `config.toml` (`--config <path>` for another
file). Every option is documented in the file the first start writes and in
[docs/configuration.md](docs/configuration.md). Values are pushed into the
program at load time: a change needs a reload, not a rebuild, and a disabled
feature costs nothing per packet.

| | Filter | Players |
|---|---|---|
| `systemctl reload` (`SIGUSR1`, `SIGHUP`) | stays attached; the new program replaces the old one atomically | stay connected |
| `systemctl restart` | detached for a moment | stay connected |
| `systemctl stop` (`SIGTERM`) | detached, traffic passes unfiltered | stay connected |
| the loader crashes or is killed | stays attached; the restarted loader takes over | stay connected |

Apply a new config or binary with `reload`. Check it first with
`xdp-loader --check -c /etc/minecraft-xdp/config.toml`: it runs the program
through the kernel's verifier without touching the running filter.

**Bans** take effect with the next packet, cut the address's open
connections and survive restarts:

```bash
xdp-loader deny -c /etc/minecraft-xdp/config.toml add --ttl 3600 203.0.113.7   # for an hour
xdp-loader deny -c /etc/minecraft-xdp/config.toml add 198.51.100.0/24          # until removed
xdp-loader deny -c /etc/minecraft-xdp/config.toml list
xdp-loader deny -c /etc/minecraft-xdp/config.toml del 198.51.100.0/24
echo 203.0.113.8 | xdp-loader deny -c /etc/minecraft-xdp/config.toml add -     # from an anti-cheat or a log watcher
```

Public lists of open proxies, where bot waves rent their addresses, can be
fetched by the loader itself and stay current: `[lists] deny_urls`, see
[docs/configuration.md](docs/configuration.md).

**Watching it live:** `sudo xdp-loader top` shows the running filter,
refreshed every second: players, packets in and dropped, why packets are
dropped, whether the challenge is armed, and the new connections, logins,
pings and sessions against their budgets. It reads the counters straight
from the kernel, so it needs `[metrics] enabled = true` but no `addr`.

```
minecraft-xdp-guard 1.0.5 top · eth0 driver · program 1433       21:14:07
players  412 java · 57 bedrock · 9 nethernet · 130 voice
FLOOD for 2 min 13 s · challenge armed

packets/s                now         max   last 60 s
  incoming         1 487 012   1 490 233   ▁▁▁▁▁▁▁▁▁▁▁▁▁▁▂▅██████████████████████
  dropped          1 486 590   1 489 817   ▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▅██████████████████████
  passed                 422

dropped/s by reason
  challenge            1 401 377  ████████████████████████████████████████
  unknown tcp             85 213  ██
```

**Monitoring:** with `[metrics] enabled = true` and an `addr` the loader
serves Prometheus metrics and reports floods in its log (what is dropped and
why). [`deploy/monitoring`](deploy/monitoring) has a scrape job, alert rules
and a Grafana dashboard.

**State** (verified connections, known IPs, bans) is pinned in
`/sys/fs/bpf/minecraft-xdp`. `--reset-state` forgets connections and known
IPs; `xdp-loader detach <interface>` removes the filter of a loader that is
gone.

## Telemetry

Like [bStats](https://bstats.org) for plugins, the loader sends a small
anonymous report every 30 minutes, so that the project can see how many
servers and players it protects. The installer asks before turning it on
(`--yes` takes the default, yes). The totals are public, with charts of
players, servers, versions and setups: **[stats.olune.me](https://stats.olune.me/)**.

<details>
<summary>A report is exactly this, nothing more</summary>

```json
{
  "v": 1,
  "id": "3f9c2a7e5b1d4c8e9a0f6b2d7e1c5a93",
  "version": "1.0.1",
  "kernel": "6.12.38+deb13-amd64",
  "arch": "x86_64",
  "cpus": 12,
  "mode": "driver",
  "features": ["java", "hosts", "bedrock", "metrics"],
  "players": {"java": 412, "bedrock": 57, "nethernet": 9, "voice": 130},
  "packets": {"incoming": 81234567, "dropped": 80998321},
  "uptime_secs": 86400,
  "interval_secs": 1800
}
```

- `id` is random, made on the first start and kept in `telemetry-id` next to
  the config file. It only tells reports of the same installation apart.
- `players` are the verified connections at that moment, read from the
  filter's own tables; `null` if they are not pinned.
- `packets` counts since the previous report and is only there with
  `[metrics] enabled = true`, because the program counts nothing otherwise.
</details>

No IP addresses, host names, ports or configuration values are sent. The
collector ([`collector/`](collector)) keeps the latest report per id and does
not store or log the address a report came from.

A filter built from another branch or an older version can be counted
without touching it: `xdp-loader report --state-dir <DIR> --metrics <URL>`
from a systemd timer sends one report from its pinned tables and metrics and
exits (`--print` shows it instead).

**Turn it off** with `[telemetry] enabled = false`, or with
`MINECRAFT_XDP_TELEMETRY=off` in the environment (`Environment=` in the
systemd unit). The loader says at every start whether and where it reports; a
failed report never affects the filter.

## FAQ

<details>
<summary><b>Players can not connect after setting <code>hosts</code></b></summary>

The name they use is missing from the list. Clients that resolve a SRV record
send the SRV *target* in the handshake, not the name the player typed: list
both, and the IP if players may use it. `minecraft_bad_host` in the metrics
counts the refused handshakes.
</details>

<details>
<summary><b>Does my network card support native XDP?</b></summary>

`ethtool -i <interface>` shows the driver. Native mode works with igb,
ixgbe, i40e, ice, mlx4/5, bnxt, virtio_net and others; the log says
`attached ... in driver mode`. Without it the filter runs in generic mode:
several times slower per packet, still plenty for a 1 Gbit/s port.
</details>

<details>
<summary><b>Bots with real IPs still get in</b></summary>

They have to: a bot with a real address and a valid login looks like a
player. What the filter can see is the name it logs in with. Bot waves rent
a few hundred proxy addresses and log in from each of them again and again,
under a new random name every time, while a player keeps his name. So an
address may bring at most `names_per_ip` different names (5) per
`names_window_secs` (60); the next new name is refused and the address may
not bring new names for `names_block_secs` (600). Names the address already
used still get in. That stops the addresses that send 8 to 10 bots a minute.

Bots on open proxies do not get that far: the loader can keep public proxy
lists in the deny list (`[lists] deny_urls`). In one real wave every address
was on such a list. Bots that come one or two per home address are left to a
limbo / anti-bot plugin behind the filter; the per-IP limits and the login
budget slow them down.
</details>

<details>
<summary><b>Can I put SSH or a database behind the TCP guard?</b></summary>

No. The filter drops the bare ACK of the TCP handshake on purpose, so the
server only sees connections whose first data packet passed inspection. That
needs protocols where the client talks first (Minecraft, TLS, HTTP).
</details>

<details>
<summary><b>How does IPv6 work?</b></summary>

By the same rules, in the same tables: IPv6 flows are stored by a hash of
their addresses with a per-boot secret, and the per-IP limits apply to the
/64 of the source. Fragments and packets with more than four extension
headers are dropped for the protected ports. Bedrock pings over IPv6 are
answered by the server, not from the pong cache.
</details>

<details>
<summary><b>Permission errors</b></summary>

Run the loader as root. The state is pinned in `/sys/fs/bpf`, so the bpf
filesystem has to be mounted there (it is on every common distribution).
</details>

## Building and testing

<details>
<summary>Build from source</summary>

Linux, Rust (stable, 1.98 or newer), clang 19 or newer and libbpf headers:

```bash
sudo apt install -y gcc-multilib git libbpf-dev
wget https://apt.llvm.org/llvm.sh && chmod +x llvm.sh && sudo ./llvm.sh 21 all
./build.sh        # target/release/xdp-loader
```

On macOS, or to keep the toolchain off the host, build inside the container:
`dev/run.sh cargo build --release`, or `dev/build-x86_64.sh` for a static
x86_64 binary.
</details>

Every change runs through four layers: the parsers as native C with
ASan/UBSan, the compiled BPF program inside the kernel with crafted packets
(653 checks), the real loader between a client and stand-in servers on a veth
pair (235 checks), and spoofed floods from every CPU while real clients keep
playing (118 checks).

```bash
dev/run.sh                    # everything, inside a container (needs Docker)
cargo test                    # Rust tests + native C tests of the parsers
sudo dev/kernel-test.sh       # the BPF program in the running kernel, packet by packet
sudo dev/kernel-test.sh bench # cost per packet on the important paths
sudo dev/e2e-test.sh          # the real loader between a client and stand-in servers
sudo dev/load-test.sh         # spoofed floods from all cpus while real clients keep playing
dev/run.sh dev/bench/attack.sh # the benchmarks behind docs/benchmarks.md
```

## Contributing

Bugs and questions go to [issues](../../issues) and
[discussions](../../discussions), security problems privately, see
[SECURITY.md](SECURITY.md). How to build, test and send a change:
[CONTRIBUTING.md](CONTRIBUTING.md).

## Credits and license

The original filter and its Java inspection are by
[Outfluencer](https://github.com/Outfluencer); consider supporting the
upstream project. Licensed like upstream: BSD-3-Clause, with the BPF program
in `xdp/` dual-licensed GPL-2.0 OR BSD-3-Clause, see [LICENSE](LICENSE).
