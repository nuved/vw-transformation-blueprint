# What is worth improving in AmneziaWG

Written after reading `amneziawg-go` at v3.1.20260814 and building a three-hop
cascade on top of it. Everything claimed about upstream behaviour here was read
in the source or reproduced in a test; where something is a judgement call
rather than a fact, it says so.

Ordered by how much each would matter to someone connecting from Iran.

---

## 1. UDP is the weak link, and `conn.Bind` is already the seam to fix it

AmneziaWG obfuscates the *content* of packets thoroughly: randomised header
type fields (`H1`-`H4`), crypto padding (`S1`-`S4`), junk packets (`Jc`),
signature packets (`I1`-`I5`), header protection, content padding. What it does
not change is that the result is **UDP, to a fixed port, for hours**.

That is the property that survives all of the above, and it is the one Iranian
filtering acts on most bluntly. During throttling periods, long-lived UDP flows
to a foreign address are degraded or dropped without anyone needing to classify
their contents; during shutdowns, non-whitelisted protocols simply do not pass.
A perfectly disguised UDP packet still does not get through a network that is
not carrying UDP.

The good news is that the codebase is already structured for this. `conn.Bind`
is a clean, small interface — `Open`, `Close`, `Send`, `ParseEndpoint`,
`BatchSize`, `SetMark` — and the device knows nothing about sockets beyond it.
This project is proof: `chain/bind.go` puts an entire userspace network stack
underneath a `Bind` in about 200 lines, without touching the device at all.

The same seam takes a transport that does not look like UDP:

- **TCP with length-prefixed framing.** Cheapest to build; survives
  UDP-hostile networks. Costs head-of-line blocking, which for a VPN carrying
  TCP means TCP-over-TCP meltdown under loss — real, but often better than not
  connecting.
- **TLS/WebSocket.** Datagrams in WebSocket frames over a genuine TLS
  connection to a host that also serves real content. This is the shape
  Iranian users actually get through with, and it is the highest-value item on
  this list.
- **QUIC.** `quic-go` is already an indirect dependency via the Outline SDK.

There is already a `outline/` package that builds a Shadowsocks/smart-dialer
*fallback proxy* using an AmneziaWG tunnel as the underlying dialer. That is
the relationship inverted: the interesting version is Outline (or TLS, or
WebSocket) as the **transport under** WireGuard, not a proxy layered on top of
it. Restructuring that into a `conn.Bind` implementation would be the single
biggest improvement available.

Suggested shape:

```go
// conn/bind_tls.go
type TLSBind struct { ... }   // implements conn.Bind
```

and a UAPI key or config field to select it, so the choice is per-interface.

## 2. Active probing is the gap the current obfuscation does not close

`I1`-`I5` can make the first packet of a session look like the opening bytes of
a TLS ClientHello. `awg-chain genprofile` generates exactly such a packet. It
helps against a passive classifier looking at first-packet shape.

It does not help against **active probing**, which is what a serious censor
does next: note the address, connect to it, and speak real TLS. The port does
not complete a handshake, does not present a certificate, and does not serve
anything — which is itself a strong signal, because almost nothing on the real
internet answers like that.

Closing this properly means what Trojan and REALITY do: run a real service on
the port, and divert to WireGuard only after an authenticated marker that a
prober cannot produce. That is a significant project and arguably belongs
beside AmneziaWG rather than inside it — but it is worth being clear-eyed that
fake-TLS-shaped junk buys time against passive classification, not resistance
to probing. Anyone deploying this in Iran should know which of the two they
have.

## 3. Timing is a fingerprint, and the defaults do not hide it

WireGuard's timers are as recognisable as its packets. A rekey every 120
seconds, a handshake retry every 5, a keepalive on a fixed beat — that
periodicity is visible to a classifier that never reads a byte of payload.

Credit where due: **AmneziaWG 3 already solves this properly.** `RekeyAfterTime`,
`RekeyTimeout`, `RejectAfterTime`, `KeepaliveTimeout`, `MaxHandshakeAttempts`
and `PersistentKeepalive` all accept an `a-b` range, and `device/timers.go`
calls `PickOne()` on every use rather than drawing once at configuration time.
That is exactly right.

The problem is that **none of them are set by default**, so an out-of-the-box
AmneziaWG interface has the fixed WireGuard timings and the fixed WireGuard
periodicity. Two changes worth making upstream:

- Ship sensible jittered defaults rather than the WireGuard constants.
- Say so in the README's timings section, which currently documents the
  parameters as a customisation feature rather than as a countermeasure.

`awg-chain genprofile ingress` emits `rekey_after_time: 100-140`,
`rekey_timeout: 4-7`, `keepalive_timeout: 8-13`, and defaults every hop's
`persistent_keepalive` to the range `20-30`.

## 4. Uniform padding is not the same as realistic padding

`ContentPaddingAddition` adds a uniformly random 0-N bytes to each transport
packet, breaking the length correlation between plaintext and ciphertext. Good,
and cheap: `device/send.go` clamps the addition to the device MTU, so it pads
small packets upward and never pushes full-size packets over — it costs no MTU
budget at all.

But *uniformly distributed* packet lengths are not what real traffic looks
like. Real flows are strongly bimodal: many small packets (ACKs, control) and
many at exactly the path MTU. A flow whose length histogram is flat is
distinctive in its own right, just differently distinctive.

A better primitive would pad toward a target *distribution* rather than a
range — for example "look like QUIC": mostly 1200-byte datagrams with a small
tail. This is a bigger design change than a config knob, and it is the kind of
thing worth validating against real traffic captures before shipping.

## 5. Fixed destination ports are easy to block

A single UDP port per server is a static identifier that survives every
content-level countermeasure. Port hopping — both ends deriving the current
port from a shared secret and a coarse time window — is well-trodden (Hysteria
does it) and would compose with everything already here. The `Bind` interface
again is where it goes.

## 6. Cookie replies are a distinguishing response

`disable_cookies` exists, which is the right escape hatch. Worth stating in the
documentation: for a server that faces a censored network, cookie replies under
load are a *response* an active prober can elicit and recognise. For a
deployment serving a small number of known users, `DisableCookies = true` on
the ingress server removes that surface. The DoS protection it gives up matters
much less than the fingerprint it removes.

## 7. Per-deployment parameters, not copied ones

`S1`-`S4` and `H1`-`H4` are effective only as long as they are not shared. A
profile copied from a blog post into a thousand configs is a *fingerprint for
those thousand users*: once a censor learns the constants, every deployment
using them is identifiable by exactly the fields that were meant to hide it.

Amnezia's own clients do generate random parameters, but the `amneziawg-go`
README documents the parameters without saying this anywhere. A `genprofile`
subcommand in the reference implementation — and a sentence in the README —
would cost very little.

`awg-chain genprofile` implements this, including two constraints worth
enforcing:

- `H1`-`H4` must be **distinct**, or two message types become
  indistinguishable to the receiver.
- `MessageInitiationSize + S1` should differ from `MessageResponseSize + S2`,
  or the padded handshake becomes a matched pair of equal-sized packets — an
  easier signature than either packet alone. Older AmneziaWG enforced this;
  v3.1 does not, so `awg-chain` warns instead.

## 8. Verified bug: `StdNetBind.Open` loses the port when IPv6 is unavailable

In `conn/bind_std.go`:

```go
v4conn, port, err = listenNet("udp4", port)   // port = 51820
v6conn, port, err = listenNet("udp6", port)   // EAFNOSUPPORT -> port = 0
```

`listenNet` returns a port of 0 alongside its error, so on any host without
IPv6 the working IPv4 port is discarded. `Open` returns 0, `device.net.port`
becomes 0, and:

- the interface reports no listen port over UAPI, so `wg show` shows none;
- the next `BindUpdate` — triggered by any route change — reopens on port 0 and
  gets a *different* random port, silently breaking every peer's return path
  until they handshake again.

Reproduced in a container with no IPv6: `Open(0)` returned one working receive
function and `actualPort=0`. With the patch applied, `actualPort=53024`.

The fix and a regression test are in
[`../patches/0001-conn-preserve-ipv4-port-when-ipv6-listen-fails.patch`](../patches/0001-conn-preserve-ipv4-port-when-ipv6-listen-fails.patch).
It applies cleanly to v3.1.20260814. Worth sending upstream.

---

## What this project adds, and what it deliberately does not

Implemented here, in `awg-chain`:

| Improvement | Where |
| --- | --- |
| Cascading tunnels with no routing-table dependency | `chain/bind.go`, `chain/chain.go` |
| Endpoint resolution *through* the tunnel below, so the next server's hostname never reaches a local resolver | `chain/chain.go` |
| Per-hop obfuscation profiles, chosen by what each hop's own segment crosses | `chain/config.go`, `chain/profile.go` |
| Per-segment exposure analysis, and a measurement of what a censor sees on each link | `chain/warnings.go`, `wireview/` |
| MTU budgeting across hops, with startup failure instead of a black hole | `chain/mtu.go` |
| Link-level validation (`allowed_ips` coverage, address families) | `chain/config.go` |
| Per-deployment profile generation with the constraints above | `chain/profile.go` |
| A fail-closed SOCKS5 exit | `socks5/` |
| Jittered timings on by default | `chain/config.go`, `chain/profile.go` |

Not attempted, and why:

- **A pluggable non-UDP transport** (item 1). It is the most valuable item on
  this list and it belongs upstream in `conn/`, not in a chaining layer.
- **Active-probing resistance** (item 2). Needs a real service on the port; a
  different project.
- **Automatic TUN routing.** Creating the interface is easy; installing a
  default route without looping the first hop's own packets back into it needs
  fwmark and policy rules that differ per platform, and getting it wrong loses
  connectivity entirely. `awg-chain` creates the device, computes the MTU, and
  prints the commands. See [`EXIT-MODES.md`](EXIT-MODES.md).
- **UDP through the SOCKS5 exit.** `UDP ASSOCIATE` is unimplemented, so plain
  UDP DNS from applications will not traverse the proxy. Use remote DNS in the
  client, DNS-over-TCP, or a TUN exit.

## A correction worth recording

An earlier version of this document, and of the shipped example configuration,
said that hops above the first need no obfuscation because their packets are
already inside an encrypted tunnel.

That is wrong, and wrong in the direction that matters. A hop is wrapped by the
hop below it only until that relay decrypts; from there to its own server its
datagrams are on the wire bare. For hop 1 of an Iran → Germany → home chain that
stretch is the Iranian international gateway — a more hostile segment than the
client's domestic link, not a safer one. An unprotected inner hop puts an
unpadded 148-byte WireGuard handshake directly onto it.

`chain/exposure_test.go` measures this, `chain/warnings.go` now reports it per
segment, and [`THREAT-MODEL.md`](THREAT-MODEL.md) explains what to do about it.
The fix costs no MTU: the parameters that hide the handshake — `S1`-`S3` and
`H1`-`H4` — never touch a data packet.

## Operational notes for the Iran → Germany → home topology

- **The Tehran relay's endpoint should be a literal IP.** A hostname there is
  resolved on the censored network before any tunnel exists.
- **The German relay needs working IPv6 egress** if the home machine is reached
  over IPv6. `allowed_ips: ::/0` on that hop is a promise the relay has to be
  able to keep; without it the last hop's handshake goes into a black hole.
- **A residential IPv6 prefix can rotate.** If it does, use a hostname for the
  home hop — it is resolved through the German relay's DNS, inside the tunnel.
- **Three hops of userspace crypto is not free.** Every packet is encrypted
  three times and passes through two gVisor network stacks. Expect this to be
  meaningfully slower than a single tunnel; the trade is unlinkability, not
  speed.
- **Compromise model.** Cascading protects against an observer who sees only
  part of the path. The Tehran relay learns that this client talks to the
  German relay; the German relay learns it talks to the home address. Nobody
  except the client sees the whole chain — but a party who controls both relays
  does. Choose relays that are unlikely to collude.
