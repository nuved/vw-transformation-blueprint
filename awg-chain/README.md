# awg-chain — cascaded AmneziaWG tunnels

Chain several AmneziaWG hops so that traffic leaves a censored network through
one obfuscated connection, is relayed abroad, and finally lands on a machine you
control — with each hop's UDP carried *inside* the previous hop's tunnel rather
than routed alongside it.

```
                 ┌─ what a censor in Iran sees ─┐
                 │                              │
  application ──▶│  one obfuscated UDP flow to  │──▶ Tehran relay
   (SOCKS5)      │  one address                 │        │
                 └──────────────────────────────┘        │ decrypt layer 0
                                                         ▼
                                                   German relay
                                                         │ decrypt layer 1
                                                         ▼
                                       home machine, over IPv6
                                                         │ decrypt layer 2
                                                         ▼
                                                  the open internet
```

The German relay's address and the home machine's IPv6 address are never
visible on the censored network: they travel inside the encrypted payload of
the hop below, and their hostnames are resolved through the tunnel rather than
by a local resolver.

This is a library and CLI built **on top of** upstream
[`amneziawg-go`](https://github.com/amnezia-vpn/amneziawg-go); it needs no
changes to it.

## Why not just run three `wg` interfaces?

The usual way to build a multi-hop tunnel is to bring up one interface per hop
and use routing rules to keep hop 2's UDP inside hop 1's tunnel. That works
until it doesn't: a routing race at startup, a reconnect that reinstalls a
default route, or a resolver that bypasses the table, and hop 2's handshake
goes out on the bare network — disclosing both that a chain exists and the
address of the next server.

`awg-chain` removes the routing table from the path. Every hop above the first
gets a `conn.Bind` whose only transport is the previous hop's userspace network
stack. A packet that has not been encrypted by every layer below it has nowhere
to go, because there is no socket on the host that could carry it.

## Install

Requires Go 1.25 or newer.

```
git clone <this repo> && cd awg-chain
go build ./cmd/awg-chain
```

## Use

```
awg-chain genkey                          # a private key
awg-chain pubkey < private.key            # its public key
awg-chain genprofile ingress              # an obfuscation profile for hop 0
awg-chain genprofile inner                # one for the hops above it

awg-chain check examples/iran-germany-home.yaml   # validate, print MTU budget
awg-chain run   my-chain.yaml                     # bring it up
```

`run` publishes a SOCKS5 proxy on `127.0.0.1:1080` by default. Point a browser
at it and enable remote DNS, so name lookups happen at the far end of the chain
rather than on the local network.

See [`examples/iran-germany-home.yaml`](examples/iran-germany-home.yaml) for a
fully commented three-hop configuration.

## What `check` catches

Cascades fail in ways a single tunnel cannot, and they fail quietly. `check`
runs entirely offline and refuses configurations that would hang rather than
error:

- **A hop the layer below will not carry.** If hop 0's `allowed_ips` does not
  cover hop 1's endpoint, hop 1's handshake is dropped inside hop 0 and the
  chain simply never comes up. This is the single most common mistake.
- **A missing address family.** An IPv6 endpoint reached over a hop that only
  has an IPv4 address cannot be sourced at all.
- **MTU exhaustion.** Each layer costs 60 bytes (IPv4) or 80 (IPv6) plus its
  `S4` padding, and the loss compounds. `check` prints the whole budget and
  fails if the exit cannot carry usable traffic — otherwise handshakes succeed,
  small packets flow, and only large responses vanish.
- **Fragmented junk.** Junk packets larger than the path MTU get IP-fragmented,
  and fragmented UDP is itself a DPI signal — the opposite of what junk is for.
- **Obfuscation in the wrong place.** Junk and signature packets on an inner hop
  are invisible to any censor and cost bandwidth on the chain's scarcest link.

```
$ awg-chain check examples/iran-germany-home.yaml
path MTU: 1500
  hop 0 tehran            1500 -  76 (IPv4 hdr+udp+awg+s4:16) = 1424
  hop 1 germany           1424 -  60 (IPv4 hdr+udp+awg) = 1364
  hop 2 home              1364 -  80 (IPv6 hdr+udp+awg) = 1284
exit MTU: 1284
```

## Layout

| Path | What it is |
| --- | --- |
| `chain/bind.go` | `StackBind` — a `conn.Bind` over an inner tunnel's netstack. The join between two links. |
| `chain/chain.go` | Builds hops bottom-up, resolves each endpoint through the tunnel below, tears down on any failure. |
| `chain/config.go` | Config, and the link-level validation that turns silent hangs into errors. |
| `chain/mtu.go` | The per-hop MTU budget, derived from the wire format. |
| `chain/profile.go` | Per-deployment obfuscation profile generation. |
| `socks5/` | The default exit: a CONNECT proxy that fails closed. |
| `patches/` | A verified fix for an upstream bug this project hit. See below. |

## Tests

`go test ./...` builds a real three-hop cascade in process — client, two relays
and a final server, each relay bound *inside* the previous relay's tunnel — and
pushes 256 KB of TCP through it, then the same payload again through the SOCKS5
exit. The last link is reached over an IPv6 endpoint, which is the case the MTU
arithmetic most easily gets wrong. Nothing is mocked: if a packet ever escaped a
layer there would be no host socket for it to arrive on, and the test would
fail.

## An upstream bug found on the way

`conn.StdNetBind.Open` reports port 0 for a socket it has successfully bound,
on any host without IPv6. The failed `udp6` listen overwrites the port already
returned by the `udp4` listen:

```go
v4conn, port, err = listenNet("udp4", port)   // port = 51820
v6conn, port, err = listenNet("udp6", port)   // EAFNOSUPPORT -> port = 0
```

`device.net.port` is then 0, so the interface reports no listen port, and the
next `BindUpdate` — triggered by any route change — rebinds to a *fresh random
port*, silently breaking every peer's return path until they handshake again.

[`patches/0001-conn-preserve-ipv4-port-when-ipv6-listen-fails.patch`](patches/0001-conn-preserve-ipv4-port-when-ipv6-listen-fails.patch)
fixes it and adds a regression test. It applies cleanly to
`amneziawg-go` v3.1.20260814 and is worth sending upstream.

## Further reading

- [`docs/IMPROVEMENTS.md`](docs/IMPROVEMENTS.md) — what else is worth changing
  in AmneziaWG, and what this project deliberately does not attempt.
- [`docs/EXIT-MODES.md`](docs/EXIT-MODES.md) — SOCKS5 versus TUN, and the
  routing loop a TUN exit has to avoid.

## Licence

MIT, matching upstream `amneziawg-go`.
