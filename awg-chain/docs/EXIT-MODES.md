# Exit modes

The chain has to hand traffic to applications somehow. There are two ways, and
they have very different failure modes.

## `socks5` (default)

```yaml
exit:
  mode: socks5
  listen: 127.0.0.1:1080
```

A CONNECT proxy on loopback whose outbound connections are dialled from inside
the last hop's network stack.

**Why it is the default: it fails closed.** If any hop drops, the proxy refuses
connections. Nothing falls back to the open network, because there is no route
that could carry it — the chain never touched the host's routing table. On a
censored network, a VPN that fails *open* is worse than one that fails loudly:
the user keeps browsing and believes they are protected.

It also needs no root and changes nothing about the system.

Point applications at `socks5://127.0.0.1:1080` and **enable remote DNS** — in
Firefox, `network.proxy.socks_remote_dns = true`; in Chromium, use
`--proxy-server="socks5://127.0.0.1:1080"`, which resolves remotely by default.
Without that, names are resolved locally and the local network learns every site
visited, which is most of what the chain was for.

Limitations:

- **CONNECT only.** `UDP ASSOCIATE` is not implemented, so plain UDP — including
  ordinary DNS — does not traverse the proxy. Remote DNS or DNS-over-TCP covers
  the common case; anything genuinely needing UDP needs a TUN exit.
- **Per-application.** Anything not configured to use the proxy bypasses the
  chain entirely.

## `tun`

```yaml
exit:
  mode: tun
  name: awgchain0
```

The last hop is attached to a real kernel TUN device instead of a userspace
stack, so the whole system can be routed through the chain. This requires root.

`awg-chain` creates the device with the computed MTU and prints the commands to
configure it. It does **not** install routes, for a reason worth understanding.

### The routing loop

The first hop's UDP goes out through an ordinary host socket. If you install a
default route into the TUN device, that socket's own packets match it, get
handed to the last hop, are encrypted three times, and are handed back to the
same socket. Nothing moves.

`wg-quick` solves this with a firewall mark and a policy rule: mark the tunnel's
own packets, and give marked packets a routing table that uses the real default
route. The equivalent here:

```sh
# 1. Configure the interface, using the MTU awg-chain computed.
ip link set awgchain0 mtu 1284 up
ip addr add 10.30.0.2/32 dev awgchain0
ip addr add fd00:30::2/128 dev awgchain0

# 2. Everything goes into the chain, in a table of its own.
ip route add default dev awgchain0 table 51820
ip rule add not fwmark 51820 table 51820

# 3. Packets carrying the chain itself skip that table.
ip rule add fwmark 51820 lookup main
```

and run `awg-chain` with the matching mark, so hop 0's socket is marked:

```go
chain.Dial(ctx, cfg, chain.Options{FwMark: 51820})
```

The simpler alternative, if the first relay's address is stable, is a single
host route that keeps just that address on the real default gateway:

```sh
ip route add 203.0.113.7/32 via <default gateway>
```

This is easier to reason about and to undo, and it is enough for a fixed relay.
It breaks if the relay's address changes or if the default gateway moves —
which is exactly when a fwmark rule earns its complexity.

### Why this is not automated

Installing a default route wrong does not degrade connectivity, it removes it,
and recovering needs console access. The commands differ across Linux, macOS
and Windows, and the correct choice depends on whether the relay address is
stable and whether anything else on the machine is already using policy
routing. Printing the exact commands for the configuration in hand — with the
MTU already computed — is more useful than a flag that silently does the wrong
thing on someone's only link to the internet.

## Choosing

| | `socks5` | `tun` |
| --- | --- | --- |
| Root required | no | yes |
| Covers all applications | no | yes |
| Carries UDP | no | yes |
| Behaviour when the chain drops | connections refused | depends on your routes |
| Can leak through misconfiguration | no | yes |

Start with `socks5`. Move to `tun` when something actually needs it, and only
after reading the section above.
