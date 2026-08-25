# What each segment exposes

A cascade has as many exposed segments as it has hops. This is the thing that
is easy to get backwards, and an earlier version of this project got it wrong in
its own documentation and its own example configuration.

## The mistake

The intuition is: hop 1's packets are encrypted by hop 0, so hop 1 needs no
obfuscation of its own. Anything spent there is spent hiding packets nobody can
see.

That is true for exactly one stretch of network — the one between the client and
the first relay. It stops being true the moment that relay decrypts.

```
   client ──[ hop0 ][ hop1 ][ hop2 ] ──▶ Tehran relay
                                             │  strips hop0
                                             ▼
                        ────────[ hop1 ][ hop2 ] ──▶ German relay
                        ▲                                │  strips hop1
        the Iranian international gateway                ▼
        sees hop 1's datagrams, bare      ──────[ hop2 ] ──▶ home
```

The Tehran relay does not re-encrypt anything. It decrypts the outer layer and
forwards what was inside, unchanged, onto the next link. From Tehran to Germany,
hop 1's datagrams travel on the wire in their own right — across the Iranian
international gateway, which is the most heavily filtered segment of the whole
path, more so than the client's domestic link.

So: **each hop's own profile is what protects that hop's segment, and nothing
else does.**

## The measurement

`chain/exposure_test.go` builds a two-hop chain, taps hop 1's transport, and
records exactly the bytes the relay below will forward. Both cases pass:

| hop 1's profile | what an observer on that link measures |
| --- | --- |
| none | a **148-byte** datagram, first four bytes `01 00 00 00` |
| `s1`, `s2`, `h1`-`h4` | a 236-byte datagram, first four bytes random |

148 and 92 bytes are WireGuard's unpadded handshake initiation and response.
That pair is the protocol's most reliable fingerprint, because it is a property
of *length*, not content: no amount of encrypting the bytes inside changes it.
The `01 00 00 00` is the message type field that `H1`-`H4` exist to replace.

## Protecting the Iran → Germany link

Two approaches. They compose; the second is better if you can run it.

### 1. Give the hop its own profile

```
awg-chain genprofile light
```

`light` is every countermeasure that costs **no data MTU**:

- `S1`, `S2`, `S3` — pad the handshake, response and cookie messages. These are
  the valuable ones and they are free: none of them touches a data packet, so
  none of them costs a byte of MTU. This is what removes the 148/92 signature.
- `H1`-`H4` — replace the message type field. Free.
- `Jc`/`Jmin`/`Jmax`, `I1` — junk and signature packets. Separate datagrams, so
  they cost bandwidth but not MTU. Note that junk emitted by an inner hop has to
  traverse every link below it, so it is not free end to end.
- `content_padding_addition` — clamped to the device MTU in `device/send.go`, so
  it pads small packets up rather than pushing large ones over. Free.
- Jittered timings — free.

What `light` gives up is **header protection**, which encrypts the low-entropy
header fields of transport packets. It requires `S1`-`S4` of at least 12, and
`S4` is prepended to every transport packet — so it costs at least 12 bytes of
MTU on that hop *and on every hop above it*.

That is the whole tension:

| | hop 0 | hop 1 | hop 2 (IPv6 home) | exit MTU |
| --- | --- | --- | --- | --- |
| full, full, minimal | −76 | −72 | −80 | **1272** ✗ below the IPv6 minimum |
| full, light, minimal | −76 | −60 | −80 | **1284** ✓ |
| full, light, light | −76 | −60 | −80 | **1284** ✓ |

With an IPv6 endpoint on the last hop you can afford header protection on one
hop, not two. `awg-chain check` computes this and refuses a chain that cannot
carry usable traffic.

### 2. Give the relays their own tunnel

The better answer, and the one Iranian deployments converge on: the Tehran relay
runs its **own** obfuscated tunnel to the German relay, and forwards the
client's traffic through it. Then hop 1's datagrams never appear on the
international link at all.

```yaml
  - name: germany
    transit: wrapped      # a server-to-server tunnel covers this segment
```

Declaring `wrapped` changes what `awg-chain check` warns about: it stops asking
for a profile on that hop, and starts warning if you pay MTU for one.

Three things make this better than option 1:

- **The client keeps end-to-end encryption to Germany regardless.** The Tehran
  relay still cannot read hop 1 or hop 2. Wrapping is added around it, not
  substituted for it.
- **The server tunnel can use a protocol AmneziaWG cannot.** It is a link
  between two machines you control, so it can be TLS or WebSocket over TCP —
  which is what actually passes Iranian filtering when UDP is being throttled.
  See item 1 in [`IMPROVEMENTS.md`](IMPROVEMENTS.md).
- **It usually costs no MTU.** On the Tehran→Germany link the server tunnel's
  header replaces hop 0's, which was stripped at Tehran. As long as the server
  tunnel's overhead is no larger than hop 0's — true for another WireGuard
  tunnel, at about 60 bytes — packets on that link are no bigger than the ones
  the client already sent, so nothing needs to shrink. If you use a heavier
  transport, lower `path_mtu` by the difference.

## What neither approach hides

Be clear-eyed about this. Obfuscation changes what packets look like. It does
not change *when* they are sent or *how many*.

- **Traffic correlation.** Anyone who can watch both the client→Tehran link and
  the Tehran→Germany link can match them by volume and timing: bytes in, bytes
  out a few milliseconds later, the same shape. In Iran both of those links can
  be visible to the same party. Padding and junk raise the cost of this; they do
  not defeat it. Defences that would — constant-rate cover traffic, batching —
  cost bandwidth and latency that a VPN cannot afford.
- **Active probing.** If a censor connects to the Tehran relay's port and speaks
  real TLS, nothing answers. See item 2 in [`IMPROVEMENTS.md`](IMPROVEMENTS.md).
- **A relay that is compromised.** Each relay learns the address of the next.
  The Tehran relay knows this client talks to Germany; the German relay knows it
  talks to your home. Nobody but the client sees the whole chain — unless the
  same party holds two relays. Choose relays that are unlikely to collude.

## Summary

| segment | who watches it | what protects it |
| --- | --- | --- |
| client → Tehran | the client's ISP and domestic DPI | hop 0's profile |
| Tehran → Germany | the Iranian international gateway | **hop 1's profile**, or a server-to-server tunnel |
| Germany → home | German transit, your home ISP | hop 2's profile, usually not adversarial |

Set `transit:` on every hop to say which of these it is. The default is
`censored`, because assuming otherwise is the mistake this document exists to
correct.
