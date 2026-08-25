// SPDX-License-Identifier: MIT

package chain

import (
	"fmt"
	"net/netip"
	"strings"

	"github.com/amnezia-vpn/amneziawg-go/v3/device"
)

// Per-packet overhead of one AmneziaWG layer, excluding the S1-S4 padding a
// profile adds. Derived from the wire format in device/send.go:
//
//	[ S4 random prefix ][ 16 B transport header ][ ciphertext ][ 16 B tag ]
//
// carried in a UDP datagram, so 8 more for UDP and 20 or 40 for the IP header.
const (
	udpHeaderBytes       = 8
	transportHeaderBytes = device.MessageTransportHeaderSize // 16
	poly1305TagBytes     = 16
	ipv4HeaderBytes      = 20
	ipv6HeaderBytes      = 40

	// ipv6MinMTU is the smallest MTU every IPv6 link must support. A hop below
	// it cannot carry IPv6 at all, and many IPv6-only services break.
	ipv6MinMTU = 1280
	// ipv4SafeMTU is the smallest MTU an IPv4 host is required to reassemble.
	// Below it, TCP still works but performance is poor and PMTU discovery
	// failures become common.
	ipv4SafeMTU = 576
)

// HopMTU is the MTU budget for a single hop.
type HopMTU struct {
	Name string
	// Outer is the MTU available to this hop's UDP datagrams: the path MTU for
	// hop 0, or the previous hop's MTU for every later hop.
	Outer int
	// Overhead is what this layer costs per packet.
	Overhead int
	// MTU is what this hop can carry, and therefore the outer MTU of the hop
	// above it.
	MTU int
	// EndpointV6 records whether this hop's endpoint is IPv6, which costs an
	// extra 20 bytes of IP header per packet.
	EndpointV6 bool
	// S4 is the transport padding this hop's profile prepends.
	S4 int
}

// MTUPlan is the MTU budget for a whole chain.
type MTUPlan struct {
	PathMTU int
	Hops    []HopMTU
	// ExitMTU is what applications at the far end of the chain actually get.
	ExitMTU int
	// Warnings are non-fatal problems worth showing the operator.
	Warnings []string
}

// PlanMTU computes the per-hop MTU budget for a chain.
//
// Cascading tunnels lose MTU multiplicatively, and the failure mode is nasty:
// the handshakes succeed, small packets flow, and only large responses vanish,
// so it looks like an unreliable server rather than a misconfiguration. Working
// the budget out up front — and refusing to start a chain that cannot carry a
// useful packet — turns that into an error message.
//
// endpointIsV6 supplies, per hop, whether the endpoint resolved to IPv6. Pass
// nil to derive it from literal addresses in the config alone.
func PlanMTU(cfg *Config, endpointIsV6 []bool) (*MTUPlan, error) {
	plan := &MTUPlan{PathMTU: cfg.PathMTU}
	outer := cfg.PathMTU

	for i := range cfg.Hops {
		h := &cfg.Hops[i]

		v6 := false
		if endpointIsV6 != nil && i < len(endpointIsV6) {
			v6 = endpointIsV6[i]
		} else if host, _, err := splitEndpoint(h.Peer.Endpoint); err == nil {
			if a, err := netip.ParseAddr(host); err == nil {
				v6 = a.Unmap().Is6()
			}
		}

		ipHdr := ipHeaderBytes(v6)
		overhead := HopOverhead(v6, h.AWG.S4)

		hm := HopMTU{
			Name:       h.Name,
			Outer:      outer,
			Overhead:   overhead,
			MTU:        outer - overhead,
			EndpointV6: v6,
			S4:         h.AWG.S4,
		}
		if hm.MTU <= 0 {
			return nil, fmt.Errorf(
				"chain: hop %q has no MTU left: %d bytes of outer MTU minus %d bytes of "+
					"overhead. Shorten the chain, reduce s4, or raise path_mtu",
				h.Name, outer, overhead)
		}
		plan.Hops = append(plan.Hops, hm)
		outer = hm.MTU

		// Junk and signature packets are sent as their own datagrams before a
		// handshake. If one exceeds the path MTU the kernel fragments it, and a
		// fragmented UDP datagram is itself an anomaly a censor can select on —
		// the opposite of what the junk was added to achieve.
		if h.AWG.Jmax > 0 {
			maxJunkOnWire := h.AWG.Jmax + udpHeaderBytes + ipHdr
			if maxJunkOnWire > hm.Outer {
				plan.Warnings = append(plan.Warnings, fmt.Sprintf(
					"hop %q: jmax=%d produces junk datagrams of up to %d bytes on a %d-byte "+
						"path, so they will be IP-fragmented — fragmented UDP is a DPI "+
						"signal. Lower jmax to at most %d",
					h.Name, h.AWG.Jmax, maxJunkOnWire, hm.Outer,
					hm.Outer-udpHeaderBytes-ipHdr))
			}
		}
		if h.AWG.S1 > 0 {
			initOnWire := device.MessageInitiationSize + h.AWG.S1 + udpHeaderBytes + ipHdr
			if initOnWire > hm.Outer {
				plan.Warnings = append(plan.Warnings, fmt.Sprintf(
					"hop %q: s1=%d makes the handshake initiation %d bytes on a %d-byte path, "+
						"so every handshake is fragmented",
					h.Name, h.AWG.S1, initOnWire, hm.Outer))
			}
		}
	}

	plan.ExitMTU = outer

	if plan.ExitMTU < ipv4SafeMTU {
		return nil, fmt.Errorf(
			"chain: the exit MTU is %d bytes, below the IPv4 minimum of %d. "+
				"This chain cannot carry usable traffic",
			plan.ExitMTU, ipv4SafeMTU)
	}
	if plan.ExitMTU < ipv6MinMTU {
		plan.Warnings = append(plan.Warnings, fmt.Sprintf(
			"exit MTU is %d bytes, below the IPv6 minimum of %d: IPv6 traffic through "+
				"the chain will fail. Shorten the chain or reduce s4",
			plan.ExitMTU, ipv6MinMTU))
	}
	return plan, nil
}

// String renders the plan as a table for `awg-chain check`.
func (p *MTUPlan) String() string {
	var b strings.Builder
	fmt.Fprintf(&b, "path MTU: %d\n", p.PathMTU)
	for i, h := range p.Hops {
		family := "IPv4"
		if h.EndpointV6 {
			family = "IPv6"
		}
		fmt.Fprintf(&b, "  hop %d %-16s %5d - %3d (%s hdr+udp+awg", i, h.Name, h.Outer, h.Overhead, family)
		if h.S4 > 0 {
			fmt.Fprintf(&b, "+s4:%d", h.S4)
		}
		fmt.Fprintf(&b, ") = %d\n", h.MTU)
	}
	fmt.Fprintf(&b, "exit MTU: %d\n", p.ExitMTU)
	for _, w := range p.Warnings {
		fmt.Fprintf(&b, "warning: %s\n", w)
	}
	return b.String()
}

// ipHeaderBytes is the IP header cost of carrying one hop's UDP.
func ipHeaderBytes(v6 bool) int {
	if v6 {
		return ipv6HeaderBytes
	}
	return ipv4HeaderBytes
}

// HopOverhead is the per-packet cost of one AmneziaWG layer whose endpoint is
// of the given family and whose profile prepends s4 bytes of transport padding.
//
// Content padding and random trailers are deliberately excluded: both are
// clamped to the device MTU in device/send.go, so they pad small packets up
// rather than pushing full-size packets over. They cost nothing in MTU budget.
//
// It is exported because anyone standing up the server side of a cascade needs
// the same arithmetic: a relay whose MTU does not match the client hop it
// terminates will drop exactly the large packets.
func HopOverhead(endpointIsV6 bool, s4 int) int {
	return ipHeaderBytes(endpointIsV6) + udpHeaderBytes + transportHeaderBytes + poly1305TagBytes + s4
}
