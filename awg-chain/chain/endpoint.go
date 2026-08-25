// SPDX-License-Identifier: MIT

package chain

import (
	"net/netip"

	"github.com/amnezia-vpn/amneziawg-go/v3/conn"
)

// StackEndpoint is a conn.Endpoint addressed inside an inner tunnel's network
// namespace rather than on the host network.
//
// The address is meaningful only relative to the netstack instance owned by the
// hop below this one: 10.10.0.1:51820 as a StackEndpoint means "port 51820 on
// the peer reachable through the previous hop", not "port 51820 on some host
// the kernel can route to".
type StackEndpoint struct {
	netip.AddrPort
}

var _ conn.Endpoint = (*StackEndpoint)(nil)

// ClearSrc is a no-op. Source addresses inside a netstack are fixed by the
// hop's own tunnel address, so there is no sticky-source state to discard.
func (e *StackEndpoint) ClearSrc() {}

// SrcToString returns the empty string: a StackEndpoint carries no source.
func (e *StackEndpoint) SrcToString() string { return "" }

// DstToString returns the destination as ip:port.
func (e *StackEndpoint) DstToString() string { return e.AddrPort.String() }

// DstToBytes returns the destination in the wire form used for mac2 cookie
// calculation. It matches conn.StdNetEndpoint's encoding so that a peer cannot
// distinguish a chained client from a directly connected one by its cookie
// behaviour.
func (e *StackEndpoint) DstToBytes() []byte {
	b, _ := e.AddrPort.MarshalBinary()
	return b
}

// DstIP returns the destination address.
func (e *StackEndpoint) DstIP() netip.Addr { return e.AddrPort.Addr() }

// SrcIP returns the zero Addr; see SrcToString.
func (e *StackEndpoint) SrcIP() netip.Addr { return netip.Addr{} }
