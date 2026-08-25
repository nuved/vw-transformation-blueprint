// SPDX-License-Identifier: MIT

// Package chain builds cascaded ("multi-hop") AmneziaWG tunnels: a stack of
// AmneziaWG devices where each device's UDP transport runs inside the tunnel
// established by the device below it.
//
// A conventional multi-hop setup runs one wg interface per hop in the host
// network namespace and relies on routing rules or policy marks to keep hop 2's
// UDP inside hop 1's tunnel. That is fragile — a routing race, a resolver that
// bypasses the table, or a reconnect that reinstalls a default route sends hop
// 2's handshake to the bare network, revealing both the existence of the chain
// and the address of the next server.
//
// This package removes the routing table from the picture. Every hop above the
// first gets a Bind whose only way out is the previous hop's userspace network
// stack, so a packet that has not been encrypted by every layer below it has
// nowhere to go: there is no socket on the host that could carry it.
package chain

import (
	"errors"
	"fmt"
	"net"
	"net/netip"
	"sync"

	"github.com/amnezia-vpn/amneziawg-go/v3/conn"
	"github.com/amnezia-vpn/amneziawg-go/v3/tun/netstack"
	"gvisor.dev/gvisor/pkg/tcpip/adapters/gonet"
)

// StackBind is a conn.Bind whose datagrams travel through an inner AmneziaWG
// tunnel instead of a host socket.
//
// It is the join between two links of the chain. Hop N-1 owns a netstack.Net
// reachable only through its own tunnel; hop N is handed a StackBind over that
// Net, so every handshake, keepalive and transport packet hop N emits is
// encrypted by hop N-1 before it reaches a wire. To an observer between the
// client and the first server there is exactly one flow, to exactly one
// endpoint, and it looks like whatever hop 0's obfuscation profile says it
// looks like.
type StackBind struct {
	// tnet is the network stack of the hop below this one.
	tnet *netstack.Net
	// src is this hop's address inside tnet. netstack derives the IP family of
	// the socket from it, so it must be set and must match the family of the
	// endpoints this bind will talk to.
	src netip.Addr

	mu     sync.Mutex
	pc     *gonet.UDPConn
	closed bool
}

var _ conn.Bind = (*StackBind)(nil)

// NewStackBind returns a Bind that sends and receives inside tnet, using src as
// its local address. src must be an address configured on tnet.
func NewStackBind(tnet *netstack.Net, src netip.Addr) (*StackBind, error) {
	if tnet == nil {
		return nil, errors.New("chain: nil inner network stack")
	}
	if !src.IsValid() {
		return nil, errors.New("chain: source address for a stack bind must be set")
	}
	return &StackBind{tnet: tnet, src: src.Unmap()}, nil
}

// Open binds inside the inner stack and reports the port it obtained. A port of
// zero selects an ephemeral one.
func (b *StackBind) Open(port uint16) ([]conn.ReceiveFunc, uint16, error) {
	b.mu.Lock()
	defer b.mu.Unlock()

	if b.pc != nil {
		return nil, 0, conn.ErrBindAlreadyOpen
	}
	b.closed = false

	pc, err := b.tnet.ListenUDPAddrPort(netip.AddrPortFrom(b.src, port))
	if err != nil {
		return nil, 0, fmt.Errorf("chain: listen inside inner tunnel on %s: %w", b.src, err)
	}
	b.pc = pc

	actual := port
	if ua, ok := pc.LocalAddr().(*net.UDPAddr); ok && ua != nil {
		actual = uint16(ua.Port)
	}

	// One receive goroutine is enough: it only reads datagrams and hands them
	// to the device's decryption workers, and every datagram has already been
	// serialised through the inner tunnel's single channel endpoint anyway.
	return []conn.ReceiveFunc{b.makeReceive(pc)}, actual, nil
}

func (b *StackBind) makeReceive(pc *gonet.UDPConn) conn.ReceiveFunc {
	return func(packets [][]byte, sizes []int, eps []conn.Endpoint) (int, error) {
		if len(packets) == 0 {
			return 0, nil
		}
		n, addr, err := pc.ReadFrom(packets[0])
		if err != nil {
			return 0, b.translateErr(err)
		}
		ap, ok := toAddrPort(addr)
		if !ok {
			// A datagram we cannot attribute to a source cannot be matched to a
			// peer; drop it rather than guessing an endpoint.
			sizes[0] = 0
			return 0, nil
		}
		sizes[0] = n
		eps[0] = &StackEndpoint{AddrPort: ap}
		return 1, nil
	}
}

// Send writes each buffer to ep through the inner tunnel.
func (b *StackBind) Send(bufs [][]byte, ep conn.Endpoint) error {
	se, ok := ep.(*StackEndpoint)
	if !ok {
		return conn.ErrWrongEndpointType
	}

	b.mu.Lock()
	pc, closed := b.pc, b.closed
	b.mu.Unlock()
	if pc == nil || closed {
		return net.ErrClosed
	}

	dst := net.UDPAddrFromAddrPort(se.AddrPort)
	for _, buf := range bufs {
		if len(buf) == 0 {
			continue
		}
		if _, err := pc.WriteTo(buf, dst); err != nil {
			return b.translateErr(err)
		}
	}
	return nil
}

// ParseEndpoint parses an ip:port destination inside the inner tunnel.
func (b *StackBind) ParseEndpoint(s string) (conn.Endpoint, error) {
	ap, err := netip.ParseAddrPort(s)
	if err != nil {
		return nil, fmt.Errorf("chain: parse in-tunnel endpoint %q: %w", s, err)
	}
	ap = netip.AddrPortFrom(ap.Addr().Unmap(), ap.Port())
	if ap.Addr().Is4() != b.src.Is4() {
		return nil, fmt.Errorf(
			"chain: endpoint %s is IPv%d but this hop's in-tunnel address %s is IPv%d; "+
				"give the hop an address of the same family as the next hop's endpoint",
			ap.Addr(), ipVersion(ap.Addr()), b.src, ipVersion(b.src))
	}
	return &StackEndpoint{AddrPort: ap}, nil
}

// BatchSize is 1: a userspace network stack has no segmentation offload to
// amortise a batch over.
func (b *StackBind) BatchSize() int { return 1 }

// SetMark is a no-op. Socket marks are a kernel routing feature and this bind
// never touches a kernel socket — which is the point: there is no route for a
// mark to select.
func (b *StackBind) SetMark(uint32) error { return nil }

// Close releases the in-tunnel socket. Receive functions returned by Open
// report net.ErrClosed afterwards, as conn.Bind requires.
func (b *StackBind) Close() error {
	b.mu.Lock()
	pc := b.pc
	b.pc = nil
	b.closed = true
	b.mu.Unlock()

	if pc == nil {
		return nil
	}
	if err := pc.Close(); err != nil && !errors.Is(err, net.ErrClosed) {
		return err
	}
	return nil
}

// translateErr maps post-close netstack errors onto net.ErrClosed, which is the
// sentinel device.RoutineReceiveIncoming tests for to shut a reader down
// quietly. gonet reports a closed endpoint with its own error values, so
// without this every teardown would log a spurious receive failure.
func (b *StackBind) translateErr(err error) error {
	if err == nil {
		return nil
	}
	if errors.Is(err, net.ErrClosed) {
		return net.ErrClosed
	}
	b.mu.Lock()
	closed := b.closed
	b.mu.Unlock()
	if closed {
		return net.ErrClosed
	}
	return err
}

func toAddrPort(addr net.Addr) (netip.AddrPort, bool) {
	switch a := addr.(type) {
	case *net.UDPAddr:
		ip, ok := netip.AddrFromSlice(a.IP)
		if !ok {
			return netip.AddrPort{}, false
		}
		return netip.AddrPortFrom(ip.Unmap(), uint16(a.Port)), true
	default:
		ap, err := netip.ParseAddrPort(addr.String())
		if err != nil {
			return netip.AddrPort{}, false
		}
		return netip.AddrPortFrom(ap.Addr().Unmap(), ap.Port()), true
	}
}

func ipVersion(a netip.Addr) int {
	if a.Is4() {
		return 4
	}
	return 6
}
