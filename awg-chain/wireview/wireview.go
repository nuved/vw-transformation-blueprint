// SPDX-License-Identifier: MIT

// Package wireview records what a censor watching one segment of a cascade
// would actually see.
//
// It exists to answer a question that is easy to get wrong by reasoning alone.
// A hop's packets are wrapped by the hop below it only until that relay
// decrypts them. From the relay onwards — across the international link, which
// for a chain leaving Iran is the most heavily filtered segment of the whole
// path — the hop's datagrams travel on the wire in their own right, protected
// by nothing but that hop's own obfuscation profile.
//
// Wrapping a hop's Bind with an Observer captures exactly the bytes that relay
// will forward, so the claim can be checked rather than asserted.
package wireview

import (
	"sync"

	"github.com/amnezia-vpn/amneziawg-go/v3/conn"
	"github.com/amnezia-vpn/amneziawg-go/v3/device"
)

// WireGuard's handshake messages have fixed sizes. Unpadded, they are the most
// reliable fingerprint the protocol has: a UDP flow whose first two packets are
// 148 and 92 bytes is WireGuard, whatever the bytes inside them look like.
const (
	HandshakeInitiationSize = device.MessageInitiationSize // 148
	HandshakeResponseSize   = device.MessageResponseSize   // 92
)

// Packet is one datagram as an observer on the segment would measure it.
type Packet struct {
	// Size is the UDP payload length.
	Size int
	// FirstFour is the leading four bytes, which in unmodified WireGuard are
	// the message type: 1, 2, 3 or 4, little-endian.
	FirstFour [4]byte
}

// TypeField reads FirstFour as WireGuard's little-endian message type.
func (p Packet) TypeField() uint32 {
	return uint32(p.FirstFour[0]) | uint32(p.FirstFour[1])<<8 |
		uint32(p.FirstFour[2])<<16 | uint32(p.FirstFour[3])<<24
}

// Observer wraps a conn.Bind and records every datagram sent through it.
type Observer struct {
	conn.Bind

	mu      sync.Mutex
	packets []Packet
	limit   int
}

// Wrap returns an Observer over b, retaining at most limit packets. A limit of
// zero retains 4096, which is far more than any fingerprinting question needs.
func Wrap(b conn.Bind, limit int) *Observer {
	if limit <= 0 {
		limit = 4096
	}
	return &Observer{Bind: b, limit: limit}
}

// Send records each datagram before handing it to the wrapped Bind.
func (o *Observer) Send(bufs [][]byte, ep conn.Endpoint) error {
	o.mu.Lock()
	for _, buf := range bufs {
		if len(buf) == 0 || len(o.packets) >= o.limit {
			continue
		}
		p := Packet{Size: len(buf)}
		copy(p.FirstFour[:], buf)
		o.packets = append(o.packets, p)
	}
	o.mu.Unlock()

	return o.Bind.Send(bufs, ep)
}

// Unwrap returns the Bind this Observer was created over.
//
// Callers that inspect a hop's transport by type need this: an Observer is
// itself a conn.Bind, so a type switch would otherwise see the wrapper instead
// of the transport underneath it.
func (o *Observer) Unwrap() conn.Bind { return o.Bind }

// Packets returns a copy of what has been observed so far.
func (o *Observer) Packets() []Packet {
	o.mu.Lock()
	defer o.mu.Unlock()
	return append([]Packet(nil), o.packets...)
}

// Summary is what a censor could conclude from one segment.
type Summary struct {
	// Packets is how many datagrams were seen.
	Packets int
	// Sizes counts datagrams by length.
	Sizes map[int]int
	// TypeFields counts the distinct values of the leading four bytes. An
	// unmodified WireGuard flow uses only 1, 2, 3 and 4.
	TypeFields map[uint32]int

	// WireGuardHandshakeSizes is true if any datagram was exactly 148 or 92
	// bytes: WireGuard's unpadded handshake initiation and response. This is
	// the finding that matters — it survives every byte-level obfuscation,
	// because it is a property of length, not content.
	WireGuardHandshakeSizes bool
	// ReservedTypeFields is true if any datagram led with WireGuard's own
	// message type values, which H1-H4 exist to replace.
	ReservedTypeFields bool
}

// Summarise reduces the observed packets to what is worth reporting.
func (o *Observer) Summarise() Summary {
	s := Summary{Sizes: map[int]int{}, TypeFields: map[uint32]int{}}
	for _, p := range o.Packets() {
		s.Packets++
		s.Sizes[p.Size]++
		t := p.TypeField()
		s.TypeFields[t]++
		if p.Size == HandshakeInitiationSize || p.Size == HandshakeResponseSize {
			s.WireGuardHandshakeSizes = true
		}
		if t >= 1 && t <= 4 {
			s.ReservedTypeFields = true
		}
	}
	return s
}
