// SPDX-License-Identifier: MIT

package demo

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"strings"

	"golang.org/x/net/dns/dnsmessage"
)

// zone is the tiny authoritative record set the demo's home network serves.
type zone map[string][]netip.Addr

// serveDNS answers A and AAAA queries on pc until it is closed.
//
// The demo needs a resolver at the far end of the chain rather than a hosts
// entry, because "the name is resolved three tunnels away, not on the client's
// network" is one of the properties being demonstrated. A lookup that happened
// locally would tell the local network which site was being visited, which is
// most of what the chain exists to prevent.
func serveDNS(ctx context.Context, pc net.PacketConn, z zone) {
	buf := make([]byte, 1500)
	for {
		n, from, err := pc.ReadFrom(buf)
		if err != nil {
			if ctx.Err() != nil || errors.Is(err, net.ErrClosed) {
				return
			}
			continue
		}
		reply, err := answer(buf[:n], z)
		if err != nil {
			continue
		}
		if _, err := pc.WriteTo(reply, from); err != nil {
			if ctx.Err() != nil || errors.Is(err, net.ErrClosed) {
				return
			}
		}
	}
}

func answer(query []byte, z zone) ([]byte, error) {
	var p dnsmessage.Parser
	hdr, err := p.Start(query)
	if err != nil {
		return nil, fmt.Errorf("parse query: %w", err)
	}
	q, err := p.Question()
	if err != nil {
		return nil, fmt.Errorf("read question: %w", err)
	}

	b := dnsmessage.NewBuilder(nil, dnsmessage.Header{
		ID:                 hdr.ID,
		Response:           true,
		Authoritative:      true,
		RecursionDesired:   hdr.RecursionDesired,
		RecursionAvailable: true,
	})
	b.EnableCompression()
	if err := b.StartQuestions(); err != nil {
		return nil, err
	}
	if err := b.Question(q); err != nil {
		return nil, err
	}
	if err := b.StartAnswers(); err != nil {
		return nil, err
	}

	name := strings.ToLower(strings.TrimSuffix(q.Name.String(), "."))
	rh := dnsmessage.ResourceHeader{Name: q.Name, Class: dnsmessage.ClassINET, TTL: 60}

	// A NOERROR response with no answers is the correct reply for a name that
	// exists but has no record of the requested family, and it is what lets a
	// resolver asking for both A and AAAA settle on the one that exists.
	for _, addr := range z[name] {
		switch {
		case addr.Is4() && q.Type == dnsmessage.TypeA:
			rh.Type = dnsmessage.TypeA
			if err := b.AResource(rh, dnsmessage.AResource{A: addr.As4()}); err != nil {
				return nil, err
			}
		case addr.Is6() && q.Type == dnsmessage.TypeAAAA:
			rh.Type = dnsmessage.TypeAAAA
			if err := b.AAAAResource(rh, dnsmessage.AAAAResource{AAAA: addr.As16()}); err != nil {
				return nil, err
			}
		}
	}
	return b.Finish()
}
