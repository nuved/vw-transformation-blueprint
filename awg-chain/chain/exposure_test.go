// SPDX-License-Identifier: MIT

package chain_test

import (
	"context"
	"fmt"
	"net/netip"
	"testing"
	"time"

	"github.com/amnezia-vpn/amneziawg-go/v3/conn"
	"github.com/nuved/awg-chain/chain"
	"github.com/nuved/awg-chain/relay"
	"github.com/nuved/awg-chain/wireview"
)

// TestInnerHopIsExposedOnItsOwnSegment is the test behind docs/THREAT-MODEL.md.
//
// It is tempting to reason that a hop above the first needs no obfuscation,
// because its packets are encrypted by the hop below. That is true only until
// the relay below decrypts them. From that relay onwards — for a chain leaving
// Iran, across the international link, which is the most filtered segment of
// the entire path — the hop's datagrams are on the wire in their own right.
//
// The test observes exactly the bytes hop 1 hands to its transport, which are
// the bytes the relay below will forward verbatim. With no profile they are
// unmistakable WireGuard: a 148-byte handshake initiation whose first four
// bytes are the message type 1. With a profile they are neither.
func TestInnerHopIsExposedOnItsOwnSegment(t *testing.T) {
	cases := []struct {
		name string
		// clientAWG and relayAWG configure hop 1 and the relay it talks to.
		clientAWG chain.AWGConfig
		relayAWG  string

		wantHandshakeSizes bool
		wantReservedTypes  bool
	}{
		{
			name: "no profile on the inner hop",
			// This is what "inner hops need no obfuscation" produces.
			wantHandshakeSizes: true,
			wantReservedTypes:  true,
		},
		{
			name: "handshake padding and randomised headers",
			clientAWG: chain.AWGConfig{
				S1: 88, S2: 136,
				H1: "1148521305", H2: "1078008378",
				H3: "1062858497", H4: "1355584078",
			},
			relayAWG: "s1=88\ns2=136\nh1=1148521305\nh2=1078008378\nh3=1062858497\nh4=1355584078\n",
			// S1 and S2 pad the handshake, and H1-H4 replace the message type.
			// Neither costs a byte of data MTU: S1-S3 pad handshake and cookie
			// messages only, so this protection is free.
			wantHandshakeSizes: false,
			wantReservedTypes:  false,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := observeInnerHop(t, tc.clientAWG, tc.relayAWG)

			if got.WireGuardHandshakeSizes != tc.wantHandshakeSizes {
				t.Errorf("saw WireGuard handshake sizes = %v, want %v (sizes: %v)",
					got.WireGuardHandshakeSizes, tc.wantHandshakeSizes, got.Sizes)
			}
			if got.ReservedTypeFields != tc.wantReservedTypes {
				t.Errorf("saw reserved WireGuard type fields = %v, want %v (types: %v)",
					got.ReservedTypeFields, tc.wantReservedTypes, got.TypeFields)
			}
			if got.Packets == 0 {
				t.Fatal("no packets observed on the inner hop's segment")
			}
			t.Logf("an observer on this segment saw %d datagrams, sizes %v",
				got.Packets, got.Sizes)
		})
	}
}

// observeInnerHop builds a two-hop chain and reports what a censor watching the
// segment that carries hop 1 would measure.
func observeInnerHop(t *testing.T, clientAWG chain.AWGConfig, relayAWG string) wireview.Summary {
	t.Helper()

	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()

	var (
		hop0Key, hop1Key     = newKeypair(t), newKeypair(t)
		relayAKey, relayBKey = newKeypair(t), newKeypair(t)

		relayAAddr = netip.MustParseAddr("10.10.0.1")
		hop0Addr   = netip.MustParseAddr("10.10.0.2")
		relayBAddr = netip.MustParseAddr("10.20.0.1")
		hop1Addr   = netip.MustParseAddr("10.20.0.2")
	)

	const pathMTU = 1500
	hop0MTU := pathMTU - chain.HopOverhead(false, 0)
	hop1MTU := hop0MTU - chain.HopOverhead(false, clientAWG.S4)

	relayAPort := freeUDPPort(t)
	const relayBPort = 52821

	a, err := relay.NewHost(relay.Config{
		Name:       "relayA",
		PrivateKey: relayAKey.Private,
		ListenPort: relayAPort,
		Address:    []netip.Addr{relayAAddr},
		MTU:        hop0MTU,
		Logger:     testLogger(t, "relayA"),
		Peers: []relay.Peer{{
			PublicKey:  hop0Key.Public,
			AllowedIPs: []string{hop0Addr.String() + "/32"},
		}},
	})
	if err != nil {
		t.Fatalf("start relayA: %v", err)
	}
	t.Cleanup(func() { a.Close() })

	b, err := relay.NewInTunnel(relay.Config{
		Name:       "relayB",
		PrivateKey: relayBKey.Private,
		ListenPort: relayBPort,
		Address:    []netip.Addr{relayBAddr},
		MTU:        hop1MTU,
		AWG:        relayAWG,
		Logger:     testLogger(t, "relayB"),
		Peers: []relay.Peer{{
			PublicKey:  hop1Key.Public,
			AllowedIPs: []string{hop1Addr.String() + "/32"},
		}},
	}, a, relayAAddr)
	if err != nil {
		t.Fatalf("start relayB: %v", err)
	}
	t.Cleanup(func() { b.Close() })

	cfg := &chain.Config{
		PathMTU: pathMTU,
		Exit:    chain.ExitConfig{Mode: chain.ExitSOCKS5, Listen: "127.0.0.1:0"},
		Hops: []chain.HopConfig{
			{
				Name:       "outer",
				PrivateKey: hop0Key.Private,
				Address:    []string{hop0Addr.String() + "/32"},
				Peer: chain.PeerConfig{
					PublicKey:  relayAKey.Public,
					Endpoint:   fmt.Sprintf("127.0.0.1:%d", relayAPort),
					AllowedIPs: []string{"10.10.0.0/24"},
				},
			},
			{
				Name:       "inner",
				PrivateKey: hop1Key.Private,
				Address:    []string{hop1Addr.String() + "/32"},
				Peer: chain.PeerConfig{
					PublicKey:  relayBKey.Public,
					Endpoint:   fmt.Sprintf("%s:%d", relayAAddr, relayBPort),
					AllowedIPs: []string{"10.20.0.0/24"},
				},
				AWG: clientAWG,
			},
		},
	}

	var observer *wireview.Observer
	ch, err := chain.Dial(ctx, cfg, chain.Options{
		Logger:           testLogger(t, "client"),
		HandshakeTimeout: 30 * time.Second,
		WrapBind: func(hop string, bind conn.Bind) conn.Bind {
			// Tap the inner hop only: these are the bytes relay A decrypts out
			// of the outer tunnel and forwards, unchanged, towards relay B.
			if hop != "inner" {
				return bind
			}
			observer = wireview.Wrap(bind, 0)
			return observer
		},
	})
	if err != nil {
		t.Fatalf("dial chain: %v", err)
	}
	t.Cleanup(func() { ch.Close() })

	if observer == nil {
		t.Fatal("the inner hop's transport was never wrapped")
	}
	return observer.Summarise()
}
