// SPDX-License-Identifier: MIT

package chain_test

import (
	"io"
	"net"
	"sync/atomic"
	"testing"

	"github.com/amnezia-vpn/amneziawg-go/v3/device"
	"github.com/nuved/awg-chain/relay"
)

// newKeypair generates a throwaway key pair for one end of one hop.
func newKeypair(t *testing.T) relay.Keypair {
	t.Helper()
	kp, err := relay.GenerateKeypair()
	if err != nil {
		t.Fatalf("generate keypair: %v", err)
	}
	return kp
}

// freeUDPPort reserves an ephemeral UDP port and releases it, so a relay can be
// given an explicit listen_port.
//
// An explicit port is needed because conn.StdNetBind.Open reports port 0 on a
// host without IPv6 even when it has bound a working IPv4 socket: the failed
// udp6 listen overwrites the port the udp4 listen already returned. See
// patches/0001-conn-preserve-ipv4-port-when-ipv6-listen-fails.patch.
func freeUDPPort(t *testing.T) uint16 {
	t.Helper()
	c, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("reserve a udp port: %v", err)
	}
	defer c.Close()
	return uint16(c.LocalAddr().(*net.UDPAddr).Port)
}

func testLogger(t *testing.T, prefix string) *device.Logger {
	return &device.Logger{
		Verbosef: func(format string, args ...any) {
			if testing.Verbose() {
				t.Logf(prefix+": "+format, args...)
			}
		},
		Errorf: func(format string, args ...any) {
			t.Logf(prefix+" ERROR: "+format, args...)
		},
	}
}

// echoServer is a TCP echo service running on a relay's userspace stack. It is
// the far end of the chain: reaching it at all proves every layer established,
// and getting the bytes back unchanged proves the MTU budget is right.
type echoServer struct {
	accepted atomic.Int64
}

func (e *echoServer) conns() int64 { return e.accepted.Load() }

func startEchoServer(t *testing.T, ln net.Listener) *echoServer {
	t.Helper()
	t.Cleanup(func() { ln.Close() })

	e := &echoServer{}
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			e.accepted.Add(1)
			go func() {
				defer c.Close()
				_, _ = io.Copy(c, c)
			}()
		}
	}()
	return e
}
