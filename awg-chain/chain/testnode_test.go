// SPDX-License-Identifier: MIT

package chain

import (
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"io"
	"net"
	"net/netip"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/amnezia-vpn/amneziawg-go/v3/conn"
	"github.com/amnezia-vpn/amneziawg-go/v3/device"
	"github.com/amnezia-vpn/amneziawg-go/v3/tun"
	"github.com/amnezia-vpn/amneziawg-go/v3/tun/netstack"
	"golang.org/x/crypto/curve25519"
)

// keypair is a WireGuard X25519 key pair in the hex form IpcSet expects.
type keypair struct {
	priv, pub string
}

func newKeypair(t *testing.T) keypair {
	t.Helper()
	var sk [32]byte
	if _, err := rand.Read(sk[:]); err != nil {
		t.Fatalf("read random: %v", err)
	}
	// Curve25519 clamping, as WireGuard specifies.
	sk[0] &= 248
	sk[31] = (sk[31] & 127) | 64

	pk, err := curve25519.X25519(sk[:], curve25519.Basepoint)
	if err != nil {
		t.Fatalf("derive public key: %v", err)
	}
	return keypair{priv: hex.EncodeToString(sk[:]), pub: hex.EncodeToString(pk)}
}

// testNode is a server-side AmneziaWG endpoint standing in for a real relay.
// Its bind is either a host socket (the first server in the topology) or a
// StackBind inside the previous server's tunnel — which is exactly what a
// cascade looks like from the far side.
type testNode struct {
	name string
	dev  *device.Device
	net  *netstack.Net
	port uint16
}

// newHostNode creates a server reachable on the host loopback.
func newHostNode(t *testing.T, name string, addrs []netip.Addr, mtu int, port uint16, ipc string) *testNode {
	t.Helper()
	tunDev, tnet, err := netstack.CreateNetTUN(addrs, nil, mtu)
	if err != nil {
		t.Fatalf("%s: create netstack: %v", name, err)
	}
	return startNode(t, name, tunDev, tnet, conn.NewDefaultBind(), port, ipc)
}

// freeUDPPort reserves an ephemeral UDP port and releases it, so a test server
// can be given an explicit listen_port.
//
// The test needs an explicit port because conn.StdNetBind.Open reports port 0
// on a host without IPv6 even when it has bound a working IPv4 socket: the
// failed udp6 listen overwrites the port already returned by the udp4 listen.
// See docs/IMPROVEMENTS.md and patches/0001-bind-preserve-ipv4-port.patch.
func freeUDPPort(t *testing.T) uint16 {
	t.Helper()
	c, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("reserve a udp port: %v", err)
	}
	defer c.Close()
	return uint16(c.LocalAddr().(*net.UDPAddr).Port)
}

// newInTunnelNode creates a server whose UDP socket lives inside below's
// tunnel: a server the client can only reach by first traversing an earlier
// hop.
func newInTunnelNode(t *testing.T, name string, below *testNode, src netip.Addr, addrs []netip.Addr, mtu int, port uint16, ipc string) *testNode {
	t.Helper()
	tunDev, tnet, err := netstack.CreateNetTUN(addrs, nil, mtu)
	if err != nil {
		t.Fatalf("%s: create netstack: %v", name, err)
	}
	bind, err := NewStackBind(below.net, src)
	if err != nil {
		t.Fatalf("%s: create stack bind: %v", name, err)
	}
	return startNode(t, name, tunDev, tnet, bind, port, ipc)
}

func startNode(t *testing.T, name string, tunDev tun.Device, tnet *netstack.Net, bind conn.Bind, port uint16, ipc string) *testNode {
	t.Helper()

	dev := device.NewDevice(tunDev, bind, testLogger(t, name))
	if err := dev.IpcSet(ipc); err != nil {
		t.Fatalf("%s: IpcSet: %v", name, err)
	}
	if err := dev.Up(); err != nil {
		t.Fatalf("%s: Up: %v", name, err)
	}
	t.Cleanup(dev.Close)

	return &testNode{name: name, dev: dev, net: tnet, port: port}
}

// reportedListenPort reads listen_port back out of a device, or 0 if the
// device does not report one.
func (n *testNode) reportedListenPort(t *testing.T) uint16 {
	t.Helper()
	state, err := n.dev.IpcGet()
	if err != nil {
		t.Fatalf("%s: IpcGet: %v", n.name, err)
	}
	for _, line := range strings.Split(state, "\n") {
		if v, ok := strings.CutPrefix(line, "listen_port="); ok {
			p, err := strconv.ParseUint(strings.TrimSpace(v), 10, 16)
			if err != nil {
				t.Fatalf("%s: bad listen_port %q: %v", n.name, v, err)
			}
			return uint16(p)
		}
	}
	return 0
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

// serverIPC builds the UAPI config for a server-side node with a single peer.
func serverIPC(priv string, listenPort uint16, peerPub string, allowedIPs []string, awg string) string {
	var b strings.Builder
	fmt.Fprintf(&b, "private_key=%s\n", priv)
	fmt.Fprintf(&b, "listen_port=%d\n", listenPort)
	if awg != "" {
		b.WriteString(strings.TrimSuffix(awg, "\n"))
		b.WriteByte('\n')
	}
	fmt.Fprintf(&b, "public_key=%s\n", peerPub)
	for _, ip := range allowedIPs {
		fmt.Fprintf(&b, "allowed_ip=%s\n", ip)
	}
	return b.String()
}

// echoServer is a TCP echo service running on a node's userspace stack. It is
// the far end of the chain: reaching it at all proves every layer established,
// and getting the bytes back unchanged proves the MTU budget is right.
type echoServer struct {
	accepted atomic.Int64
}

func (e *echoServer) conns() int64 { return e.accepted.Load() }

func startEchoServer(t *testing.T, n *testNode, addr netip.AddrPort) *echoServer {
	t.Helper()

	ln, err := n.net.ListenTCPAddrPort(addr)
	if err != nil {
		t.Fatalf("%s: listen on %s: %v", n.name, addr, err)
	}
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
