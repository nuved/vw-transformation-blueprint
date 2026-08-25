// SPDX-License-Identifier: MIT

package chain_test

import (
	"bytes"
	"context"
	"crypto/rand"
	"fmt"
	"io"
	"log"
	"net"
	"net/netip"
	"strings"
	"testing"
	"time"

	"github.com/nuved/awg-chain/chain"
	"github.com/nuved/awg-chain/relay"
	"github.com/nuved/awg-chain/socks5"
)

// Layer 0 obfuscation. S1-S4 and H1-H4 are server-side parameters: both ends
// must agree, so the same block is fed to the client hop and to the relay.
const layer0ServerAWG = `s1=88
s2=136
s3=20
s4=20
h1=1148521305
h2=1078008378
h3=1062858497
h4=1355584078
`

// TestChainCarriesTrafficThroughThreeHops builds the topology this package
// exists for — client -> relay A -> relay B -> final server — entirely in
// process, and pushes a payload much larger than one MTU through it.
//
// Every relay above the first is bound *inside* the previous relay's tunnel, so
// the test fails if a packet ever escapes a layer: there is no host socket it
// could arrive on. The last link is reached over an IPv6 endpoint, which is the
// case the MTU arithmetic most easily gets wrong.
func TestChainCarriesTrafficThroughThreeHops(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 90*time.Second)
	defer cancel()

	var (
		client0, client1, client2 = newKeypair(t), newKeypair(t), newKeypair(t)
		relayA, relayB, final     = newKeypair(t), newKeypair(t), newKeypair(t)
	)

	const pathMTU = 1500
	var (
		hop0MTU = pathMTU - chain.HopOverhead(false, 20) // v4 endpoint, s4=20
		hop1MTU = hop0MTU - chain.HopOverhead(false, 0)  // v4 endpoint
		hop2MTU = hop1MTU - chain.HopOverhead(true, 0)   // v6 endpoint
	)

	var (
		relayAAddr = netip.MustParseAddr("10.10.0.1")
		hop0Addr   = netip.MustParseAddr("10.10.0.2")
		relayBAddr = netip.MustParseAddr("fd00:2::1")
		hop1Addr   = netip.MustParseAddr("fd00:2::2")
		finalAddr  = netip.MustParseAddr("10.30.0.1")
		hop2Addr   = netip.MustParseAddr("10.30.0.2")
	)

	const (
		relayBPort = 52820
		finalPort  = 53820
		echoPort   = 8080
	)
	relayAPort := freeUDPPort(t)

	// Relay A: on the host loopback, the only server the censor's network can
	// see. Carries 10.10.0.0/24 for the client.
	a, err := relay.NewHost(relay.Config{
		Name:       "relayA",
		PrivateKey: relayA.Private,
		ListenPort: relayAPort,
		Address:    []netip.Addr{relayAAddr},
		MTU:        hop0MTU,
		AWG:        layer0ServerAWG,
		Logger:     testLogger(t, "relayA"),
		Peers: []relay.Peer{{
			PublicKey:  client0.Public,
			AllowedIPs: []string{hop0Addr.String() + "/32"},
		}},
	})
	if err != nil {
		t.Fatalf("start relayA: %v", err)
	}
	t.Cleanup(func() { a.Close() })

	// Relay B: its socket exists only inside relay A's tunnel.
	b, err := relay.NewInTunnel(relay.Config{
		Name:       "relayB",
		PrivateKey: relayB.Private,
		ListenPort: relayBPort,
		Address:    []netip.Addr{relayBAddr},
		MTU:        hop1MTU,
		Logger:     testLogger(t, "relayB"),
		Peers: []relay.Peer{{
			PublicKey:  client1.Public,
			AllowedIPs: []string{hop1Addr.String() + "/128"},
		}},
	}, a, relayAAddr)
	if err != nil {
		t.Fatalf("start relayB: %v", err)
	}
	t.Cleanup(func() { b.Close() })

	// Final server: reachable only inside relay B's tunnel, over IPv6.
	f, err := relay.NewInTunnel(relay.Config{
		Name:       "final",
		PrivateKey: final.Private,
		ListenPort: finalPort,
		Address:    []netip.Addr{finalAddr},
		MTU:        hop2MTU,
		Logger:     testLogger(t, "final"),
		Peers: []relay.Peer{{
			PublicKey:  client2.Public,
			AllowedIPs: []string{hop2Addr.String() + "/32"},
		}},
	}, b, relayBAddr)
	if err != nil {
		t.Fatalf("start final: %v", err)
	}
	t.Cleanup(func() { f.Close() })

	ln, err := f.Net().ListenTCPAddrPort(netip.AddrPortFrom(finalAddr, echoPort))
	if err != nil {
		t.Fatalf("listen on the final server: %v", err)
	}
	echo := startEchoServer(t, ln)

	cfg := buildClientConfig(t, clientChainParams{
		pathMTU:   pathMTU,
		hop0Key:   client0.Private,
		hop0Addr:  hop0Addr,
		hop0Peer:  relayA.Public,
		hop0Point: netip.AddrPortFrom(netip.MustParseAddr("127.0.0.1"), a.Port()),
		hop0Allow: "10.10.0.0/24",
		hop1Key:   client1.Private,
		hop1Addr:  hop1Addr,
		hop1Peer:  relayB.Public,
		hop1Point: netip.AddrPortFrom(relayAAddr, relayBPort),
		hop1Allow: "fd00:2::/64",
		hop2Key:   client2.Private,
		hop2Addr:  hop2Addr,
		hop2Peer:  final.Public,
		hop2Point: netip.AddrPortFrom(relayBAddr, finalPort),
		hop2Allow: "10.30.0.0/24",
	})

	ch, err := chain.Dial(ctx, cfg, chain.Options{
		Logger:           testLogger(t, "client"),
		HandshakeTimeout: 30 * time.Second,
	})
	if err != nil {
		t.Fatalf("Dial chain: %v", err)
	}
	t.Cleanup(func() { ch.Close() })

	plan := ch.MTUPlan()
	if got, want := plan.ExitMTU, hop2MTU; got != want {
		t.Errorf("exit MTU = %d, want %d\n%s", got, want, plan)
	}
	if len(plan.Hops) != 3 {
		t.Fatalf("plan covers %d hops, want 3", len(plan.Hops))
	}
	if !plan.Hops[2].EndpointV6 {
		t.Errorf("hop 2 endpoint should be recorded as IPv6\n%s", plan)
	}
	t.Logf("MTU plan:\n%s", plan)

	// A payload many times the exit MTU: it must be segmented at the exit,
	// re-encapsulated three times, and reassembled without loss.
	payload := make([]byte, 256*1024)
	if _, err := rand.Read(payload); err != nil {
		t.Fatalf("generate payload: %v", err)
	}

	got := roundTripThroughChain(ctx, t, ch, netip.AddrPortFrom(finalAddr, echoPort), payload)
	if !bytes.Equal(got, payload) {
		t.Fatalf("echoed %d bytes, differs from the %d bytes sent", len(got), len(payload))
	}

	// The same destination through the SOCKS5 exit an operator actually runs,
	// so the published entry point is covered end to end and not just the
	// library call underneath it.
	proxied := roundTripThroughSOCKS5(ctx, t, ch, netip.AddrPortFrom(finalAddr, echoPort), payload[:32*1024])
	if !bytes.Equal(proxied, payload[:32*1024]) {
		t.Fatalf("SOCKS5 echo returned %d bytes, differs from the %d sent", len(proxied), 32*1024)
	}
	if n := echo.conns(); n != 2 {
		t.Errorf("echo server accepted %d connections, want 2", n)
	}

	// Every hop must have handshaked: a chain that reports success with an
	// unestablished inner hop would be forwarding into a black hole.
	for i, h := range ch.Hops() {
		ok, err := h.Handshaked()
		if err != nil {
			t.Fatalf("hop %d %q: read state: %v", i, h.Name, err)
		}
		if !ok {
			t.Errorf("hop %d %q reports no completed handshake", i, h.Name)
		}
	}
}

// TestChainRejectsUncoveredNextHop pins the check that turns the most common
// cascade misconfiguration from a silent hang into an error.
func TestChainRejectsUncoveredNextHop(t *testing.T) {
	k0, k1 := newKeypair(t), newKeypair(t)
	p0, p1 := newKeypair(t), newKeypair(t)

	yaml := fmt.Sprintf(`
exit:
  mode: socks5
  listen: 127.0.0.1:1080
hops:
  - name: relay
    private_key: %s
    address: [10.10.0.2/32]
    peer:
      public_key: %s
      endpoint: 198.51.100.1:51820
      allowed_ips: [10.10.0.0/24]
  - name: exit
    private_key: %s
    address: [10.20.0.2/32]
    peer:
      public_key: %s
      endpoint: 203.0.113.9:51820
      allowed_ips: [0.0.0.0/0]
`, k0.Private, p0.Public, k1.Private, p1.Public)

	_, err := chain.ParseConfig([]byte(yaml))
	if err == nil {
		t.Fatal("expected an error: hop \"relay\" cannot carry 203.0.113.9")
	}
	for _, want := range []string{"relay", "203.0.113.9", "allowed_ips"} {
		if !strings.Contains(err.Error(), want) {
			t.Errorf("error %q does not mention %q", err, want)
		}
	}
}

// TestChainRejectsMissingAddressFamily covers the other link-level mistake: an
// IPv6 next hop reached over a hop that only has an IPv4 address.
func TestChainRejectsMissingAddressFamily(t *testing.T) {
	k0, k1 := newKeypair(t), newKeypair(t)
	p0, p1 := newKeypair(t), newKeypair(t)

	yaml := fmt.Sprintf(`
hops:
  - name: germany
    private_key: %s
    address: [10.10.0.2/32]
    peer:
      public_key: %s
      endpoint: 198.51.100.1:51820
      allowed_ips: [0.0.0.0/0, ::/0]
  - name: home
    private_key: %s
    address: [10.20.0.2/32]
    peer:
      public_key: %s
      endpoint: "[2001:db8::1]:51820"
      allowed_ips: [0.0.0.0/0]
`, k0.Private, p0.Public, k1.Private, p1.Public)

	_, err := chain.ParseConfig([]byte(yaml))
	if err == nil {
		t.Fatal("expected an error: hop \"germany\" has no IPv6 address")
	}
	if !strings.Contains(err.Error(), "IPv6 address") {
		t.Errorf("error %q does not explain the missing address family", err)
	}
}

type clientChainParams struct {
	pathMTU                      int
	hop0Key, hop0Peer, hop0Allow string
	hop1Key, hop1Peer, hop1Allow string
	hop2Key, hop2Peer, hop2Allow string
	hop0Addr, hop1Addr, hop2Addr netip.Addr
	hop0Point                    netip.AddrPort
	hop1Point, hop2Point         netip.AddrPort
}

// buildClientConfig renders the client side as YAML so that the parser,
// validator and UAPI generator are all exercised by the end-to-end test rather
// than bypassed by constructing structs directly.
func buildClientConfig(t *testing.T, p clientChainParams) *chain.Config {
	t.Helper()

	yaml := fmt.Sprintf(`
path_mtu: %d
exit:
  mode: socks5
  listen: 127.0.0.1:0
hops:
  - name: relayA
    private_key: %s
    address: [%s/32]
    peer:
      public_key: %s
      endpoint: %s
      allowed_ips: [%s]
    awg:
      jc: 4
      jmin: 40
      jmax: 70
      s1: 88
      s2: 136
      s3: 20
      s4: 20
      h1: "1148521305"
      h2: "1078008378"
      h3: "1062858497"
      h4: "1355584078"
      i1: "<b 0x1603010200><r 64>"
  - name: relayB
    private_key: %s
    address: [%s/128]
    peer:
      public_key: %s
      endpoint: %s
      allowed_ips: [%s]
  - name: final
    private_key: %s
    address: [%s/32]
    peer:
      public_key: %s
      endpoint: "%s"
      allowed_ips: [%s]
`,
		p.pathMTU,
		p.hop0Key, p.hop0Addr, p.hop0Peer, p.hop0Point, p.hop0Allow,
		p.hop1Key, p.hop1Addr, p.hop1Peer, p.hop1Point, p.hop1Allow,
		p.hop2Key, p.hop2Addr, p.hop2Peer, p.hop2Point, p.hop2Allow,
	)

	cfg, err := chain.ParseConfig([]byte(yaml))
	if err != nil {
		t.Fatalf("parse generated config: %v\n%s", err, yaml)
	}
	return cfg
}

func roundTripThroughChain(ctx context.Context, t *testing.T, ch *chain.Chain, dst netip.AddrPort, payload []byte) []byte {
	t.Helper()

	exit := ch.Exit()
	if exit == nil {
		t.Fatal("chain has no exit network stack")
	}

	c, err := exit.DialContextTCPAddrPort(ctx, dst)
	if err != nil {
		t.Fatalf("dial %s through the chain: %v", dst, err)
	}
	defer c.Close()

	if dl, ok := ctx.Deadline(); ok {
		_ = c.SetDeadline(dl)
	}

	writeErr := make(chan error, 1)
	go func() {
		_, err := c.Write(payload)
		if err == nil {
			err = c.CloseWrite()
		}
		writeErr <- err
	}()

	got, err := io.ReadAll(c)
	if err != nil {
		t.Fatalf("read echo: %v (received %d of %d bytes)", err, len(got), len(payload))
	}
	if err := <-writeErr; err != nil {
		t.Fatalf("write through the chain: %v", err)
	}
	return got
}

// roundTripThroughSOCKS5 starts the package's SOCKS5 exit over the chain and
// echoes a payload through it, speaking enough of RFC 1928 to be a real client.
func roundTripThroughSOCKS5(ctx context.Context, t *testing.T, ch *chain.Chain, dst netip.AddrPort, payload []byte) []byte {
	t.Helper()

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen for socks5: %v", err)
	}
	t.Cleanup(func() { ln.Close() })

	srvCtx, cancel := context.WithCancel(ctx)
	t.Cleanup(cancel)

	srv := &socks5.Server{
		Dialer: ch.Exit(),
		Logger: log.New(testWriter{t}, "", 0),
	}
	go func() {
		if err := srv.Serve(srvCtx, ln); err != nil {
			t.Logf("socks5 server stopped: %v", err)
		}
	}()

	c, err := net.Dial("tcp", ln.Addr().String())
	if err != nil {
		t.Fatalf("connect to socks5 listener: %v", err)
	}
	defer c.Close()
	if dl, ok := ctx.Deadline(); ok {
		_ = c.SetDeadline(dl)
	}

	// Greeting: version 5, one method, no authentication.
	if _, err := c.Write([]byte{0x05, 0x01, 0x00}); err != nil {
		t.Fatalf("send socks5 greeting: %v", err)
	}
	reply := make([]byte, 2)
	if _, err := io.ReadFull(c, reply); err != nil {
		t.Fatalf("read socks5 method reply: %v", err)
	}
	if reply[0] != 0x05 || reply[1] != 0x00 {
		t.Fatalf("socks5 method reply = %v, want [5 0]", reply)
	}

	// CONNECT to an IPv4 literal.
	req := []byte{0x05, 0x01, 0x00, 0x01}
	v4 := dst.Addr().As4()
	req = append(req, v4[:]...)
	req = append(req, byte(dst.Port()>>8), byte(dst.Port()))
	if _, err := c.Write(req); err != nil {
		t.Fatalf("send socks5 connect: %v", err)
	}
	connectReply := make([]byte, 10)
	if _, err := io.ReadFull(c, connectReply); err != nil {
		t.Fatalf("read socks5 connect reply: %v", err)
	}
	if connectReply[1] != 0x00 {
		t.Fatalf("socks5 CONNECT to %s failed with reply code %d", dst, connectReply[1])
	}

	writeErr := make(chan error, 1)
	go func() {
		_, err := c.Write(payload)
		if err == nil {
			err = c.(*net.TCPConn).CloseWrite()
		}
		writeErr <- err
	}()

	got, err := io.ReadAll(c)
	if err != nil {
		t.Fatalf("read socks5 echo: %v (received %d of %d bytes)", err, len(got), len(payload))
	}
	if err := <-writeErr; err != nil {
		t.Fatalf("write through socks5: %v", err)
	}
	return got
}

// testWriter routes the SOCKS5 server's log output into the test log.
type testWriter struct{ t *testing.T }

func (w testWriter) Write(p []byte) (int, error) {
	w.t.Logf("%s", bytes.TrimRight(p, "\n"))
	return len(p), nil
}
