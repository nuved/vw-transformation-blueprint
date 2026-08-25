// SPDX-License-Identifier: MIT

// Package demo stands up a complete three-hop cascade in one process — client,
// two relays, a final server, a DNS server and a website — and fetches a page
// through it over SOCKS5.
//
// It is a demonstration, not a deployment: all four parties run here, and the
// "public" addresses are private ranges on loopback. What is real is the code
// path. Every packet is encrypted three times, each relay above the first has
// its socket inside the previous relay's tunnel, the site's hostname is
// resolved by a DNS server three tunnels away, and the HTTP client is an
// ordinary net/http client speaking through an ordinary SOCKS5 proxy.
package demo

import (
	"context"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"strings"
	"time"

	"github.com/amnezia-vpn/amneziawg-go/v3/conn"
	"github.com/nuved/awg-chain/chain"
	"github.com/nuved/awg-chain/relay"
	"github.com/nuved/awg-chain/socks5"
	"github.com/nuved/awg-chain/wireview"
	"golang.org/x/net/proxy"
)

// Addresses for the demo. These mirror examples/iran-germany-home.yaml so the
// output can be read against the configuration an operator would actually
// write.
var (
	tehranAddr  = netip.MustParseAddr("10.10.0.1")
	clientHop0  = netip.MustParseAddr("10.10.0.2")
	germanyV6   = netip.MustParseAddr("fd00:20::1")
	clientHop1  = netip.MustParseAddr("fd00:20::2")
	homeAddr    = netip.MustParseAddr("10.30.0.1")
	homeAddrV6  = netip.MustParseAddr("fd00:30::1")
	clientHop2  = netip.MustParseAddr("10.30.0.2")
	clientHop2b = netip.MustParseAddr("fd00:30::2")
)

const (
	germanyPort = 52820
	homePort    = 51820
	pathMTU     = 1500

	// The ingress profile's transport padding. Only S4 costs data MTU.
	ingressS4 = 16
)

// Server-side obfuscation for the visible hop. Both ends must agree on these,
// so the same block configures the client hop and the Tehran relay.
const tehranServerAWG = `s1=108
s2=114
s3=22
s4=16
h1=3713137079
h2=2894847511
h3=171232788
h4=4230431616
`

// Server-side obfuscation for the Iran -> Germany link. Hop 1's packets cross
// that link unwrapped — the Tehran relay strips hop 0 and forwards them as they
// are — so this hop needs a profile of its own. S1-S3 and H1-H4 cost no data
// MTU, which is why the exit MTU is the same with them as without.
const germanyServerAWG = `s1=68
s2=73
s3=16
h1=2082665853
h2=1120311343
h3=3921956172
h4=1613128352
`

// SegmentReport is what a censor watching one link would measure.
type SegmentReport struct {
	// Link names the stretch of network, e.g. `tehran -> germany`.
	Link string
	// Summary is what was observed on it.
	Summary wireview.Summary
}

// Result describes what the demo observed.
type Result struct {
	// MTUPlan is the budget the chain resolved to.
	MTUPlan *chain.MTUPlan
	// Status and Body come from the page fetched through the chain.
	Status string
	Body   string
	// LargeBytes is the size of the over-MTU response that was also fetched.
	LargeBytes int
	// HostSocketHops names the hops that bound a socket on the host. Exactly
	// one of these is expected: the property that makes the cascade a cascade.
	HostSocketHops []string
	// InTunnelHops names the hops whose transport is another hop's tunnel.
	InTunnelHops []string
	// ProxyAddr is where the SOCKS5 exit was published.
	ProxyAddr string
	// Segments reports, per link, what an observer on it would measure.
	Segments []SegmentReport
}

// Run builds the topology, fetches the demo site through it, and narrates what
// it is doing to out.
func Run(ctx context.Context, out io.Writer) (*Result, error) {
	logf := func(format string, args ...any) {
		fmt.Fprintf(out, format+"\n", args...)
	}

	// Keys. In a deployment these live in three separate places; the client
	// holds one private key per hop and each relay holds its own.
	keys := make(map[string]relay.Keypair, 6)
	for _, name := range []string{"tehran", "germany", "home", "hop0", "hop1", "hop2"} {
		kp, err := relay.GenerateKeypair()
		if err != nil {
			return nil, err
		}
		keys[name] = kp
	}

	// MTU falls away layer by layer. The relays must be built with the same
	// numbers the client will derive, or only large packets would be lost.
	tehranMTU := pathMTU - chain.HopOverhead(false, ingressS4)
	germanyMTU := tehranMTU - chain.HopOverhead(false, 0)
	homeMTU := germanyMTU - chain.HopOverhead(true, 0)

	port, err := freePort()
	if err != nil {
		return nil, err
	}

	logf("building the topology")
	logf("  Tehran relay   host socket 127.0.0.1:%d, mtu %d", port, tehranMTU)

	tehran, err := relay.NewHost(relay.Config{
		Name:       "tehran",
		PrivateKey: keys["tehran"].Private,
		ListenPort: port,
		Address:    []netip.Addr{tehranAddr},
		MTU:        tehranMTU,
		AWG:        tehranServerAWG,
		Peers: []relay.Peer{{
			PublicKey:  keys["hop0"].Public,
			AllowedIPs: []string{clientHop0.String() + "/32"},
		}},
	})
	if err != nil {
		return nil, err
	}
	defer tehran.Close()

	logf("  German relay   socket inside the Tehran tunnel at %s:%d, mtu %d",
		tehranAddr, germanyPort, germanyMTU)

	germany, err := relay.NewInTunnel(relay.Config{
		Name:       "germany",
		PrivateKey: keys["germany"].Private,
		ListenPort: germanyPort,
		Address:    []netip.Addr{germanyV6},
		MTU:        germanyMTU,
		AWG:        germanyServerAWG,
		Peers: []relay.Peer{{
			PublicKey:  keys["hop1"].Public,
			AllowedIPs: []string{clientHop1.String() + "/128"},
		}},
	}, tehran, tehranAddr)
	if err != nil {
		return nil, err
	}
	defer germany.Close()

	logf("  home machine   socket inside the German tunnel at [%s]:%d over IPv6, mtu %d",
		germanyV6, homePort, homeMTU)

	home, err := relay.NewInTunnel(relay.Config{
		Name:       "home",
		PrivateKey: keys["home"].Private,
		ListenPort: homePort,
		Address:    []netip.Addr{homeAddr, homeAddrV6},
		MTU:        homeMTU,
		Peers: []relay.Peer{{
			PublicKey: keys["hop2"].Public,
			AllowedIPs: []string{
				clientHop2.String() + "/32",
				clientHop2b.String() + "/128",
			},
		}},
	}, germany, germanyV6)
	if err != nil {
		return nil, err
	}
	defer home.Close()

	// The site and its resolver, both bound inside the home tunnel. Neither has
	// a host socket, so neither is reachable except through all three layers.
	s := &site{}
	httpLn, err := home.Net().ListenTCPAddrPort(netip.AddrPortFrom(homeAddr, 80))
	if err != nil {
		return nil, fmt.Errorf("listen for the demo site: %w", err)
	}
	defer httpLn.Close()

	httpSrv := &http.Server{Handler: s.handler(), ReadHeaderTimeout: 10 * time.Second}
	defer httpSrv.Close()
	go func() { _ = httpSrv.Serve(httpLn) }()

	dnsPC, err := home.Net().ListenUDPAddrPort(netip.AddrPortFrom(homeAddr, 53))
	if err != nil {
		return nil, fmt.Errorf("listen for the demo resolver: %w", err)
	}
	defer dnsPC.Close()
	go serveDNS(ctx, dnsPC, zone{SiteHost: {homeAddr, homeAddrV6}})

	logf("  %s serves the site and DNS inside the home tunnel", homeAddr)
	logf("")

	cfg := clientConfig(keys, port)
	logf("bringing the chain up")

	// Tap every hop's transport. What a hop hands to its Bind is exactly what
	// the relay below it will forward onto the next link, so these are the
	// bytes a censor on that link would see.
	observers := map[string]*wireview.Observer{}
	ch, err := chain.Dial(ctx, cfg, chain.Options{
		HandshakeTimeout: 30 * time.Second,
		WrapBind: func(hop string, b conn.Bind) conn.Bind {
			o := wireview.Wrap(b, 0)
			observers[hop] = o
			return o
		},
	})
	if err != nil {
		return nil, err
	}
	defer ch.Close()

	res := &Result{MTUPlan: ch.MTUPlan()}
	for _, h := range ch.Hops() {
		// The bind type is the structural claim: only the first hop has a
		// socket the host kernel knows about. The others cannot send a packet
		// except through the hop below them.
		bind := h.Device.Bind()
		if u, ok := bind.(interface{ Unwrap() conn.Bind }); ok {
			bind = u.Unwrap()
		}
		switch bind.(type) {
		case *conn.StdNetBind:
			res.HostSocketHops = append(res.HostSocketHops, h.Name)
		case *chain.StackBind:
			res.InTunnelHops = append(res.InTunnelHops, h.Name)
		}
	}
	logf("  hops on a host socket: %s", strings.Join(res.HostSocketHops, ", "))
	logf("  hops inside another tunnel: %s", strings.Join(res.InTunnelHops, ", "))
	logf("")
	logf("%s", ch.MTUPlan())

	proxyAddr, err := startProxy(ctx, ch)
	if err != nil {
		return nil, err
	}
	res.ProxyAddr = proxyAddr
	logf("SOCKS5 exit on %s", proxyAddr)
	logf("")

	client, err := socksClient(proxyAddr)
	if err != nil {
		return nil, err
	}

	url := "http://" + SiteHost + "/"
	logf("GET %s", url)
	logf("  the hostname goes to the proxy as a name, not an address:")
	logf("  it is resolved by %s:53, on the far side of three tunnels", homeAddr)

	status, body, err := fetch(ctx, client, url)
	if err != nil {
		return nil, err
	}
	res.Status, res.Body = status, body

	_, large, err := fetch(ctx, client, "http://"+SiteHost+"/large")
	if err != nil {
		return nil, fmt.Errorf("fetch the over-MTU response: %w", err)
	}
	res.LargeBytes = len(large)

	// Retire the keep-alive connections before the deferred teardown pulls the
	// chain out from under them. Without this the proxy is mid-relay when the
	// tunnels close, and reports an aborted read that is an artefact of the
	// demo exiting rather than anything wrong with the transfer.
	client.CloseIdleConnections()

	logf("")
	logf("what an observer on each link would measure")
	links := []string{"client -> tehran", "tehran -> germany", "germany -> home"}
	for i, h := range ch.Hops() {
		o := observers[h.Name]
		if o == nil {
			continue
		}
		sum := o.Summarise()
		res.Segments = append(res.Segments, SegmentReport{Link: links[i], Summary: sum})

		tell := "no"
		if sum.WireGuardHandshakeSizes {
			tell = fmt.Sprintf("YES — an unpadded %d or %d byte handshake",
				wireview.HandshakeInitiationSize, wireview.HandshakeResponseSize)
		}
		logf("  %-18s %4d datagrams, WireGuard handshake sizes: %s",
			links[i], sum.Packets, tell)
	}

	return res, nil
}

// clientConfig builds the client side, mirroring examples/iran-germany-home.yaml.
func clientConfig(keys map[string]relay.Keypair, tehranPort uint16) *chain.Config {
	return &chain.Config{
		PathMTU: pathMTU,
		Exit:    chain.ExitConfig{Mode: chain.ExitSOCKS5, Listen: "127.0.0.1:0"},
		Hops: []chain.HopConfig{
			{
				Name:       "tehran",
				Transit:    chain.TransitCensored,
				PrivateKey: keys["hop0"].Private,
				Address:    []string{clientHop0.String() + "/32"},
				Peer: chain.PeerConfig{
					PublicKey: keys["tehran"].Public,
					Endpoint:  fmt.Sprintf("127.0.0.1:%d", tehranPort),
					// Must cover the German relay's address, or hop 1's
					// handshake is dropped here and nothing comes up.
					AllowedIPs: []string{"10.10.0.0/24"},
				},
				AWG: chain.AWGConfig{
					Jc: 6, Jmin: 40, Jmax: 70,
					S1: 108, S2: 114, S3: 22, S4: ingressS4,
					H1: "3713137079", H2: "2894847511",
					H3: "171232788", H4: "4230431616",
					I1:                     "<b 0x16030100e1><r 225>",
					ContentPaddingAddition: "0-64",
				},
			},
			{
				Name: "germany",
				// Hop 0 protects these packets only as far as the Tehran relay.
				// From there to Germany they cross the Iranian international
				// gateway bare, so this hop needs its own cover.
				Transit:    chain.TransitCensored,
				PrivateKey: keys["hop1"].Private,
				Address:    []string{clientHop1.String() + "/128"},
				Peer: chain.PeerConfig{
					PublicKey: keys["germany"].Public,
					Endpoint:  fmt.Sprintf("%s:%d", tehranAddr, germanyPort),
					// Must cover the home machine's IPv6 address.
					AllowedIPs: []string{"fd00:20::/64"},
				},
				AWG: chain.AWGConfig{
					// `genprofile light`: no S4, so no data MTU is spent.
					Jc: 5, Jmin: 48, Jmax: 158,
					S1: 68, S2: 73, S3: 16,
					H1: "2082665853", H2: "1120311343",
					H3: "3921956172", H4: "1613128352",
					I1:                     "<b 0x16030100e2><r 226>",
					ContentPaddingAddition: "0-64",
				},
			},
			{
				Name: "home",
				// Germany to your own machine: not a censored link. Left bare
				// on purpose, so the report below shows the contrast.
				Transit:    chain.TransitTrusted,
				PrivateKey: keys["hop2"].Private,
				Address:    []string{clientHop2.String() + "/32", clientHop2b.String() + "/128"},
				DNS:        []string{homeAddr.String()},
				Peer: chain.PeerConfig{
					PublicKey:  keys["home"].Public,
					Endpoint:   fmt.Sprintf("[%s]:%d", germanyV6, homePort),
					AllowedIPs: []string{"10.30.0.0/24", "fd00:30::/64"},
				},
			},
		},
	}
}

func startProxy(ctx context.Context, ch *chain.Chain) (string, error) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return "", fmt.Errorf("listen for the socks5 exit: %w", err)
	}
	go func() {
		<-ctx.Done()
		ln.Close()
	}()
	srv := &socks5.Server{Dialer: ch.Exit()}
	go func() { _ = srv.Serve(ctx, ln) }()
	return ln.Addr().String(), nil
}

// socksClient is an ordinary net/http client pointed at the SOCKS5 exit, with
// no special handling for the chain. Name resolution is left to the proxy,
// which is what "remote DNS" means in a browser's settings.
func socksClient(proxyAddr string) (*http.Client, error) {
	d, err := proxy.SOCKS5("tcp", proxyAddr, nil, proxy.Direct)
	if err != nil {
		return nil, fmt.Errorf("build socks5 dialer: %w", err)
	}
	ctxDialer, ok := d.(proxy.ContextDialer)
	if !ok {
		return nil, fmt.Errorf("socks5 dialer does not support contexts")
	}
	return &http.Client{
		Transport: &http.Transport{DialContext: ctxDialer.DialContext},
		Timeout:   60 * time.Second,
	}, nil
}

func fetch(ctx context.Context, c *http.Client, url string) (string, string, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return "", "", err
	}
	resp, err := c.Do(req)
	if err != nil {
		return "", "", fmt.Errorf("GET %s through the chain: %w", url, err)
	}
	defer resp.Body.Close()

	body, err := io.ReadAll(resp.Body)
	if err != nil {
		return "", "", fmt.Errorf("read %s: %w", url, err)
	}
	return resp.Status, string(body), nil
}

func freePort() (uint16, error) {
	c, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		return 0, fmt.Errorf("reserve a udp port: %w", err)
	}
	defer c.Close()
	return uint16(c.LocalAddr().(*net.UDPAddr).Port), nil
}
