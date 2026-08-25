// SPDX-License-Identifier: MIT

package chain

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/amnezia-vpn/amneziawg-go/v3/conn"
	"github.com/amnezia-vpn/amneziawg-go/v3/device"
	"github.com/amnezia-vpn/amneziawg-go/v3/tun"
	"github.com/amnezia-vpn/amneziawg-go/v3/tun/netstack"
)

// DefaultHandshakeTimeout bounds how long Dial waits for one hop to complete a
// handshake before giving up on the whole chain.
const DefaultHandshakeTimeout = 45 * time.Second

// Options tunes chain construction.
type Options struct {
	// Logger receives device logs. Defaults to a silent logger.
	Logger *device.Logger
	// HandshakeTimeout bounds the wait for each hop. Zero uses
	// DefaultHandshakeTimeout.
	HandshakeTimeout time.Duration
	// FwMark is applied to hop 0's host socket. Needed only for a TUN exit that
	// carries a default route, so that the outermost packets can be excluded
	// from it by an ip rule instead of looping back into the tunnel.
	FwMark uint32
	// Resolver resolves hop 0's endpoint on the host network. Defaults to
	// net.DefaultResolver.
	Resolver *net.Resolver

	// WrapBind, if set, is called with each hop's transport before the device
	// is built, and may return a replacement.
	//
	// It exists so that what a hop actually puts on the wire can be inspected.
	// That is not a curiosity: every hop's packets travel unwrapped across the
	// segment between the relay below it and its own server, so "what would a
	// censor watching that segment see?" is a question with a concrete,
	// byte-level answer. See docs/THREAT-MODEL.md.
	WrapBind func(hop string, b conn.Bind) conn.Bind
}

// Hop is one live link of a running chain.
type Hop struct {
	Name string
	// Addrs are the hop's addresses inside its own tunnel.
	Addrs []netip.Addr
	// MTU is what this hop can carry.
	MTU int
	// Endpoint is the resolved peer address this hop talks to. For hop 0 it is
	// on the host network; for later hops it is reached through the hop below.
	Endpoint netip.AddrPort

	// Net is the hop's userspace network stack. It is nil only for a final hop
	// attached to a real TUN device.
	Net    *netstack.Net
	Device *device.Device

	tunDev tun.Device
}

// Handshaked reports whether this hop has completed a handshake with its peer.
// A hop that stops reporting one has lost its tunnel, and every hop above it is
// carrying traffic into a black hole.
func (h *Hop) Handshaked() (bool, error) { return hasHandshaked(h.Device) }

// Chain is a running cascade of AmneziaWG tunnels.
type Chain struct {
	cfg  *Config
	hops []*Hop
	plan *MTUPlan
	log  *device.Logger

	closeOnce sync.Once
	closeErr  error
}

// Dial brings up every hop in order and returns once the whole chain has
// handshaked.
//
// Hops are built strictly bottom-up and each one must handshake before the next
// is created, because the next hop's endpoint can only be resolved and reached
// through the tunnel below it. If any hop fails, every hop already built is
// torn down before returning: a half-built chain would be a chain whose outer
// layers are missing, which is exactly the leak this design exists to prevent.
func Dial(ctx context.Context, cfg *Config, opts Options) (c *Chain, err error) {
	if cfg == nil {
		return nil, errors.New("chain: nil config")
	}
	cfg.applyDefaults()
	if err := cfg.Validate(); err != nil {
		return nil, err
	}

	log := opts.Logger
	if log == nil {
		log = &device.Logger{Verbosef: func(string, ...any) {}, Errorf: func(string, ...any) {}}
	}
	timeout := opts.HandshakeTimeout
	if timeout == 0 {
		timeout = DefaultHandshakeTimeout
	}

	c = &Chain{cfg: cfg, log: log, plan: &MTUPlan{PathMTU: cfg.PathMTU}}
	defer func() {
		if err != nil {
			c.Close()
			c = nil
		}
	}()

	outerMTU := cfg.PathMTU

	for i := range cfg.Hops {
		hc := &cfg.Hops[i]
		isLast := i == len(cfg.Hops)-1

		endpoint, err := c.resolveEndpoint(ctx, i, hc, opts.Resolver)
		if err != nil {
			return nil, err
		}

		overhead := HopOverhead(endpoint.Addr().Is6(), hc.AWG.S4)
		mtu := outerMTU - overhead
		if mtu <= 0 {
			return nil, fmt.Errorf(
				"chain: hop %q has no MTU left: %d bytes outer minus %d bytes overhead",
				hc.Name, outerMTU, overhead)
		}

		hop, err := c.buildHop(hc, endpoint, mtu, isLast, opts.WrapBind)
		if err != nil {
			return nil, err
		}
		c.hops = append(c.hops, hop)

		c.plan.Hops = append(c.plan.Hops, HopMTU{
			Name:       hc.Name,
			Outer:      outerMTU,
			Overhead:   overhead,
			MTU:        mtu,
			EndpointV6: endpoint.Addr().Is6(),
			S4:         hc.AWG.S4,
		})
		outerMTU = mtu

		if i == 0 && opts.FwMark != 0 {
			if err := hop.Device.BindSetMark(opts.FwMark); err != nil {
				return nil, fmt.Errorf("chain: hop %q: set fwmark: %w", hc.Name, err)
			}
		}

		if err := waitHandshake(ctx, hop.Device, timeout); err != nil {
			return nil, fmt.Errorf(
				"chain: hop %q (%s) did not handshake: %w. "+
					"Check that the server accepts this hop's public key, that its "+
					"obfuscation profile matches, and that the hop below carries %s "+
					"in its allowed_ips",
				hc.Name, endpoint, err, endpoint.Addr())
		}
		log.Verbosef("chain: hop %d %q up, endpoint %s, mtu %d", i, hc.Name, endpoint, mtu)
	}

	c.plan.ExitMTU = outerMTU
	return c, nil
}

// buildHop creates one hop's TUN, Bind and Device and brings it up.
func (c *Chain) buildHop(hc *HopConfig, endpoint netip.AddrPort, mtu int, isLast bool, wrapBind func(string, conn.Bind) conn.Bind) (*Hop, error) {
	addrs, err := hc.addresses()
	if err != nil {
		return nil, fmt.Errorf("chain: hop %q: %w", hc.Name, err)
	}
	dns, err := hc.dnsServers()
	if err != nil {
		return nil, fmt.Errorf("chain: hop %q: %w", hc.Name, err)
	}

	hop := &Hop{Name: hc.Name, Addrs: addrs, MTU: mtu, Endpoint: endpoint}

	// Only a final hop may be attached to a real interface. Every intermediate
	// hop must expose a userspace stack, because that stack is the sole
	// transport for the hop above it.
	if isLast && c.cfg.Exit.Mode == ExitTUN {
		hop.tunDev, err = tun.CreateTUN(c.cfg.Exit.Name, mtu)
		if err != nil {
			return nil, fmt.Errorf("chain: hop %q: create tun %q: %w", hc.Name, c.cfg.Exit.Name, err)
		}
	} else {
		hop.tunDev, hop.Net, err = netstack.CreateNetTUN(addrs, dns, mtu)
		if err != nil {
			return nil, fmt.Errorf("chain: hop %q: create netstack: %w", hc.Name, err)
		}
	}

	bind, err := c.bindFor(hc, endpoint)
	if err != nil {
		hop.tunDev.Close()
		return nil, err
	}
	if wrapBind != nil {
		if wrapped := wrapBind(hc.Name, bind); wrapped != nil {
			bind = wrapped
		}
	}

	hop.Device = device.NewDevice(hop.tunDev, bind, c.log)

	ipc, err := hc.ipcString(endpoint, hc.ListenPort)
	if err != nil {
		hop.Device.Close()
		return nil, err
	}
	if err := hop.Device.IpcSet(ipc); err != nil {
		hop.Device.Close()
		return nil, fmt.Errorf("chain: hop %q: configure device: %w", hc.Name, err)
	}
	if err := hop.Device.Up(); err != nil {
		hop.Device.Close()
		return nil, fmt.Errorf("chain: hop %q: bring device up: %w", hc.Name, err)
	}
	return hop, nil
}

// bindFor returns the transport for a hop: a host socket for the first hop, and
// the previous hop's tunnel for every hop after it.
func (c *Chain) bindFor(hc *HopConfig, endpoint netip.AddrPort) (conn.Bind, error) {
	if len(c.hops) == 0 {
		return conn.NewDefaultBind(), nil
	}
	below := c.hops[len(c.hops)-1]
	if below.Net == nil {
		return nil, fmt.Errorf(
			"chain: hop %q sits above hop %q, which is attached to a real TUN device "+
				"and has no userspace stack to carry it; only the last hop may use a TUN exit",
			hc.Name, below.Name)
	}
	src, ok := pickSource(below.Addrs, endpoint.Addr())
	if !ok {
		return nil, fmt.Errorf(
			"chain: hop %q must reach %s through hop %q, but hop %q has no IPv%d address; "+
				"add one to its `address:` list",
			hc.Name, endpoint.Addr(), below.Name, below.Name, ipVersion(endpoint.Addr()))
	}
	return NewStackBind(below.Net, src)
}

// resolveEndpoint turns a hop's configured endpoint into an address.
//
// Hop 0 resolves on the host. Every later hop resolves through the tunnel below
// it, so the name of the next server never reaches a local resolver: on a
// censored network a plaintext DNS query for the German relay is as good a
// disclosure as connecting to it.
func (c *Chain) resolveEndpoint(ctx context.Context, i int, hc *HopConfig, res *net.Resolver) (netip.AddrPort, error) {
	host, port, err := splitEndpoint(hc.Peer.Endpoint)
	if err != nil {
		return netip.AddrPort{}, fmt.Errorf("chain: hop %q: peer.endpoint: %w", hc.Name, err)
	}

	if a, err := netip.ParseAddr(host); err == nil {
		return netip.AddrPortFrom(a.Unmap(), port), nil
	}

	if i == 0 {
		if res == nil {
			res = net.DefaultResolver
		}
		ips, err := res.LookupNetIP(ctx, "ip", host)
		if err != nil {
			return netip.AddrPort{}, fmt.Errorf("chain: hop %q: resolve %q: %w", hc.Name, host, err)
		}
		if len(ips) == 0 {
			return netip.AddrPort{}, fmt.Errorf("chain: hop %q: %q resolved to no addresses", hc.Name, host)
		}
		return netip.AddrPortFrom(ips[0].Unmap(), port), nil
	}

	below := c.hops[i-1]
	if below.Net == nil {
		return netip.AddrPort{}, fmt.Errorf(
			"chain: hop %q: cannot resolve %q through hop %q, which has no userspace stack",
			hc.Name, host, below.Name)
	}
	if len(c.cfg.Hops[i-1].DNS) == 0 {
		return netip.AddrPort{}, fmt.Errorf(
			"chain: hop %q: peer.endpoint %q is a hostname, but hop %q below it has no "+
				"`dns:` server configured to resolve it inside the tunnel. Either give hop %q "+
				"a DNS server or write hop %q's endpoint as a literal IP — resolving it on "+
				"the host would leak the name to the local network",
			hc.Name, host, below.Name, below.Name, hc.Name)
	}

	addrs, err := below.Net.LookupContextHost(ctx, host)
	if err != nil {
		return netip.AddrPort{}, fmt.Errorf(
			"chain: hop %q: resolve %q through hop %q: %w", hc.Name, host, below.Name, err)
	}
	for _, s := range addrs {
		if a, err := netip.ParseAddr(s); err == nil {
			return netip.AddrPortFrom(a.Unmap(), port), nil
		}
	}
	return netip.AddrPort{}, fmt.Errorf(
		"chain: hop %q: %q resolved to no usable address through hop %q", hc.Name, host, below.Name)
}

// Exit returns the userspace network stack at the far end of the chain, through
// which application traffic is dialled. It is nil when the chain terminates in
// a real TUN device.
func (c *Chain) Exit() *netstack.Net {
	if len(c.hops) == 0 {
		return nil
	}
	return c.hops[len(c.hops)-1].Net
}

// Hops returns the live hops, ordered from the client outwards.
func (c *Chain) Hops() []*Hop { return c.hops }

// MTUPlan returns the MTU budget the chain actually resolved to, which can
// differ from a static preview when an endpoint resolves to IPv6.
func (c *Chain) MTUPlan() *MTUPlan { return c.plan }

// Close tears the chain down from the outside in, so that no hop is ever
// carrying traffic for a hop that has already gone away.
func (c *Chain) Close() error {
	c.closeOnce.Do(func() {
		var errs []error
		for i := len(c.hops) - 1; i >= 0; i-- {
			h := c.hops[i]
			if h.Device != nil {
				h.Device.Close()
			}
		}
		c.closeErr = errors.Join(errs...)
	})
	return c.closeErr
}

// waitHandshake blocks until the device reports a completed handshake with any
// peer, or the timeout expires.
//
// There is no event for this in the device API, so we poll the same UAPI field
// `wg show` reads. The interval is short enough that chain setup is not
// noticeably delayed and long enough that polling costs nothing.
func waitHandshake(ctx context.Context, dev *device.Device, timeout time.Duration) error {
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	ticker := time.NewTicker(200 * time.Millisecond)
	defer ticker.Stop()

	for {
		ok, err := hasHandshaked(dev)
		if err != nil {
			return err
		}
		if ok {
			return nil
		}
		select {
		case <-ctx.Done():
			return fmt.Errorf("no handshake within %s", timeout)
		case <-ticker.C:
		}
	}
}

func hasHandshaked(dev *device.Device) (bool, error) {
	state, err := dev.IpcGet()
	if err != nil {
		return false, fmt.Errorf("read device state: %w", err)
	}
	for _, line := range strings.Split(state, "\n") {
		v, ok := strings.CutPrefix(line, "last_handshake_time_sec=")
		if !ok {
			continue
		}
		if secs, err := strconv.ParseInt(strings.TrimSpace(v), 10, 64); err == nil && secs > 0 {
			return true, nil
		}
	}
	return false, nil
}
