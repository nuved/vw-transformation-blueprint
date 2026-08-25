// SPDX-License-Identifier: MIT

package chain

import (
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"net/netip"
	"strings"

	"github.com/goccy/go-yaml"
)

// Config describes a cascade of AmneziaWG hops, ordered from the hop nearest
// the client outwards. Hops[0] is the only one that touches a host socket;
// every later hop rides inside the tunnel of the hop before it.
type Config struct {
	// PathMTU is the MTU of the path between the client and Hops[0]'s endpoint.
	// 1500 is the Ethernet default; lower it for PPPoE (1492) or a mobile
	// network that is known to clamp. Every hop's MTU is derived from it.
	PathMTU int `yaml:"path_mtu,omitempty"`

	// Exit describes how the far end of the chain is handed to applications.
	Exit ExitConfig `yaml:"exit"`

	Hops []HopConfig `yaml:"hops"`
}

// ExitMode selects how traffic enters the chain.
type ExitMode string

const (
	// ExitSOCKS5 publishes a SOCKS5 proxy on the host. Nothing needs root and
	// no host routing changes, so a failure of the chain cannot leave traffic
	// leaking onto the bare network — applications simply cannot connect.
	ExitSOCKS5 ExitMode = "socks5"
	// ExitTUN attaches the far end of the chain to a real kernel TUN device.
	// This captures the whole system but requires root and correct routing.
	ExitTUN ExitMode = "tun"
)

// ExitConfig configures the far end of the chain.
type ExitConfig struct {
	Mode ExitMode `yaml:"mode"`
	// Listen is the host address of the SOCKS5 listener (mode: socks5).
	// Bind it to loopback unless you intend to share the chain.
	Listen string `yaml:"listen,omitempty"`
	// Name is the TUN interface to create (mode: tun).
	Name string `yaml:"name,omitempty"`
}

// HopConfig is one AmneziaWG link in the cascade.
type HopConfig struct {
	// Name labels the hop in logs and errors, e.g. "iran-relay".
	Name string `yaml:"name"`

	PrivateKey string `yaml:"private_key"`
	// Address is this hop's address inside its own tunnel, in CIDR form.
	// Include an IPv6 address on any hop whose *next* hop has an IPv6 endpoint.
	Address []string `yaml:"address"`
	// DNS servers reachable inside this hop's tunnel. The last hop's DNS serves
	// application lookups; an intermediate hop's DNS resolves the next hop's
	// endpoint hostname, so that name never leaks to a local resolver.
	DNS []string `yaml:"dns,omitempty"`
	// ListenPort is the source port for this hop. On Hops[0] it is a host UDP
	// port; on later hops it is a port inside the previous hop's tunnel.
	// Zero picks an ephemeral port, which is usually what you want.
	ListenPort uint16 `yaml:"listen_port,omitempty"`

	// Transit describes the network this hop's packets cross *in the open*:
	// the segment from the relay below it — or from the client, for hop 0 — to
	// this hop's own server.
	//
	// This is the field that is easy to get wrong, and getting it wrong is
	// expensive. A hop's packets are protected by the hop below only until that
	// relay decrypts them; from there to this hop's server they are on the wire
	// in their own right, with nothing but this hop's own profile around them.
	// For a chain leaving Iran that segment is the international link, which is
	// the most heavily filtered part of the whole path.
	//
	// Defaults to TransitCensored, because assuming otherwise is the mistake.
	Transit Transit `yaml:"transit,omitempty"`

	Peer PeerConfig `yaml:"peer"`
	AWG  AWGConfig  `yaml:"awg,omitempty"`
}

// Transit classifies the segment a hop's packets cross unwrapped.
type Transit string

const (
	// TransitCensored means the segment is watched by a censor. The hop needs
	// its own obfuscation; nothing below it will help there.
	TransitCensored Transit = "censored"
	// TransitWrapped means a separate server-to-server tunnel carries this
	// segment end to end, so the hop's packets never appear on it unwrapped.
	// Only claim this if such a tunnel actually exists between the two relays.
	TransitWrapped Transit = "wrapped"
	// TransitTrusted means the segment is not adversarial — typically the last
	// leg, from a relay abroad to your own machine.
	TransitTrusted Transit = "trusted"
)

// PeerConfig is the server this hop connects to.
type PeerConfig struct {
	PublicKey    string `yaml:"public_key"`
	PresharedKey string `yaml:"preshared_key,omitempty"`
	// Endpoint is host:port. On Hops[0] it is resolved and reached on the host
	// network. On later hops it is resolved and reached *inside the previous
	// hop's tunnel* — for the usual topology this is still the next server's
	// public address, which the previous server forwards to.
	Endpoint string `yaml:"endpoint"`
	// AllowedIPs is what this hop will carry. It must cover the endpoint of the
	// hop above it, or that hop's handshake is dropped before it leaves.
	AllowedIPs []string `yaml:"allowed_ips"`
	// PersistentKeepalive in seconds, as a single value or an "a-b" range.
	// Unset defaults to DefaultPersistentKeepalive; "(off)" disables it.
	//
	// A range is re-drawn on every reset by the device, so keepalives stop
	// arriving on a metronome — a fixed 25-second beat is a flow fingerprint
	// that no amount of per-packet byte randomisation hides.
	PersistentKeepalive string `yaml:"persistent_keepalive,omitempty"`
}

// AWGConfig is the AmneziaWG obfuscation and timing profile for one hop.
//
// Each hop carries its own profile. That matters: the hop facing Iranian DPI
// needs aggressive cover, while inner hops are already inside an encrypted
// tunnel and pay only overhead for it. See docs/IMPROVEMENTS.md.
type AWGConfig struct {
	Jc   int `yaml:"jc,omitempty"`
	Jmin int `yaml:"jmin,omitempty"`
	Jmax int `yaml:"jmax,omitempty"`

	S1 int `yaml:"s1,omitempty"`
	S2 int `yaml:"s2,omitempty"`
	S3 int `yaml:"s3,omitempty"`
	S4 int `yaml:"s4,omitempty"`

	H1 string `yaml:"h1,omitempty"`
	H2 string `yaml:"h2,omitempty"`
	H3 string `yaml:"h3,omitempty"`
	H4 string `yaml:"h4,omitempty"`

	I1 string `yaml:"i1,omitempty"`
	I2 string `yaml:"i2,omitempty"`
	I3 string `yaml:"i3,omitempty"`
	I4 string `yaml:"i4,omitempty"`
	I5 string `yaml:"i5,omitempty"`

	// HeaderProtectionKey is a base64 or hex key enabling AWG 3 header
	// protection. Requires S1-S4 of at least 12.
	HeaderProtectionKey string `yaml:"header_protection_key,omitempty"`
	// ContentPaddingAddition is a range ("0-64") of extra bytes added to each
	// transport packet, breaking the length correlation between what goes into
	// the tunnel and what comes out.
	ContentPaddingAddition string `yaml:"content_padding_addition,omitempty"`

	RekeyAfterTime       string `yaml:"rekey_after_time,omitempty"`
	RekeyTimeout         string `yaml:"rekey_timeout,omitempty"`
	RejectAfterTime      string `yaml:"reject_after_time,omitempty"`
	KeepaliveTimeout     string `yaml:"keepalive_timeout,omitempty"`
	MaxHandshakeAttempts string `yaml:"max_handshake_attempts,omitempty"`

	RandomTrailers *bool `yaml:"random_trailers,omitempty"`
	DisableCookies *bool `yaml:"disable_cookies,omitempty"`
}

// ParseConfig reads a YAML chain configuration and validates it.
func ParseConfig(data []byte) (*Config, error) {
	var cfg Config
	if err := yaml.Unmarshal(data, &cfg); err != nil {
		return nil, fmt.Errorf("chain: parse config: %w", err)
	}
	cfg.applyDefaults()
	if err := cfg.Validate(); err != nil {
		return nil, err
	}
	return &cfg, nil
}

// DefaultPersistentKeepalive is applied to every hop that does not set one.
//
// A cascade needs it on all hops, not just the ones behind household NAT. Hop 0
// keeps a NAT mapping open the way any WireGuard client does; every hop above
// it depends on a UDP mapping inside the hop below, which the relay will drop
// just as readily if it goes quiet. It is also what makes a hop handshake as
// soon as it comes up rather than waiting for the first packet, so the chain
// reports failure at startup instead of on the user's first request.
const DefaultPersistentKeepalive = "20-30"

func (c *Config) applyDefaults() {
	if c.PathMTU == 0 {
		c.PathMTU = 1500
	}
	for i := range c.Hops {
		if c.Hops[i].Peer.PersistentKeepalive == "" {
			c.Hops[i].Peer.PersistentKeepalive = DefaultPersistentKeepalive
		}
		if c.Hops[i].Transit == "" {
			c.Hops[i].Transit = TransitCensored
		}
	}
	if c.Exit.Mode == "" {
		c.Exit.Mode = ExitSOCKS5
	}
	if c.Exit.Mode == ExitSOCKS5 && c.Exit.Listen == "" {
		c.Exit.Listen = "127.0.0.1:1080"
	}
}

// Validate checks the chain for the mistakes that make a cascade fail silently
// or, worse, fail open. Every error names the hop it came from.
func (c *Config) Validate() error {
	if len(c.Hops) == 0 {
		return errors.New("chain: config has no hops")
	}
	if c.PathMTU < 576 {
		return fmt.Errorf("chain: path_mtu %d is below the IPv4 minimum of 576", c.PathMTU)
	}

	switch c.Exit.Mode {
	case ExitSOCKS5:
		if _, err := netip.ParseAddrPort(c.Exit.Listen); err != nil {
			return fmt.Errorf("chain: exit.listen %q must be ip:port: %w", c.Exit.Listen, err)
		}
	case ExitTUN:
		if c.Exit.Name == "" {
			return errors.New("chain: exit.name is required when exit.mode is tun")
		}
	default:
		return fmt.Errorf("chain: unknown exit.mode %q (want socks5 or tun)", c.Exit.Mode)
	}

	seenNames := make(map[string]int, len(c.Hops))
	for i := range c.Hops {
		h := &c.Hops[i]
		if h.Name == "" {
			h.Name = fmt.Sprintf("hop%d", i)
		}
		if prev, dup := seenNames[h.Name]; dup {
			return fmt.Errorf("chain: hops %d and %d share the name %q", prev, i, h.Name)
		}
		seenNames[h.Name] = i

		if err := h.validate(); err != nil {
			return fmt.Errorf("chain: hop %q: %w", h.Name, err)
		}
	}

	return c.validateLinks()
}

func (h *HopConfig) validate() error {
	if _, err := KeyHex(h.PrivateKey); err != nil {
		return fmt.Errorf("private_key: %w", err)
	}
	if _, err := KeyHex(h.Peer.PublicKey); err != nil {
		return fmt.Errorf("peer.public_key: %w", err)
	}
	if h.Peer.PresharedKey != "" {
		if _, err := KeyHex(h.Peer.PresharedKey); err != nil {
			return fmt.Errorf("peer.preshared_key: %w", err)
		}
	}
	if len(h.Address) == 0 {
		return errors.New("address is required (this hop's address inside its own tunnel)")
	}
	if _, err := h.addresses(); err != nil {
		return err
	}
	if _, err := h.dnsServers(); err != nil {
		return err
	}
	if h.Peer.Endpoint == "" {
		return errors.New("peer.endpoint is required")
	}
	if _, _, err := splitEndpoint(h.Peer.Endpoint); err != nil {
		return fmt.Errorf("peer.endpoint: %w", err)
	}
	if _, _, err := parseUintRange(h.Peer.PersistentKeepalive); err != nil {
		return fmt.Errorf("peer.persistent_keepalive: %w", err)
	}
	switch h.Transit {
	case TransitCensored, TransitWrapped, TransitTrusted:
	default:
		return fmt.Errorf("transit: %q is not one of censored, wrapped or trusted", h.Transit)
	}
	if len(h.Peer.AllowedIPs) == 0 {
		return errors.New("peer.allowed_ips is required")
	}
	if _, err := h.allowedIPs(); err != nil {
		return err
	}
	return h.AWG.validate()
}

func (a *AWGConfig) validate() error {
	if a.Jmin > a.Jmax && a.Jmax != 0 {
		return fmt.Errorf("awg: jmin (%d) exceeds jmax (%d)", a.Jmin, a.Jmax)
	}
	if a.Jc > 0 && a.Jmax == 0 {
		return errors.New("awg: jc is set but jmax is 0, so every junk packet would be empty")
	}
	if a.HeaderProtectionKey != "" {
		if _, err := KeyHex(a.HeaderProtectionKey); err != nil {
			return fmt.Errorf("awg.header_protection_key: %w", err)
		}
		// Header protection uses S1-S4 crypto padding as its nonce, so each
		// padding must be wide enough to supply one.
		for _, s := range []struct {
			name string
			val  int
		}{{"s1", a.S1}, {"s2", a.S2}, {"s3", a.S3}, {"s4", a.S4}} {
			if s.val < 12 {
				return fmt.Errorf(
					"awg: header_protection_key requires %s to be at least 12, got %d",
					s.name, s.val)
			}
		}
	}
	for _, r := range []struct {
		name string
		val  string
	}{
		{"h1", a.H1}, {"h2", a.H2}, {"h3", a.H3}, {"h4", a.H4},
		{"content_padding_addition", a.ContentPaddingAddition},
		{"rekey_after_time", a.RekeyAfterTime}, {"rekey_timeout", a.RekeyTimeout},
		{"reject_after_time", a.RejectAfterTime}, {"keepalive_timeout", a.KeepaliveTimeout},
		{"max_handshake_attempts", a.MaxHandshakeAttempts},
	} {
		if r.val == "" {
			continue
		}
		if _, _, err := parseUintRange(r.val); err != nil {
			return fmt.Errorf("awg.%s: %w", r.name, err)
		}
	}
	return nil
}

// validateLinks checks the properties that only exist between adjacent hops.
// These are the failures that a single-hop config can never have and that a
// cascade fails on silently: a hop whose handshake is dropped by the layer
// below, or a hop with no address of the right family to reach the next one.
func (c *Config) validateLinks() error {
	for i := 1; i < len(c.Hops); i++ {
		below, above := &c.Hops[i-1], &c.Hops[i]

		host, _, err := splitEndpoint(above.Peer.Endpoint)
		if err != nil {
			return fmt.Errorf("chain: hop %q: peer.endpoint: %w", above.Name, err)
		}

		endpointIP, isLiteral := netip.ParseAddr(host)
		if isLiteral != nil {
			// A hostname: we cannot check families or routing until it resolves
			// inside the tunnel below. resolveEndpoint re-checks at startup.
			continue
		}
		endpointIP = endpointIP.Unmap()

		// The hop below must have an address of the endpoint's family, because
		// that address becomes the source of this hop's in-tunnel socket.
		belowAddrs, err := below.addresses()
		if err != nil {
			return err
		}
		if _, ok := pickSource(belowAddrs, endpointIP); !ok {
			return fmt.Errorf(
				"chain: hop %q reaches %s over hop %q, but hop %q has no IPv%d address "+
					"(add one to its `address:` list)",
				above.Name, endpointIP, below.Name, below.Name, ipVersion(endpointIP))
		}

		// The hop below must be willing to carry traffic to that endpoint, or
		// it drops this hop's handshake before it ever reaches the wire.
		belowAllowed, err := below.allowedIPs()
		if err != nil {
			return err
		}
		if !coveredBy(belowAllowed, endpointIP) {
			return fmt.Errorf(
				"chain: hop %q reaches %s over hop %q, but hop %q's peer.allowed_ips %v "+
					"does not cover %s — hop %q's handshake would be dropped inside hop %q "+
					"and the chain would never come up",
				above.Name, endpointIP, below.Name, below.Name,
				below.Peer.AllowedIPs, endpointIP, above.Name, below.Name)
		}
	}
	return nil
}

// addresses returns the hop's in-tunnel addresses.
func (h *HopConfig) addresses() ([]netip.Addr, error) {
	addrs := make([]netip.Addr, 0, len(h.Address))
	for _, s := range h.Address {
		s = strings.TrimSpace(s)
		if p, err := netip.ParsePrefix(s); err == nil {
			addrs = append(addrs, p.Addr().Unmap())
			continue
		}
		a, err := netip.ParseAddr(s)
		if err != nil {
			return nil, fmt.Errorf("address %q must be an IP or CIDR: %w", s, err)
		}
		addrs = append(addrs, a.Unmap())
	}
	return addrs, nil
}

func (h *HopConfig) dnsServers() ([]netip.Addr, error) {
	out := make([]netip.Addr, 0, len(h.DNS))
	for _, s := range h.DNS {
		a, err := netip.ParseAddr(strings.TrimSpace(s))
		if err != nil {
			return nil, fmt.Errorf("dns %q must be an IP address: %w", s, err)
		}
		out = append(out, a.Unmap())
	}
	return out, nil
}

func (h *HopConfig) allowedIPs() ([]netip.Prefix, error) {
	out := make([]netip.Prefix, 0, len(h.Peer.AllowedIPs))
	for _, s := range h.Peer.AllowedIPs {
		p, err := netip.ParsePrefix(strings.TrimSpace(s))
		if err != nil {
			return nil, fmt.Errorf("peer.allowed_ips %q must be a CIDR: %w", s, err)
		}
		out = append(out, netip.PrefixFrom(p.Addr().Unmap(), p.Bits()))
	}
	return out, nil
}

// pickSource selects the hop address that can source traffic to dst.
func pickSource(addrs []netip.Addr, dst netip.Addr) (netip.Addr, bool) {
	for _, a := range addrs {
		if a.Is4() == dst.Is4() {
			return a, true
		}
	}
	return netip.Addr{}, false
}

func coveredBy(prefixes []netip.Prefix, addr netip.Addr) bool {
	for _, p := range prefixes {
		if p.Contains(addr) {
			return true
		}
	}
	return false
}

// splitEndpoint splits host:port, tolerating bracketed IPv6 literals.
func splitEndpoint(s string) (host string, port uint16, err error) {
	if ap, e := netip.ParseAddrPort(s); e == nil {
		return ap.Addr().Unmap().String(), ap.Port(), nil
	}
	i := strings.LastIndexByte(s, ':')
	if i < 0 {
		return "", 0, fmt.Errorf("%q has no port (want host:port)", s)
	}
	host, portStr := s[:i], s[i+1:]
	host = strings.TrimSuffix(strings.TrimPrefix(host, "["), "]")
	if host == "" {
		return "", 0, fmt.Errorf("%q has no host", s)
	}
	var p uint32
	if _, e := fmt.Sscanf(portStr, "%d", &p); e != nil || p == 0 || p > 65535 {
		return "", 0, fmt.Errorf("%q has an invalid port %q", s, portStr)
	}
	return host, uint16(p), nil
}

// KeyHex accepts a WireGuard key as base64 (the wg-quick form) or hex (the UAPI
// form) and returns it as hex, which is what IpcSet wants.
func KeyHex(s string) (string, error) {
	s = strings.TrimSpace(s)
	if s == "" {
		return "", errors.New("key is empty")
	}
	if len(s) == 64 {
		if b, err := hex.DecodeString(s); err == nil && len(b) == 32 {
			return hex.EncodeToString(b), nil
		}
	}
	b, err := base64.StdEncoding.DecodeString(s)
	if err != nil {
		return "", fmt.Errorf("not valid base64 or hex: %w", err)
	}
	if len(b) != 32 {
		return "", fmt.Errorf("decodes to %d bytes, want 32", len(b))
	}
	return hex.EncodeToString(b), nil
}

// parseUintRange parses AmneziaWG's "a", "a-b" and "(off)" range syntax and
// reports the widest value it can produce, which is what MTU planning needs.
func parseUintRange(s string) (lo, hi uint32, err error) {
	s = strings.TrimSpace(s)
	if s == "" || s == "(off)" {
		return 0, 0, nil
	}
	if i := strings.IndexByte(s, '-'); i > 0 {
		if _, err = fmt.Sscanf(s[:i], "%d", &lo); err != nil {
			return 0, 0, fmt.Errorf("range %q has an invalid lower bound", s)
		}
		if _, err = fmt.Sscanf(s[i+1:], "%d", &hi); err != nil {
			return 0, 0, fmt.Errorf("range %q has an invalid upper bound", s)
		}
		if lo > hi {
			return 0, 0, fmt.Errorf("range %q is inverted", s)
		}
		return lo, hi, nil
	}
	if _, err = fmt.Sscanf(s, "%d", &lo); err != nil {
		return 0, 0, fmt.Errorf("%q is not a number or a-b range", s)
	}
	return lo, lo, nil
}
