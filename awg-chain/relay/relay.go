// SPDX-License-Identifier: MIT

// Package relay runs the server side of an AmneziaWG hop in process.
//
// It exists so that a whole cascade — client and every relay it traverses — can
// be stood up inside one program, which is what makes an end-to-end test or a
// demonstration possible without three machines in three countries.
//
// A relay above the first is created with NewInTunnel, so its UDP socket lives
// inside the previous relay's tunnel rather than on the host. That is what a
// cascade looks like from the far side, and building the servers the same way
// the client does means the path under test is the real one: if a packet ever
// escaped a layer there would be no host socket for it to arrive on.
package relay

import (
	"crypto/rand"
	"encoding/base64"
	"errors"
	"fmt"
	"net/netip"
	"strings"

	"github.com/amnezia-vpn/amneziawg-go/v3/conn"
	"github.com/amnezia-vpn/amneziawg-go/v3/device"
	"github.com/amnezia-vpn/amneziawg-go/v3/tun/netstack"
	"github.com/nuved/awg-chain/chain"
	"golang.org/x/crypto/curve25519"
)

// Peer is a client this relay accepts.
type Peer struct {
	PublicKey    string
	PresharedKey string
	// AllowedIPs is what this relay accepts from, and routes to, the peer.
	AllowedIPs []string
}

// Config describes one relay.
type Config struct {
	// Name labels the relay in logs and errors.
	Name string

	PrivateKey string
	// ListenPort is the UDP port. On a host relay it is a host port; on an
	// in-tunnel relay it is a port inside the relay below.
	ListenPort uint16
	// Address is the relay's address inside its own tunnel.
	Address []netip.Addr
	// DNS servers advertised to the relay's own network stack.
	DNS []netip.Addr
	// MTU must match the client hop this relay terminates. Derive it with
	// chain.HopOverhead; a mismatch drops only large packets, which looks like
	// an unreliable link rather than a misconfiguration.
	MTU int

	// AWG is the server-side obfuscation block in UAPI form, for example
	// "s1=108\nh1=3713137079\n". It must match the client hop exactly.
	AWG string

	Peers []Peer

	Logger *device.Logger
}

// Node is a running relay.
type Node struct {
	name string
	dev  *device.Device
	net  *netstack.Net
	port uint16
}

// NewHost starts a relay listening on a host UDP socket: the entry point of a
// cascade, and the only server a censor on the client's network can observe.
func NewHost(cfg Config) (*Node, error) {
	return start(cfg, conn.NewDefaultBind())
}

// NewInTunnel starts a relay whose UDP socket lives inside below's tunnel,
// reachable only by a client that has already traversed it.
//
// src must be an address configured on below, of the same family as the clients
// that will reach this relay.
func NewInTunnel(cfg Config, below *Node, src netip.Addr) (*Node, error) {
	if below == nil {
		return nil, errors.New("relay: nil relay below")
	}
	bind, err := chain.NewStackBind(below.net, src)
	if err != nil {
		return nil, fmt.Errorf("relay %q: %w", cfg.Name, err)
	}
	return start(cfg, bind)
}

func start(cfg Config, bind conn.Bind) (*Node, error) {
	if cfg.MTU <= 0 {
		return nil, fmt.Errorf("relay %q: mtu must be set", cfg.Name)
	}
	if len(cfg.Address) == 0 {
		return nil, fmt.Errorf("relay %q: address is required", cfg.Name)
	}

	ipc, err := cfg.ipcString()
	if err != nil {
		return nil, err
	}

	tunDev, tnet, err := netstack.CreateNetTUN(cfg.Address, cfg.DNS, cfg.MTU)
	if err != nil {
		return nil, fmt.Errorf("relay %q: create netstack: %w", cfg.Name, err)
	}

	logger := cfg.Logger
	if logger == nil {
		logger = &device.Logger{Verbosef: func(string, ...any) {}, Errorf: func(string, ...any) {}}
	}

	dev := device.NewDevice(tunDev, bind, logger)
	if err := dev.IpcSet(ipc); err != nil {
		dev.Close()
		return nil, fmt.Errorf("relay %q: configure device: %w", cfg.Name, err)
	}
	if err := dev.Up(); err != nil {
		dev.Close()
		return nil, fmt.Errorf("relay %q: bring device up: %w", cfg.Name, err)
	}

	return &Node{name: cfg.Name, dev: dev, net: tnet, port: cfg.ListenPort}, nil
}

func (c *Config) ipcString() (string, error) {
	priv, err := chain.KeyHex(c.PrivateKey)
	if err != nil {
		return "", fmt.Errorf("relay %q: private_key: %w", c.Name, err)
	}

	var b strings.Builder
	fmt.Fprintf(&b, "private_key=%s\n", priv)
	fmt.Fprintf(&b, "listen_port=%d\n", c.ListenPort)

	if awg := strings.TrimSpace(c.AWG); awg != "" {
		b.WriteString(awg)
		b.WriteByte('\n')
	}

	if len(c.Peers) == 0 {
		return "", fmt.Errorf("relay %q: at least one peer is required", c.Name)
	}
	for _, p := range c.Peers {
		pub, err := chain.KeyHex(p.PublicKey)
		if err != nil {
			return "", fmt.Errorf("relay %q: peer public_key: %w", c.Name, err)
		}
		fmt.Fprintf(&b, "public_key=%s\n", pub)
		if p.PresharedKey != "" {
			psk, err := chain.KeyHex(p.PresharedKey)
			if err != nil {
				return "", fmt.Errorf("relay %q: peer preshared_key: %w", c.Name, err)
			}
			fmt.Fprintf(&b, "preshared_key=%s\n", psk)
		}
		if len(p.AllowedIPs) == 0 {
			return "", fmt.Errorf("relay %q: a peer has no allowed_ips", c.Name)
		}
		for _, ip := range p.AllowedIPs {
			ip = strings.TrimSpace(ip)
			if _, err := netip.ParsePrefix(ip); err != nil {
				return "", fmt.Errorf("relay %q: allowed_ip %q must be a CIDR: %w", c.Name, ip, err)
			}
			fmt.Fprintf(&b, "allowed_ip=%s\n", ip)
		}
	}
	return b.String(), nil
}

// Net returns the relay's userspace network stack. Services bound on it are
// reachable only by a client whose tunnel terminates here.
func (n *Node) Net() *netstack.Net { return n.net }

// Name returns the relay's label.
func (n *Node) Name() string { return n.name }

// Port returns the configured listen port.
func (n *Node) Port() uint16 { return n.port }

// Close shuts the relay down.
func (n *Node) Close() error {
	if n.dev != nil {
		n.dev.Close()
	}
	return nil
}

// Keypair is a WireGuard key pair in base64, the form configuration files use.
type Keypair struct {
	Private string
	Public  string
}

// GenerateKeypair produces a clamped X25519 key pair.
func GenerateKeypair() (Keypair, error) {
	var sk [32]byte
	if _, err := rand.Read(sk[:]); err != nil {
		return Keypair{}, fmt.Errorf("relay: read randomness: %w", err)
	}
	// Curve25519 clamping, as WireGuard specifies.
	sk[0] &= 248
	sk[31] = (sk[31] & 127) | 64

	pk, err := curve25519.X25519(sk[:], curve25519.Basepoint)
	if err != nil {
		return Keypair{}, fmt.Errorf("relay: derive public key: %w", err)
	}
	return Keypair{
		Private: base64.StdEncoding.EncodeToString(sk[:]),
		Public:  base64.StdEncoding.EncodeToString(pk),
	}, nil
}
