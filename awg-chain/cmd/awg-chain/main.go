// SPDX-License-Identifier: MIT

// Command awg-chain runs a cascade of AmneziaWG tunnels and publishes the far
// end as a SOCKS5 proxy or a TUN device.
package main

import (
	"context"
	"crypto/rand"
	"encoding/base64"
	"fmt"
	"log"
	"net"
	"os"
	"os/signal"
	"strings"
	"syscall"

	"github.com/amnezia-vpn/amneziawg-go/v3/device"
	"github.com/nuved/awg-chain/chain"
	"github.com/nuved/awg-chain/socks5"
	"golang.org/x/crypto/curve25519"
)

const usage = `awg-chain — cascaded AmneziaWG tunnels

Usage:
  awg-chain run   <config.yaml>   bring the chain up and serve the exit
  awg-chain check <config.yaml>   validate the config and print the MTU budget
  awg-chain genkey                print a new private key
  awg-chain pubkey                read a private key on stdin, print its public key
  awg-chain genprofile [full|light|minimal]
                                  print a fresh obfuscation profile.
                                  full    every countermeasure; costs >=12 B of MTU
                                  light   everything that costs no MTU
                                  minimal headers only; only for a wrapped segment

Set LOG_LEVEL=debug for per-packet device logging.
`

func main() {
	if len(os.Args) < 2 {
		fmt.Fprint(os.Stderr, usage)
		os.Exit(2)
	}

	var err error
	switch os.Args[1] {
	case "run":
		err = run(os.Args[2:])
	case "check":
		err = check(os.Args[2:])
	case "genkey":
		err = genkey()
	case "pubkey":
		err = pubkey()
	case "genprofile":
		err = genprofile(os.Args[2:])
	case "-h", "--help", "help":
		fmt.Print(usage)
		return
	default:
		fmt.Fprintf(os.Stderr, "awg-chain: unknown command %q\n\n%s", os.Args[1], usage)
		os.Exit(2)
	}

	if err != nil {
		fmt.Fprintf(os.Stderr, "awg-chain: %v\n", err)
		os.Exit(1)
	}
}

func loadConfig(args []string) (*chain.Config, error) {
	if len(args) != 1 {
		return nil, fmt.Errorf("expected exactly one config file")
	}
	data, err := os.ReadFile(args[0])
	if err != nil {
		return nil, err
	}
	return chain.ParseConfig(data)
}

// check validates a config and prints the MTU budget without touching the
// network, so a chain can be reviewed before it is pointed at real servers.
func check(args []string) error {
	cfg, err := loadConfig(args)
	if err != nil {
		return err
	}

	plan, err := chain.PlanMTU(cfg, nil)
	if err != nil {
		return err
	}
	fmt.Print(plan)

	for _, w := range cfg.Warnings() {
		fmt.Printf("warning: %s\n", w)
	}

	fmt.Printf("\n%d hops, exit mode %s. Configuration is valid.\n", len(cfg.Hops), cfg.Exit.Mode)
	fmt.Println("Note: hops whose endpoint is a hostname are planned as IPv4; an endpoint")
	fmt.Println("that resolves to IPv6 costs 20 more bytes per packet on that hop.")
	return nil
}

func run(args []string) error {
	cfg, err := loadConfig(args)
	if err != nil {
		return err
	}

	logger := newLogger()
	for _, w := range cfg.Warnings() {
		log.Printf("warning: %s", w)
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	log.Printf("bringing up %d hops", len(cfg.Hops))
	ch, err := chain.Dial(ctx, cfg, chain.Options{Logger: logger})
	if err != nil {
		return err
	}
	defer ch.Close()

	plan := ch.MTUPlan()
	log.Printf("chain up:\n%s", plan)
	for _, w := range plan.Warnings {
		log.Printf("warning: %s", w)
	}

	switch cfg.Exit.Mode {
	case chain.ExitSOCKS5:
		return serveSOCKS5(ctx, cfg, ch)
	case chain.ExitTUN:
		return serveTUN(ctx, cfg, ch)
	default:
		return fmt.Errorf("unknown exit mode %q", cfg.Exit.Mode)
	}
}

func serveSOCKS5(ctx context.Context, cfg *chain.Config, ch *chain.Chain) error {
	ln, err := net.Listen("tcp", cfg.Exit.Listen)
	if err != nil {
		return fmt.Errorf("listen on %s: %w", cfg.Exit.Listen, err)
	}
	defer ln.Close()

	log.Printf("SOCKS5 proxy on %s, exiting through hop %q",
		ln.Addr(), cfg.Hops[len(cfg.Hops)-1].Name)
	log.Printf("point applications at socks5://%s and enable remote DNS", ln.Addr())

	srv := &socks5.Server{Dialer: ch.Exit()}
	return srv.Serve(ctx, ln)
}

func serveTUN(ctx context.Context, cfg *chain.Config, ch *chain.Chain) error {
	last := cfg.Hops[len(cfg.Hops)-1]
	plan := ch.MTUPlan()

	log.Printf("TUN device %q is up. Configure it with:", cfg.Exit.Name)
	fmt.Printf("\n  ip link set %s mtu %d up\n", cfg.Exit.Name, plan.ExitMTU)
	for _, a := range last.Address {
		fmt.Printf("  ip addr add %s dev %s\n", a, cfg.Exit.Name)
	}
	fmt.Printf(`
To route everything through the chain, the first hop's own packets must be
kept out of it, or they are routed into the tunnel they create:

  ip route add %s via <your default gateway>

Replace that with a fwmark rule if the first hop's endpoint can change.
See docs/EXIT-MODES.md.

`, cfg.Hops[0].Peer.Endpoint)

	<-ctx.Done()
	return nil
}

func genkey() error {
	var sk [32]byte
	if _, err := rand.Read(sk[:]); err != nil {
		return fmt.Errorf("read randomness: %w", err)
	}
	sk[0] &= 248
	sk[31] = (sk[31] & 127) | 64
	fmt.Println(base64.StdEncoding.EncodeToString(sk[:]))
	return nil
}

func pubkey() error {
	var line string
	if _, err := fmt.Scanln(&line); err != nil {
		return fmt.Errorf("read private key from stdin: %w", err)
	}
	sk, err := base64.StdEncoding.DecodeString(strings.TrimSpace(line))
	if err != nil || len(sk) != 32 {
		return fmt.Errorf("stdin does not contain a base64 32-byte private key")
	}
	pk, err := curve25519.X25519(sk, curve25519.Basepoint)
	if err != nil {
		return fmt.Errorf("derive public key: %w", err)
	}
	fmt.Println(base64.StdEncoding.EncodeToString(pk))
	return nil
}

func genprofile(args []string) error {
	role := chain.ProfileFull
	if len(args) > 0 {
		role = chain.ProfileRole(args[0])
	}

	profile, err := chain.GenerateProfile(role)
	if err != nil {
		return err
	}

	fmt.Printf("# awg-chain profile, role %s\n", role)
	fmt.Println("# Paste under a hop's `awg:` key in the chain config.")
	fmt.Print(profile.ClientYAML())
	fmt.Println()
	fmt.Print(profile.ServerFragment())
	return nil
}

func newLogger() *device.Logger {
	verbose := strings.EqualFold(os.Getenv("LOG_LEVEL"), "debug")
	return &device.Logger{
		Verbosef: func(format string, args ...any) {
			if verbose {
				log.Printf(format, args...)
			}
		},
		Errorf: func(format string, args ...any) {
			log.Printf("ERROR: "+format, args...)
		},
	}
}
