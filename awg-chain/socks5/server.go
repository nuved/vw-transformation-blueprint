// SPDX-License-Identifier: MIT

// Package socks5 serves a minimal SOCKS5 CONNECT proxy whose outbound
// connections are dialled through a chain of AmneziaWG tunnels.
//
// A proxy is the safer of the two exit modes. A TUN exit needs root, a default
// route and a policy rule to keep the outermost hop's own packets out of the
// tunnel it creates; get any of that wrong and traffic silently takes the bare
// network instead. A proxy has no such failure mode: if the chain is down,
// connections are refused rather than leaked.
package socks5

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"strconv"
	"sync"
	"time"
)

// Dialer is the far end of the chain: something that can open a TCP connection
// from inside the last tunnel. *netstack.Net satisfies it.
type Dialer interface {
	DialContext(ctx context.Context, network, address string) (net.Conn, error)
}

// Server is a SOCKS5 CONNECT proxy in front of a Dialer.
type Server struct {
	// Dialer opens connections at the far end of the chain.
	Dialer Dialer
	// DialTimeout bounds a single outbound connection attempt. Chains are slow
	// to fail, so this should be generous. Zero means 30s.
	DialTimeout time.Duration
	// Logger receives connection errors. Zero means log.Default().
	Logger *log.Logger
}

const (
	socks5Version = 0x05
	methodNoAuth  = 0x00
	methodNone    = 0xFF

	cmdConnect = 0x01

	atypIPv4   = 0x01
	atypDomain = 0x03
	atypIPv6   = 0x04

	repSuccess              = 0x00
	repGeneralFailure       = 0x01
	repHostUnreachable      = 0x04
	repCommandNotSupported  = 0x07
	repAddrTypeNotSupported = 0x08
)

// Serve accepts connections on ln until it is closed.
func (s *Server) Serve(ctx context.Context, ln net.Listener) error {
	logger := s.Logger
	if logger == nil {
		logger = log.Default()
	}

	go func() {
		<-ctx.Done()
		ln.Close()
	}()

	var wg sync.WaitGroup
	defer wg.Wait()

	for {
		c, err := ln.Accept()
		if err != nil {
			if ctx.Err() != nil || errors.Is(err, net.ErrClosed) {
				return nil
			}
			return fmt.Errorf("socks5: accept: %w", err)
		}
		wg.Add(1)
		go func() {
			defer wg.Done()
			defer c.Close()
			if err := s.handle(ctx, c); err != nil {
				logger.Printf("socks5: %v", err)
			}
		}()
	}
}

func (s *Server) handle(ctx context.Context, c net.Conn) error {
	if err := handshake(c); err != nil {
		return err
	}

	host, port, err := readRequest(c)
	if err != nil {
		return err
	}

	timeout := s.DialTimeout
	if timeout == 0 {
		timeout = 30 * time.Second
	}
	dialCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	target := net.JoinHostPort(host, strconv.Itoa(int(port)))

	// The name is resolved by the far end of the chain, using the last hop's
	// DNS. A local lookup here would tell the local network exactly which sites
	// are being visited, which is most of what the tunnel is for.
	remote, err := s.Dialer.DialContext(dialCtx, "tcp", target)
	if err != nil {
		_ = writeReply(c, repHostUnreachable)
		return fmt.Errorf("dial %s through the chain: %w", target, err)
	}
	defer remote.Close()

	if err := writeReply(c, repSuccess); err != nil {
		return err
	}
	return relay(c, remote)
}

func handshake(c net.Conn) error {
	header := make([]byte, 2)
	if _, err := io.ReadFull(c, header); err != nil {
		return fmt.Errorf("read greeting: %w", err)
	}
	if header[0] != socks5Version {
		return fmt.Errorf("unsupported SOCKS version %d", header[0])
	}
	methods := make([]byte, header[1])
	if _, err := io.ReadFull(c, methods); err != nil {
		return fmt.Errorf("read auth methods: %w", err)
	}
	for _, m := range methods {
		if m == methodNoAuth {
			_, err := c.Write([]byte{socks5Version, methodNoAuth})
			return err
		}
	}
	_, _ = c.Write([]byte{socks5Version, methodNone})
	return errors.New("client offered no supported auth method")
}

func readRequest(c net.Conn) (host string, port uint16, err error) {
	header := make([]byte, 4)
	if _, err := io.ReadFull(c, header); err != nil {
		return "", 0, fmt.Errorf("read request: %w", err)
	}
	if header[0] != socks5Version {
		return "", 0, fmt.Errorf("unsupported SOCKS version %d", header[0])
	}
	if header[1] != cmdConnect {
		_ = writeReply(c, repCommandNotSupported)
		return "", 0, fmt.Errorf(
			"command %d is not supported; this proxy implements CONNECT only, "+
				"so UDP traffic (including plain DNS) must be sent over TCP or through "+
				"a TUN exit", header[1])
	}

	switch header[3] {
	case atypIPv4:
		buf := make([]byte, 4)
		if _, err := io.ReadFull(c, buf); err != nil {
			return "", 0, fmt.Errorf("read IPv4 destination: %w", err)
		}
		host = net.IP(buf).String()
	case atypIPv6:
		buf := make([]byte, 16)
		if _, err := io.ReadFull(c, buf); err != nil {
			return "", 0, fmt.Errorf("read IPv6 destination: %w", err)
		}
		host = net.IP(buf).String()
	case atypDomain:
		lenBuf := make([]byte, 1)
		if _, err := io.ReadFull(c, lenBuf); err != nil {
			return "", 0, fmt.Errorf("read domain length: %w", err)
		}
		buf := make([]byte, lenBuf[0])
		if _, err := io.ReadFull(c, buf); err != nil {
			return "", 0, fmt.Errorf("read domain: %w", err)
		}
		host = string(buf)
	default:
		_ = writeReply(c, repAddrTypeNotSupported)
		return "", 0, fmt.Errorf("unsupported address type %d", header[3])
	}

	portBuf := make([]byte, 2)
	if _, err := io.ReadFull(c, portBuf); err != nil {
		return "", 0, fmt.Errorf("read port: %w", err)
	}
	return host, uint16(portBuf[0])<<8 | uint16(portBuf[1]), nil
}

// writeReply sends a reply with a zero bind address. Clients that need the real
// bound address are rare, and reporting the chain's internal address would tell
// the application more about the topology than it needs.
func writeReply(c net.Conn, code byte) error {
	_, err := c.Write([]byte{socks5Version, code, 0x00, atypIPv4, 0, 0, 0, 0, 0, 0})
	if err != nil && code == repSuccess {
		return fmt.Errorf("write reply: %w", err)
	}
	return nil
}

// relay copies in both directions and returns once both are finished.
//
// Waiting for both matters: a client that half-closes after sending its request
// finishes the client-to-remote copy immediately, and returning at that point
// would close the connection before the response had been copied back.
func relay(a, b net.Conn) error {
	var wg sync.WaitGroup
	errc := make(chan error, 2)

	cp := func(dst, src net.Conn) {
		defer wg.Done()
		_, err := io.Copy(dst, src)
		errc <- err
		// Half-close so the other end sees EOF rather than waiting for a
		// timeout, while this direction's copy keeps running.
		if cw, ok := dst.(interface{ CloseWrite() error }); ok {
			_ = cw.CloseWrite()
		} else {
			_ = dst.Close()
		}
	}

	wg.Add(2)
	go cp(a, b)
	go cp(b, a)
	wg.Wait()

	// Only the direction that finished first carries a meaningful error. Once
	// one side is done and the connection is being torn down, the other side's
	// read is aborted as part of that teardown — reporting it would log an
	// error on every normal request.
	if err := <-errc; err != nil &&
		!errors.Is(err, net.ErrClosed) && !errors.Is(err, io.EOF) {
		return fmt.Errorf("relay: %w", err)
	}
	return nil
}
