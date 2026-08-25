// SPDX-License-Identifier: MIT

package socks5

import (
	"context"
	"errors"
	"io"
	"log"
	"net"
	"testing"
	"time"
)

// dialerFunc adapts a function to the Dialer interface.
type dialerFunc func(ctx context.Context, network, address string) (net.Conn, error)

func (f dialerFunc) DialContext(ctx context.Context, network, address string) (net.Conn, error) {
	return f(ctx, network, address)
}

// startServer runs a Server over a loopback listener and returns its address.
func startServer(t *testing.T, d Dialer) string {
	t.Helper()

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	t.Cleanup(func() { ln.Close() })

	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)

	go func() {
		_ = (&Server{Dialer: d, Logger: discardLogger(t)}).Serve(ctx, ln)
	}()
	return ln.Addr().String()
}

func dialAndGreet(t *testing.T, addr string) net.Conn {
	t.Helper()

	c, err := net.Dial("tcp", addr)
	if err != nil {
		t.Fatalf("dial proxy: %v", err)
	}
	t.Cleanup(func() { c.Close() })
	_ = c.SetDeadline(time.Now().Add(10 * time.Second))

	if _, err := c.Write([]byte{0x05, 0x01, 0x00}); err != nil {
		t.Fatalf("write greeting: %v", err)
	}
	reply := make([]byte, 2)
	if _, err := io.ReadFull(c, reply); err != nil {
		t.Fatalf("read method reply: %v", err)
	}
	if reply[0] != 0x05 || reply[1] != methodNoAuth {
		t.Fatalf("method reply = %v, want [5 0]", reply)
	}
	return c
}

// TestConnectPassesDomainToDialer checks that a domain destination reaches the
// dialer as a name. Resolving it here instead would put every visited hostname
// into a local DNS query, which is most of what the chain exists to prevent.
func TestConnectPassesDomainToDialer(t *testing.T) {
	got := make(chan string, 1)

	echo := startEcho(t)
	addr := startServer(t, dialerFunc(func(ctx context.Context, network, address string) (net.Conn, error) {
		got <- network + " " + address
		return new(net.Dialer).DialContext(ctx, "tcp", echo)
	}))

	c := dialAndGreet(t, addr)

	req := []byte{0x05, cmdConnect, 0x00, atypDomain, byte(len("example.org"))}
	req = append(req, "example.org"...)
	req = append(req, 0x01, 0xBB) // port 443
	if _, err := c.Write(req); err != nil {
		t.Fatalf("write request: %v", err)
	}

	reply := make([]byte, 10)
	if _, err := io.ReadFull(c, reply); err != nil {
		t.Fatalf("read connect reply: %v", err)
	}
	if reply[1] != repSuccess {
		t.Fatalf("connect reply code = %d, want %d", reply[1], repSuccess)
	}

	select {
	case target := <-got:
		if target != "tcp example.org:443" {
			t.Errorf("dialer received %q, want %q", target, "tcp example.org:443")
		}
	case <-time.After(5 * time.Second):
		t.Fatal("dialer was never called")
	}
}

// TestConnectRelaysBothDirections covers the half-close case: a client that
// finishes sending must still receive the whole response.
func TestConnectRelaysBothDirections(t *testing.T) {
	echo := startEcho(t)
	addr := startServer(t, dialerFunc(func(ctx context.Context, _, _ string) (net.Conn, error) {
		return new(net.Dialer).DialContext(ctx, "tcp", echo)
	}))

	c := dialAndGreet(t, addr)

	req := []byte{0x05, cmdConnect, 0x00, atypIPv4, 192, 0, 2, 1, 0x00, 0x50}
	if _, err := c.Write(req); err != nil {
		t.Fatalf("write request: %v", err)
	}
	if _, err := io.ReadFull(c, make([]byte, 10)); err != nil {
		t.Fatalf("read connect reply: %v", err)
	}

	payload := []byte("the quick brown fox jumps over the lazy dog")
	if _, err := c.Write(payload); err != nil {
		t.Fatalf("write payload: %v", err)
	}
	if err := c.(*net.TCPConn).CloseWrite(); err != nil {
		t.Fatalf("half-close: %v", err)
	}

	echoed, err := io.ReadAll(c)
	if err != nil {
		t.Fatalf("read echo: %v", err)
	}
	if string(echoed) != string(payload) {
		t.Errorf("echo = %q, want %q", echoed, payload)
	}
}

// TestUnsupportedCommandIsRejected checks that BIND and UDP ASSOCIATE get a
// protocol-level refusal rather than a dropped connection, so clients report
// something actionable.
func TestUnsupportedCommandIsRejected(t *testing.T) {
	addr := startServer(t, dialerFunc(func(context.Context, string, string) (net.Conn, error) {
		return nil, errors.New("dialer must not be called")
	}))

	c := dialAndGreet(t, addr)

	const cmdUDPAssociate = 0x03
	req := []byte{0x05, cmdUDPAssociate, 0x00, atypIPv4, 127, 0, 0, 1, 0x00, 0x35}
	if _, err := c.Write(req); err != nil {
		t.Fatalf("write request: %v", err)
	}

	reply := make([]byte, 10)
	if _, err := io.ReadFull(c, reply); err != nil {
		t.Fatalf("read reply: %v", err)
	}
	if reply[1] != repCommandNotSupported {
		t.Errorf("reply code = %d, want %d", reply[1], repCommandNotSupported)
	}
}

// TestDialFailureReportsHostUnreachable checks the code a client sees when the
// chain is up but the destination is not reachable through it.
func TestDialFailureReportsHostUnreachable(t *testing.T) {
	addr := startServer(t, dialerFunc(func(context.Context, string, string) (net.Conn, error) {
		return nil, errors.New("no route through the chain")
	}))

	c := dialAndGreet(t, addr)

	req := []byte{0x05, cmdConnect, 0x00, atypIPv4, 192, 0, 2, 1, 0x00, 0x50}
	if _, err := c.Write(req); err != nil {
		t.Fatalf("write request: %v", err)
	}

	reply := make([]byte, 10)
	if _, err := io.ReadFull(c, reply); err != nil {
		t.Fatalf("read reply: %v", err)
	}
	if reply[1] != repHostUnreachable {
		t.Errorf("reply code = %d, want %d", reply[1], repHostUnreachable)
	}
}

// discardLogger routes server log output into the test log.
func discardLogger(t *testing.T) *log.Logger {
	return log.New(writerFunc(func(p []byte) (int, error) {
		t.Logf("%s", p)
		return len(p), nil
	}), "", 0)
}

type writerFunc func(p []byte) (int, error)

func (f writerFunc) Write(p []byte) (int, error) { return f(p) }

// startEcho runs a TCP echo server on loopback and returns its address.
//
// A real TCP connection rather than net.Pipe, because the proxy half-closes
// each direction as it finishes and net.Pipe has no CloseWrite: the fallback
// would tear the whole connection down mid-transfer, which is not what happens
// against the conns the proxy actually gets.
func startEcho(t *testing.T) string {
	t.Helper()

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen for echo: %v", err)
	}
	t.Cleanup(func() { ln.Close() })

	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func() {
				defer c.Close()
				_, _ = io.Copy(c, c)
			}()
		}
	}()
	return ln.Addr().String()
}
