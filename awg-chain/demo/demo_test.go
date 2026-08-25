// SPDX-License-Identifier: MIT

package demo

import (
	"context"
	"io"
	"strings"
	"testing"
	"time"
)

// TestRunFetchesThroughTheChain keeps the demonstration honest: it is a test,
// so a change that quietly breaks the browsing path fails the build rather than
// producing a demo that nobody runs.
func TestRunFetchesThroughTheChain(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()

	out := &strings.Builder{}
	res, err := Run(ctx, out)
	if err != nil {
		t.Fatalf("run demo: %v\n%s", err, out)
	}

	if res.Status != "200 OK" {
		t.Errorf("status = %q, want %q", res.Status, "200 OK")
	}
	if !strings.Contains(res.Body, "It came through the chain") {
		t.Errorf("body does not look like the demo page:\n%s", res.Body)
	}

	// The site's hostname only resolves from a DNS server inside the last
	// tunnel, so a page that came back at all proves the name was resolved
	// there and not by any resolver on this host.
	if !strings.Contains(res.Body, SiteHost) {
		t.Errorf("body does not echo the Host header %q:\n%s", SiteHost, res.Body)
	}

	// The structural claim: one socket on the host, everything else carried.
	if got := res.HostSocketHops; len(got) != 1 || got[0] != "tehran" {
		t.Errorf("hops on a host socket = %v, want exactly [tehran]", got)
	}
	if got := res.InTunnelHops; len(got) != 2 {
		t.Errorf("hops inside another tunnel = %v, want 2", got)
	}

	if res.LargeBytes != 256*1024 {
		t.Errorf("over-MTU fetch returned %d bytes, want %d", res.LargeBytes, 256*1024)
	}
	if res.MTUPlan.ExitMTU < 1280 {
		t.Errorf("exit MTU %d is below the IPv6 minimum", res.MTUPlan.ExitMTU)
	}
}

// TestRunNarratesToWriter checks that Run's narration goes to the writer it is
// given rather than to stdout, so the command and the test can both use it.
func TestRunNarratesToWriter(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()

	out := &strings.Builder{}
	if _, err := Run(ctx, out); err != nil {
		t.Fatalf("run demo: %v", err)
	}
	for _, want := range []string{"building the topology", "SOCKS5 exit on", "exit MTU"} {
		if !strings.Contains(out.String(), want) {
			t.Errorf("narration does not mention %q:\n%s", want, out)
		}
	}
}

var _ io.Writer = (*strings.Builder)(nil)
