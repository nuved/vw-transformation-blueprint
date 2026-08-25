// SPDX-License-Identifier: MIT

package chain_test

import (
	"fmt"
	"strings"
	"testing"

	"github.com/nuved/awg-chain/chain"
)

// TestWarningsNameTheExposedSegment checks that an unprotected hop is reported
// against the link its packets actually cross, not against its position in the
// chain. Naming the link is the point: "hop 1 is exposed" invites the reply
// "but it's inside hop 0", which is the misconception.
func TestWarningsNameTheExposedSegment(t *testing.T) {
	cfg := twoHopConfig(t, "", "")

	warnings := strings.Join(cfg.Warnings(), "\n")
	for _, want := range []string{`from "tehran" to "germany"`, "148", "genprofile light"} {
		if !strings.Contains(warnings, want) {
			t.Errorf("warnings do not mention %q:\n%s", want, warnings)
		}
	}
}

// TestWarningsSilentOnceTheHopIsCovered checks that free handshake padding is
// enough to clear the exposure warning — the fix should not require paying MTU.
func TestWarningsSilentOnceTheHopIsCovered(t *testing.T) {
	cfg := twoHopConfig(t, "", `
      s1: 68
      s2: 73
      s3: 16
      h1: "2082665853"
      h2: "1120311343"
      h3: "3921956172"
      h4: "1613128352"`)

	for _, w := range cfg.Warnings() {
		if strings.Contains(w, "germany") {
			t.Errorf("hop with free handshake padding still warned:\n%s", w)
		}
	}

	plan, err := chain.PlanMTU(cfg, nil)
	if err != nil {
		t.Fatalf("plan mtu: %v", err)
	}
	if got, want := plan.Hops[1].Overhead, 60; got != want {
		t.Errorf("covering the hop cost %d bytes of overhead, want %d — s1-s3 must be free",
			got, want)
	}
}

// TestWarningsFlagObfuscationOnAWrappedSegment covers the opposite mistake:
// paying MTU and bandwidth on a link that a server-to-server tunnel already
// covers.
func TestWarningsFlagObfuscationOnAWrappedSegment(t *testing.T) {
	cfg := twoHopConfig(t, "wrapped", `
      jc: 8
      jmin: 40
      jmax: 80
      s4: 24
      h1: "2082665853"
      h4: "1613128352"`)

	warnings := strings.Join(cfg.Warnings(), "\n")
	for _, want := range []string{"wrapped", "jc=8", "s4=24"} {
		if !strings.Contains(warnings, want) {
			t.Errorf("warnings do not mention %q:\n%s", want, warnings)
		}
	}
}

// twoHopConfig builds a minimal Iran -> Germany config, with the second hop's
// transit and obfuscation block supplied by the caller.
func twoHopConfig(t *testing.T, transit, innerAWG string) *chain.Config {
	t.Helper()

	k0, k1 := newKeypair(t), newKeypair(t)
	p0, p1 := newKeypair(t), newKeypair(t)

	transitLine := ""
	if transit != "" {
		transitLine = "\n    transit: " + transit
	}
	awgBlock := ""
	if innerAWG != "" {
		awgBlock = "\n    awg:" + innerAWG
	}

	yaml := fmt.Sprintf(`
hops:
  - name: tehran
    private_key: %s
    address: [10.10.0.2/32]
    peer:
      public_key: %s
      endpoint: 203.0.113.7:51820
      allowed_ips: [0.0.0.0/0]
    awg:
      jc: 6
      jmin: 40
      jmax: 70
      s1: 94
      s2: 123
      s3: 18
      s4: 16
      h1: "3467052201"
      h2: "4170428965"
      h3: "3899039514"
      h4: "3311087741"
  - name: germany%s
    private_key: %s
    address: [10.20.0.2/32]
    peer:
      public_key: %s
      endpoint: 198.51.100.9:51820
      allowed_ips: [0.0.0.0/0]%s
`, k0.Private, p0.Public, transitLine, k1.Private, p1.Public, awgBlock)

	cfg, err := chain.ParseConfig([]byte(yaml))
	if err != nil {
		t.Fatalf("parse config: %v\n%s", err, yaml)
	}
	return cfg
}
