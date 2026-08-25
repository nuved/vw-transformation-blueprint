// SPDX-License-Identifier: MIT

package chain

import (
	"crypto/rand"
	"encoding/base64"
	"encoding/binary"
	"fmt"
	"math/big"
	"strings"

	"github.com/amnezia-vpn/amneziawg-go/v3/device"
	"github.com/goccy/go-yaml"
)

// GenerateProfile produces a random but internally consistent AmneziaWG
// obfuscation profile.
//
// Hand-written profiles tend to be copied between deployments, and a profile
// shared by many users is a fingerprint: once a censor learns one deployment's
// H1-H4 and S1-S4, every user of that profile is identifiable by them. A
// profile generated per deployment costs nothing and removes that.
//
// role selects how much cover the profile buys. Only the ingress hop — the one
// whose packets a censor can actually see — needs the expensive parameters;
// inner hops are already inside an encrypted tunnel and would pay MTU for
// obfuscation nobody can observe.
func GenerateProfile(role ProfileRole) (AWGConfig, error) {
	var a AWGConfig

	h, err := distinctHeaders()
	if err != nil {
		return a, err
	}
	a.H1, a.H2, a.H3, a.H4 = h[0], h[1], h[2], h[3]

	switch role {
	case ProfileIngress:
		// Padding wide enough for header protection, and chosen so that a
		// padded handshake initiation and a padded handshake response still
		// differ in length. Equal lengths would let an observer treat "two
		// packets of the same unusual size" as the handshake pair, which is the
		// signature the padding exists to hide.
		s1, err := randInt(64, 128)
		if err != nil {
			return a, err
		}
		s2, err := nonCollidingS2(s1)
		if err != nil {
			return a, err
		}
		s3, err := randInt(16, 48)
		if err != nil {
			return a, err
		}
		// S4 is the only padding that costs data MTU: S1-S3 pad handshake and
		// cookie messages, which are not carrying anyone's packets. Keep S4
		// just above the 12 bytes header protection needs for its nonce, so a
		// three-hop cascade still clears the 1280-byte IPv6 minimum.
		s4, err := randInt(12, 24)
		if err != nil {
			return a, err
		}
		a.S1, a.S2, a.S3, a.S4 = s1, s2, s3, s4

		key := make([]byte, 32)
		if _, err := rand.Read(key); err != nil {
			return a, fmt.Errorf("generate header protection key: %w", err)
		}
		a.HeaderProtectionKey = base64.StdEncoding.EncodeToString(key)

		jc, err := randInt(4, 8)
		if err != nil {
			return a, err
		}
		jmin, err := randInt(32, 64)
		if err != nil {
			return a, err
		}
		jmax, err := randInt(jmin+16, jmin+128)
		if err != nil {
			return a, err
		}
		a.Jc, a.Jmin, a.Jmax = jc, jmin, jmax

		a.ContentPaddingAddition = "0-64"

		a.I1, err = fakeTLSClientHello()
		if err != nil {
			return a, err
		}

		// WireGuard's timers are as recognisable as its packets: a rekey every
		// 120 seconds and a retry every 5 are a periodicity a classifier can
		// lock onto without reading a single byte. AmneziaWG re-draws these
		// from their range on every use, but only if a range is configured —
		// the defaults are the fixed WireGuard constants.
		a.RekeyAfterTime = "100-140"
		a.RekeyTimeout = "4-7"
		a.KeepaliveTimeout = "8-13"

	case ProfileInner:
		// An inner hop is already inside an encrypted tunnel: no observer can
		// read its headers or measure its packets, so padding would buy nothing
		// and cost MTU on every hop below it — which a cascade cannot spare.
		// Randomised headers are kept because they are free, and they mean a
		// server operator who can see inside one layer still cannot fingerprint
		// the next by its constants.

	default:
		return a, fmt.Errorf("chain: unknown profile role %q", role)
	}

	return a, nil
}

// ProfileRole selects how much obfuscation a generated profile buys.
type ProfileRole string

const (
	// ProfileIngress is the hop whose traffic a censor can observe directly.
	ProfileIngress ProfileRole = "ingress"
	// ProfileInner is any hop that is already carried inside another tunnel.
	ProfileInner ProfileRole = "inner"
)

// ClientYAML renders the profile as the `awg:` block of a hop, indented to
// paste straight into a chain config.
func (a AWGConfig) ClientYAML() string {
	out, err := yaml.Marshal(a)
	if err != nil {
		return fmt.Sprintf("# failed to render profile: %v\n", err)
	}

	var b strings.Builder
	b.WriteString("    awg:\n")
	for _, line := range strings.Split(strings.TrimRight(string(out), "\n"), "\n") {
		if line == "" {
			continue
		}
		b.WriteString("      ")
		b.WriteString(line)
		b.WriteByte('\n')
	}
	return b.String()
}

// ServerFragment renders the subset of a profile that both ends must agree on.
//
// Splitting the profile matters operationally: sending a server operator the
// whole block invites them to copy the junk parameters too, which is wasted
// bandwidth on their side and, for Jc, actively wrong — junk is a client-side
// countermeasure against the censor between the client and them.
func (a AWGConfig) ServerFragment() string {
	var b strings.Builder
	b.WriteString("# Server-side AmneziaWG parameters. Both ends must match.\n")
	writeIfSet(&b, "S1", a.S1)
	writeIfSet(&b, "S2", a.S2)
	writeIfSet(&b, "S3", a.S3)
	writeIfSet(&b, "S4", a.S4)
	writeIfSetStr(&b, "H1", a.H1)
	writeIfSetStr(&b, "H2", a.H2)
	writeIfSetStr(&b, "H3", a.H3)
	writeIfSetStr(&b, "H4", a.H4)
	writeIfSetStr(&b, "HeaderProtectionKey", a.HeaderProtectionKey)
	return b.String()
}

func writeIfSet(b *strings.Builder, key string, v int) {
	if v != 0 {
		fmt.Fprintf(b, "%s = %d\n", key, v)
	}
}

func writeIfSetStr(b *strings.Builder, key, v string) {
	if v != "" {
		fmt.Fprintf(b, "%s = %s\n", key, v)
	}
}

// distinctHeaders picks four distinct header values above the four reserved
// WireGuard message types. Duplicates would make two message types
// indistinguishable to the receiver.
func distinctHeaders() ([4]string, error) {
	var out [4]string
	seen := make(map[uint32]bool, 4)
	for i := range out {
		for {
			v, err := randUint32(5, 0xFFFFFFF0)
			if err != nil {
				return out, err
			}
			if seen[v] {
				continue
			}
			seen[v] = true
			out[i] = fmt.Sprintf("%d", v)
			break
		}
	}
	return out, nil
}

// nonCollidingS2 picks a handshake-response padding whose padded length differs
// from the padded initiation length.
func nonCollidingS2(s1 int) (int, error) {
	for attempt := 0; attempt < 64; attempt++ {
		s2, err := randInt(64, 128)
		if err != nil {
			return 0, err
		}
		if device.MessageInitiationSize+s1 != device.MessageResponseSize+s2 {
			return s2, nil
		}
	}
	return 0, fmt.Errorf("chain: could not pick an s2 that does not collide with s1=%d", s1)
}

// fakeTLSClientHello builds an I1 signature packet shaped like the first bytes
// of a TLS 1.2 ClientHello record: content type 0x16, version 0x0301, then a
// length and random-looking body.
//
// The point is not to survive a real TLS parser — nothing answers it — but to
// make the first packet of a session match what a censor's classifier expects
// to see at the start of an HTTPS connection, rather than something with no
// precedent on the network.
func fakeTLSClientHello() (string, error) {
	body, err := randInt(200, 400)
	if err != nil {
		return "", err
	}
	var length [2]byte
	binary.BigEndian.PutUint16(length[:], uint16(body))
	return fmt.Sprintf("<b 0x160301%02x%02x><r %d>", length[0], length[1], body), nil
}

func randInt(lo, hi int) (int, error) {
	if hi <= lo {
		return lo, nil
	}
	n, err := rand.Int(rand.Reader, big.NewInt(int64(hi-lo+1)))
	if err != nil {
		return 0, fmt.Errorf("chain: read randomness: %w", err)
	}
	return lo + int(n.Int64()), nil
}

func randUint32(lo, hi uint32) (uint32, error) {
	n, err := rand.Int(rand.Reader, big.NewInt(int64(hi-lo+1)))
	if err != nil {
		return 0, fmt.Errorf("chain: read randomness: %w", err)
	}
	return lo + uint32(n.Int64()), nil
}
