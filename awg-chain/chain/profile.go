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
// role selects how much the profile is allowed to cost. The choice is made per
// hop, by how hostile the segment that hop's packets cross is — and every hop
// crosses one. See docs/THREAT-MODEL.md.
func GenerateProfile(role ProfileRole) (AWGConfig, error) {
	var a AWGConfig

	h, err := distinctHeaders()
	if err != nil {
		return a, err
	}
	a.H1, a.H2, a.H3, a.H4 = h[0], h[1], h[2], h[3]

	if role == ProfileMinimal {
		// Randomised headers and nothing else. Correct only where the hop's
		// packets are inside another tunnel for their entire journey — which
		// means a server-to-server tunnel between the relays, not merely the
		// hop below, whose protection ends the moment its relay decrypts.
		return a, nil
	}
	if role != ProfileFull && role != ProfileLight {
		return a, fmt.Errorf("chain: unknown profile role %q", role)
	}

	// S1-S3 pad the handshake, response and cookie messages. They are the most
	// valuable parameters in the set and they are free: none of them touches a
	// data packet, so none costs a byte of MTU. Unpadded, a WireGuard handshake
	// is a 148-byte datagram followed by a 92-byte one, and that pair is
	// recognisable however well the bytes inside them are disguised.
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
	a.S1, a.S2, a.S3 = s1, s2, s3

	// Junk and signature packets are separate datagrams, so they cost bandwidth
	// but not MTU.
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

	a.I1, err = fakeTLSClientHello()
	if err != nil {
		return a, err
	}

	// Clamped to the device MTU in device/send.go, so it pads small packets up
	// rather than pushing full-size packets over: free in MTU terms.
	a.ContentPaddingAddition = "0-64"

	// WireGuard's timers are as recognisable as its packets: a rekey every 120
	// seconds and a retry every 5 are a periodicity a classifier can lock onto
	// without reading a single byte. AmneziaWG re-draws these from their range
	// on every use, but only if a range is configured — the defaults are the
	// fixed WireGuard constants.
	a.RekeyAfterTime = "100-140"
	a.RekeyTimeout = "4-7"
	a.KeepaliveTimeout = "8-13"

	if role == ProfileLight {
		return a, nil
	}

	// Header protection is the one countermeasure that costs data MTU: it uses
	// the S1-S4 crypto padding as its nonce, so S4 — which is prepended to
	// every transport packet — must be at least 12. Keep it near that floor so
	// that a three-hop cascade still clears the 1280-byte IPv6 minimum.
	s4, err := randInt(12, 20)
	if err != nil {
		return a, err
	}
	a.S4 = s4

	key := make([]byte, 32)
	if _, err := rand.Read(key); err != nil {
		return a, fmt.Errorf("generate header protection key: %w", err)
	}
	a.HeaderProtectionKey = base64.StdEncoding.EncodeToString(key)

	return a, nil
}

// ProfileRole selects how much a generated profile is allowed to cost.
type ProfileRole string

const (
	// ProfileFull is every countermeasure, including header protection. It
	// costs at least 12 bytes of data MTU on this hop and every hop above it.
	// Use it on any hop whose packets cross a censored network in the open and
	// whose MTU budget can carry it.
	ProfileFull ProfileRole = "full"
	// ProfileLight is every countermeasure that costs no data MTU: randomised
	// headers, handshake padding, junk and signature packets, content padding
	// and timing jitter. It gives up only header protection. Use it on a hop
	// that crosses a censored network but cannot spare the MTU.
	ProfileLight ProfileRole = "light"
	// ProfileMinimal is randomised headers alone. Use it only where the hop's
	// packets never travel unwrapped — that is, where a server-to-server tunnel
	// carries the whole segment.
	ProfileMinimal ProfileRole = "minimal"
)

// MTUCost reports the data MTU, in bytes per packet, that a profile costs the
// hop it is applied to and every hop above it.
func (a AWGConfig) MTUCost() int { return a.S4 }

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
