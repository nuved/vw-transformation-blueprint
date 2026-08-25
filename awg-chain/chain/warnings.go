// SPDX-License-Identifier: MIT

package chain

import (
	"fmt"

	"github.com/amnezia-vpn/amneziawg-go/v3/device"
)

// Warnings reports configurations that are valid but probably not what the
// operator meant.
//
// These are kept separate from Validate: refusing to start on them would be
// wrong, because a censor's behaviour changes and an operator may have a reason
// to make a choice that usually looks like a mistake. Saying so once at startup
// is the right weight.
func (c *Config) Warnings() []string {
	var out []string

	for i := range c.Hops {
		h := &c.Hops[i]
		out = append(out, h.exposureWarnings(c.segmentName(i))...)

		// A padded initiation and a padded response that end up the same length
		// turn the handshake into a matched pair of equal-sized packets, which
		// is easier to select on than either packet alone.
		if h.AWG.S1 > 0 && h.AWG.S2 > 0 &&
			device.MessageInitiationSize+h.AWG.S1 == device.MessageResponseSize+h.AWG.S2 {
			out = append(out, fmt.Sprintf(
				"hop %q: s1=%d and s2=%d make the padded handshake initiation and response "+
					"both %d bytes, so the handshake is a matched pair of equal-sized packets. "+
					"Change either value",
				h.Name, h.AWG.S1, h.AWG.S2, device.MessageInitiationSize+h.AWG.S1))
		}
	}

	if c.Exit.Mode == ExitTUN {
		out = append(out, "exit.mode is tun: the first hop's own UDP must be excluded "+
			"from the default route you install, or it will be routed back into the "+
			"tunnel it creates. Set a fwmark and an ip rule — see docs/EXIT-MODES.md")
	}

	return out
}

// segmentName describes the stretch of network a hop's packets cross unwrapped,
// so that a warning can name it rather than talk about hop numbers.
func (c *Config) segmentName(i int) string {
	if i == 0 {
		return fmt.Sprintf("the client's own network, up to %q", c.Hops[0].Name)
	}
	return fmt.Sprintf("the link from %q to %q", c.Hops[i-1].Name, c.Hops[i].Name)
}

// exposureWarnings checks a hop's profile against what its own segment crosses.
//
// The rule people get backwards: a hop above the first is *not* protected by
// the hop below across its own segment. The relay below decrypts, then forwards
// this hop's datagrams onto the next link as they are. An inner hop with no
// profile puts an unpadded 148-byte WireGuard handshake on that link — see
// chain/exposure_test.go, which measures exactly that.
func (h *HopConfig) exposureWarnings(segment string) []string {
	var out []string

	hasCheapCover := h.AWG.S1 > 0 || h.AWG.S2 > 0 || h.AWG.Jc > 0 || h.AWG.I1 != ""
	hasHeaders := h.AWG.H1 != "" || h.AWG.H4 != ""

	switch h.Transit {
	case TransitCensored:
		if !hasCheapCover {
			out = append(out, fmt.Sprintf(
				"hop %q crosses %s unwrapped, but has no handshake padding (s1/s2), no junk "+
					"(jc) and no signature packet (i1). Its handshake goes onto that link as "+
					"an unpadded %d-byte datagram followed by a %d-byte one, which is "+
					"WireGuard's most reliable fingerprint. s1-s3 cost no MTU at all — run "+
					"`awg-chain genprofile light`",
				h.Name, segment, device.MessageInitiationSize, device.MessageResponseSize))
		}
		if !hasHeaders {
			out = append(out, fmt.Sprintf(
				"hop %q crosses %s with WireGuard's own message type in the first four bytes "+
					"of every packet. Set h1-h4; they cost nothing",
				h.Name, segment))
		}

	case TransitWrapped:
		// Here — and only here — obfuscation really is invisible to a censor,
		// because a server-to-server tunnel covers the whole segment.
		if h.AWG.Jc > 0 {
			out = append(out, fmt.Sprintf(
				"hop %q declares %s wrapped, so jc=%d generates junk that no censor can see. "+
					"It costs bandwidth on every hop below and hides nothing",
				h.Name, segment, h.AWG.Jc))
		}
		if h.AWG.S4 > 0 {
			out = append(out, fmt.Sprintf(
				"hop %q declares %s wrapped, so s4=%d costs %d bytes of MTU on this hop and "+
					"every hop above it to hide packets nobody can measure",
				h.Name, segment, h.AWG.S4, h.AWG.S4))
		}

	case TransitTrusted:
		if h.AWG.S4 > 0 {
			out = append(out, fmt.Sprintf(
				"hop %q declares %s trusted, so s4=%d spends %d bytes of MTU on a link you "+
					"have said is not adversarial",
				h.Name, segment, h.AWG.S4, h.AWG.S4))
		}
	}

	return out
}
