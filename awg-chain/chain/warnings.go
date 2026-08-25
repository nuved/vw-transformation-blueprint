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
		isIngress := i == 0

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

		if !isIngress {
			// Junk and signature packets exist to confuse an observer on the
			// path. Above hop 0 there is no such observer — the packets are
			// inside an encrypted tunnel — so they buy nothing and cost real
			// bandwidth on a link that is already the chain's bottleneck.
			if h.AWG.Jc > 0 {
				out = append(out, fmt.Sprintf(
					"hop %q: jc=%d generates junk inside an encrypted tunnel, where no censor "+
						"can see it. It costs bandwidth on every hop below and hides nothing; "+
						"put junk on hop %q instead",
					h.Name, h.AWG.Jc, c.Hops[0].Name))
			}
			if h.AWG.I1 != "" || h.AWG.I2 != "" || h.AWG.I3 != "" ||
				h.AWG.I4 != "" || h.AWG.I5 != "" {
				out = append(out, fmt.Sprintf(
					"hop %q: signature packets (i1-i5) are only visible to an observer on the "+
						"path. Inside a tunnel they cost bandwidth and hide nothing",
					h.Name))
			}
			if h.AWG.HeaderProtectionKey != "" {
				out = append(out, fmt.Sprintf(
					"hop %q: header protection defends the packet headers a censor can read. "+
						"This hop's headers are already ciphertext to anyone outside the chain",
					h.Name))
			}
		}

		if isIngress && h.AWG.Jc == 0 && h.AWG.I1 == "" && h.AWG.HeaderProtectionKey == "" {
			out = append(out, fmt.Sprintf(
				"hop %q faces the censored network but has no junk packets, no signature "+
					"packets and no header protection. It is the only hop an observer can "+
					"see; obfuscation belongs here if anywhere",
				h.Name))
		}
	}

	if c.Exit.Mode == ExitTUN {
		out = append(out, "exit.mode is tun: the first hop's own UDP must be excluded "+
			"from the default route you install, or it will be routed back into the "+
			"tunnel it creates. Set a fwmark and an ip rule — see docs/EXIT-MODES.md")
	}

	return out
}
