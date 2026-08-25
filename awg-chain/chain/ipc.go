// SPDX-License-Identifier: MIT

package chain

import (
	"fmt"
	"net/netip"
	"strconv"
	"strings"
)

// ipcString renders one hop as an AmneziaWG UAPI configuration.
//
// endpoint is passed in already resolved to an ip:port, because for every hop
// above the first the name must be resolved inside the tunnel below rather than
// by the host resolver — see resolveEndpoint.
func (h *HopConfig) ipcString(endpoint netip.AddrPort, listenPort uint16) (string, error) {
	var b strings.Builder

	priv, err := decodeKey(h.PrivateKey)
	if err != nil {
		return "", fmt.Errorf("hop %q: private_key: %w", h.Name, err)
	}
	fmt.Fprintf(&b, "private_key=%s\n", priv)
	fmt.Fprintf(&b, "listen_port=%d\n", listenPort)

	if err := h.AWG.writeIPC(&b); err != nil {
		return "", fmt.Errorf("hop %q: %w", h.Name, err)
	}

	pub, err := decodeKey(h.Peer.PublicKey)
	if err != nil {
		return "", fmt.Errorf("hop %q: peer.public_key: %w", h.Name, err)
	}
	fmt.Fprintf(&b, "public_key=%s\n", pub)

	if h.Peer.PresharedKey != "" {
		psk, err := decodeKey(h.Peer.PresharedKey)
		if err != nil {
			return "", fmt.Errorf("hop %q: peer.preshared_key: %w", h.Name, err)
		}
		fmt.Fprintf(&b, "preshared_key=%s\n", psk)
	}

	fmt.Fprintf(&b, "endpoint=%s\n", endpoint.String())

	if _, hi, err := parseUintRange(h.Peer.PersistentKeepalive); err == nil && hi > 0 {
		fmt.Fprintf(&b, "persistent_keepalive_interval=%s\n", h.Peer.PersistentKeepalive)
	}

	allowed, err := h.allowedIPs()
	if err != nil {
		return "", fmt.Errorf("hop %q: %w", h.Name, err)
	}
	for _, p := range allowed {
		fmt.Fprintf(&b, "allowed_ip=%s\n", p.String())
	}

	return b.String(), nil
}

func (a *AWGConfig) writeIPC(b *strings.Builder) error {
	writeInt := func(key string, v int) {
		if v != 0 {
			b.WriteString(key)
			b.WriteByte('=')
			b.WriteString(strconv.Itoa(v))
			b.WriteByte('\n')
		}
	}
	writeStr := func(key, v string) {
		if v != "" {
			b.WriteString(key)
			b.WriteByte('=')
			b.WriteString(v)
			b.WriteByte('\n')
		}
	}

	writeInt("jc", a.Jc)
	writeInt("jmin", a.Jmin)
	writeInt("jmax", a.Jmax)
	writeInt("s1", a.S1)
	writeInt("s2", a.S2)
	writeInt("s3", a.S3)
	writeInt("s4", a.S4)

	writeStr("h1", a.H1)
	writeStr("h2", a.H2)
	writeStr("h3", a.H3)
	writeStr("h4", a.H4)

	writeStr("i1", a.I1)
	writeStr("i2", a.I2)
	writeStr("i3", a.I3)
	writeStr("i4", a.I4)
	writeStr("i5", a.I5)

	if a.HeaderProtectionKey != "" {
		// The device parses this key as hex; decodeKey normalises the base64
		// form people copy out of an Amnezia config.
		hpk, err := decodeKey(a.HeaderProtectionKey)
		if err != nil {
			return fmt.Errorf("awg.header_protection_key: %w", err)
		}
		writeStr("header_protection_key", hpk)
	}

	writeStr("content_padding_addition", a.ContentPaddingAddition)
	writeStr("rekey_after_time", a.RekeyAfterTime)
	writeStr("rekey_timeout", a.RekeyTimeout)
	writeStr("reject_after_time", a.RejectAfterTime)
	writeStr("keepalive_timeout", a.KeepaliveTimeout)
	writeStr("max_handshake_attempts", a.MaxHandshakeAttempts)

	if a.RandomTrailers != nil {
		writeStr("random_trailers", strconv.FormatBool(*a.RandomTrailers))
	}
	if a.DisableCookies != nil {
		writeStr("disable_cookies", strconv.FormatBool(*a.DisableCookies))
	}
	return nil
}
