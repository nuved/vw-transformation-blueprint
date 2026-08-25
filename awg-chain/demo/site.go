// SPDX-License-Identifier: MIT

package demo

import (
	"fmt"
	"net/http"
	"sync/atomic"
)

// SiteHost is the name the demo site is published under. It resolves only
// inside the chain, from a DNS server on the far side of three tunnels.
const SiteHost = "demo.awgchain.internal"

// site is the web server standing in for whatever is reachable at the far end
// of the chain — a machine at home, on this demo's private network.
type site struct {
	requests atomic.Int64
}

func (s *site) handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		n := s.requests.Add(1)
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		w.Header().Set("X-Served-By", "awg-chain demo home server")
		fmt.Fprintf(w, page, r.RemoteAddr, r.Host, n)
	})
	// A payload larger than the exit MTU, to show that segmentation and
	// reassembly survive three layers of encapsulation rather than only the
	// small responses a handshake test would produce.
	mux.HandleFunc("/large", func(w http.ResponseWriter, _ *http.Request) {
		s.requests.Add(1)
		w.Header().Set("Content-Type", "application/octet-stream")
		block := make([]byte, 4096)
		for i := range block {
			block[i] = byte('a' + i%26)
		}
		for i := 0; i < 64; i++ { // 256 KB
			if _, err := w.Write(block); err != nil {
				return
			}
		}
	})
	return mux
}

const page = `<!doctype html>
<meta charset="utf-8">
<title>awg-chain demo</title>
<h1>It came through the chain.</h1>
<p>This page was served by a web server that has no host socket at all. It is
bound inside the network stack of the third AmneziaWG tunnel in a cascade, and
the only way to reach it is to traverse all three.</p>
<ul>
  <li>Your address, as this server sees it: <code>%s</code></li>
  <li>Host header: <code>%s</code></li>
  <li>Requests served: %d</li>
</ul>
`
