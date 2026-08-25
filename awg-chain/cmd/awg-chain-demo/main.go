// SPDX-License-Identifier: MIT

// Command awg-chain-demo runs a complete three-hop cascade in one process and
// fetches a website through it, so the whole path can be seen working without
// three servers in three countries.
package main

import (
	"context"
	"fmt"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"github.com/nuved/awg-chain/demo"
)

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	ctx, cancel := context.WithTimeout(ctx, 3*time.Minute)
	defer cancel()

	res, err := demo.Run(ctx, os.Stdout)
	if err != nil {
		fmt.Fprintf(os.Stderr, "\nawg-chain-demo: %v\n", err)
		os.Exit(1)
	}

	fmt.Printf("%s\n\n", res.Status)
	fmt.Println(strings.TrimRight(res.Body, "\n"))
	fmt.Printf("\nalso fetched %d bytes over a %d-byte exit MTU, so %d packets had to be\n",
		res.LargeBytes, res.MTUPlan.ExitMTU, res.LargeBytes/res.MTUPlan.ExitMTU)
	fmt.Println("segmented, encrypted three times, and reassembled.")

	fmt.Printf("\nhops with a socket on this host: %d (%s)\n",
		len(res.HostSocketHops), strings.Join(res.HostSocketHops, ", "))
	fmt.Printf("hops that can only send through the hop below: %d (%s)\n",
		len(res.InTunnelHops), strings.Join(res.InTunnelHops, ", "))
	fmt.Println("\nAn observer on this host's network saw one UDP flow to one address.")
}
