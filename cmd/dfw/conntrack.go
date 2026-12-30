package main

import (
	"context"
	"fmt"
	"maps"
	"net/netip"
	"os/exec"
	"strings"
	"time"

	"dfw/internal/nft"
	"dfw/internal/rules"
)

// conntrackPath is never looked up in $PATH.
var conntrackPath = "/usr/sbin/conntrack"

// ctDelete runs conntrack -D with the given filters. Finding nothing to
// delete is not an error.
func ctDelete(a netip.Addr, filters ...string) error {
	fam := "ipv4"
	if a.Is6() {
		fam = "ipv6"
	}
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	out, err := exec.CommandContext(ctx, conntrackPath, append([]string{"-D", "-f", fam}, filters...)...).CombinedOutput()
	if err != nil && !strings.Contains(string(out), " 0 flow entries") {
		return fmt.Errorf("conntrack -D %s: %v: %s", strings.Join(filters, " "), err, strings.TrimSpace(string(out)))
	}
	return nil
}

// cutAddr deletes every tracked connection to or from a.
func cutAddr(a netip.Addr) error {
	var first error
	for _, f := range []string{"--orig-src", "--orig-dst", "--reply-src", "--reply-dst"} {
		if err := ctDelete(a, f, a.String()); err != nil && first == nil {
			first = err
		}
	}
	return first
}

// cutPair deletes tracked connections between a and b in either direction.
func cutPair(a, b netip.Addr) error {
	var first error
	x, y := a.String(), b.String()
	for _, f := range [][]string{
		{"--orig-src", x, "--orig-dst", y}, {"--orig-src", y, "--orig-dst", x},
		{"--reply-src", x, "--reply-dst", y}, {"--reply-src", y, "--reply-dst", x},
	} {
		if err := ctDelete(a, f...); err != nil && first == nil {
			first = err
		}
	}
	return first
}

// cutRefused deletes every connection marked as refused (nft.Denied).
func cutRefused() error {
	var first error
	for _, a := range []netip.Addr{netip.IPv4Unspecified(), netip.IPv6Unspecified()} {
		if err := ctDelete(a, "--mark", nft.Denied+"/"+nft.Denied); err != nil && first == nil {
			first = err
		}
	}
	if first != nil {
		logf("error: %v; will retry", first)
	}
	return first
}

// cut deletes a's connections, and retries later if that fails.
func (r *runner) cut(a netip.Addr) {
	if err := cutAddr(a); err != nil {
		logf("error: %v; will retry", err)
		r.pending[a] = true
	}
}

func portAddrs(c nft.Container) []netip.Addr {
	var out []netip.Addr
	for _, p := range c.Ports {
		for _, a := range []netip.Addr{p.IPv4, p.IPv6} {
			if a.IsValid() {
				out = append(out, a)
			}
		}
	}
	return out
}

// pair is two addresses whose connections with each other are cut, the lower
// first.
type pair [2]netip.Addr

// revoked returns what to cut when the containers in old become those in next,
// both by ID: the addresses to cut every connection of, and the pairs of
// addresses to cut those between. Each connection is in it once, though both
// its ends lost it.
//
//   - An address its container no longer has is cut off.
//   - Between a container and a single address, or another container's, only
//     what they had with each other is cut. Containers often have adjacent
//     addresses, so those count one by one, not as the range they add up to.
//   - A container that lost any wider range is cut off, and what is still
//     allowed reconnects.
func revoked(old, next map[string]nft.Container) (map[netip.Addr]bool, map[pair]bool) {
	cut, pairs := map[netip.Addr]bool{}, map[pair]bool{}
	var known []rules.Range // the containers' addresses
	for id, c := range old {
		gone := map[netip.Addr]bool{}
		for _, a := range portAddrs(c) {
			known = append(known, rules.AddrRange(a))
			gone[a] = true
		}
		for _, a := range portAddrs(next[id]) {
			delete(gone, a)
		}
		maps.Copy(cut, gone)
	}
	for id, c := range old {
		n, ok := next[id]
		if !ok {
			continue
		}
		lost := append(rules.Removed(c.Out, n.Out), rules.Removed(c.In, n.In)...)
		if len(lost) == 0 {
			continue
		}
		var peers []netip.Addr
		for _, k := range known {
			if len(rules.Subtract([]rules.Range{k}, lost)) == 0 {
				peers = append(peers, k.Lo)
			}
		}
		var wide4, wide6 bool
		for _, x := range rules.Subtract(lost, known) {
			switch {
			case x.Lo == x.Hi:
				peers = append(peers, x.Lo)
			case x.Is4():
				wide4 = true
			default:
				wide6 = true
			}
		}
		for _, a := range portAddrs(n) {
			if a.Is4() && wide4 || !a.Is4() && wide6 {
				cut[a] = true
			}
			for _, b := range peers {
				switch {
				case a.Is4() != b.Is4() || a == b: // never peers
				case a.Less(b):
					pairs[pair{a, b}] = true
				default:
					pairs[pair{b, a}] = true
				}
			}
		}
	}
	maps.DeleteFunc(pairs, func(p pair, _ bool) bool { return cut[p[0]] || cut[p[1]] })
	return cut, pairs
}
