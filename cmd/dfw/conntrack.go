package main

import (
	"bufio"
	"bytes"
	"context"
	"fmt"
	"maps"
	"net/netip"
	"os/exec"
	"strconv"
	"strings"
	"time"

	"dfw/internal/nft"
	"dfw/internal/rules"
)

// conntrackPath is never looked up in $PATH.
var conntrackPath = "/usr/sbin/conntrack"

// family is a's address family, as conntrack names it.
func family(a netip.Addr) string {
	if a.Is6() {
		return "ipv6"
	}
	return "ipv4"
}

// ctDelete runs conntrack -D with the given filters. Finding nothing to
// delete is not an error.
func ctDelete(a netip.Addr, filters ...string) error { return conntrack("-D", a, filters...) }

// conntrack runs conntrack -D or -U on the connections of a's family that
// match args. Finding none is not an error.
func conntrack(op string, a netip.Addr, args ...string) error {
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	out, err := exec.CommandContext(ctx, conntrackPath, append([]string{op, "-f", family(a)}, args...)...).CombinedOutput()
	if err != nil && !strings.Contains(string(out), " 0 flow entries") {
		return fmt.Errorf("conntrack %s %s: %v: %s", op, strings.Join(args, " "), err, strings.TrimSpace(string(out)))
	}
	return nil
}

// markOpen marks every tracked connection of addrs as let through by its
// containers' rules, out and in, and returns why it couldn't, if so. It is for
// the connections that a table without these marks let through.
//
// A connection that a container started has its address as the source of the
// original direction, and one that it answers, of the reply direction, whatever
// NAT does to the other addresses. Like a cut, this lists the connections once
// and then goes only through those of the addresses that have any.
func markOpen(addrs map[netip.Addr]bool) error {
	out, _ := strconv.ParseUint(nft.LetOut, 0, 32)
	in, _ := strconv.ParseUint(nft.LetIn, 0, 32)
	both := fmt.Sprintf("%#x", out|in)
	fams := map[string]bool{}
	for a := range addrs {
		fams[family(a)] = true
	}
	var first error
	for fam := range fams {
		found, err := tracked(fam, addrs)
		if err != nil && first == nil {
			first = err
		}
		for a := range found {
			for _, f := range []string{"--orig-src", "--reply-src"} {
				if err := conntrack("-U", a, f, a.String(), "--mark", both+"/"+both); err != nil && first == nil {
					first = err
				}
			}
		}
	}
	return first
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

// cutAddrs deletes every tracked connection to or from any of addrs, and
// returns the addresses it failed for, with why.
//
// Each conntrack -D reads all tracked connections, however few it deletes, and
// cutAddr runs four of them. So this lists them once, and cuts only the
// addresses it finds. A connection that starts after the listing isn't cut,
// just as one that started after conntrack -D had run never was: the rules in
// the table by then judge it.
func cutAddrs(addrs map[netip.Addr]bool) map[netip.Addr]error {
	byFamily := map[string][]netip.Addr{}
	for a := range addrs {
		byFamily[family(a)] = append(byFamily[family(a)], a)
	}
	failed := map[netip.Addr]error{}
	for fam, as := range byFamily {
		found, listErr := tracked(fam, addrs)
		for _, a := range as {
			err := listErr
			if found[a] {
				err = cutAddr(a)
			}
			if err != nil {
				failed[a] = err
			}
		}
	}
	return failed
}

// tracked returns which of addrs have tracked connections of a family. It fails
// if it can't read any of the listing, so that no connection is overlooked.
func tracked(fam string, addrs map[netip.Addr]bool) (map[netip.Addr]bool, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, conntrackPath, "-L", "-f", fam)
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	out, err := cmd.StdoutPipe()
	if err != nil {
		return nil, err
	}
	if err := cmd.Start(); err != nil {
		return nil, err
	}
	found := map[netip.Addr]bool{}
	var bad error
	lines := bufio.NewScanner(out)
	for lines.Scan() {
		n := 0 // a line has the source and destination of both directions
		for _, f := range strings.Fields(lines.Text()) {
			if k, v, _ := strings.Cut(f, "="); k == "src" || k == "dst" {
				if a, err := netip.ParseAddr(v); err == nil {
					n++
					if addrs[a] {
						found[a] = true
					}
				}
			}
		}
		if n != 4 {
			bad = fmt.Errorf("can't read %q", lines.Text())
		}
	}
	if err := cmd.Wait(); err != nil {
		return nil, fmt.Errorf("conntrack -L: %v: %s", err, strings.TrimSpace(stderr.String()))
	}
	if bad == nil {
		bad = lines.Err()
	}
	if bad != nil {
		return nil, fmt.Errorf("conntrack -L: %w", bad)
	}
	return found, nil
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

// cut deletes the connections of addrs, and retries later those that fail.
func (r *runner) cut(addrs map[netip.Addr]bool) {
	for a, err := range cutAddrs(addrs) {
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
