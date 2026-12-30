package main

import (
	"fmt"
	"maps"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"dfw/internal/nft"
	"dfw/internal/rules"
)

// TestRevoked checks what is cut when the table changes: each connection that
// lost its permission once, and as few others as can be.
func TestRevoked(t *testing.T) {
	// "ID ADDR[+ADDR] > OUT" for each container, separated by "; ".
	parse := func(s string) map[string]nft.Container {
		m := map[string]nft.Container{}
		for i, x := range strings.Split(s, "; ") {
			head, out, _ := strings.Cut(x, ">")
			f := strings.Fields(head)
			c := nft.Container{ID: f[0]}
			for _, a := range strings.Split(f[1], "+") {
				p := nft.Port{Ifindex: i + 1}
				if ip := netip.MustParseAddr(a); ip.Is4() {
					p.IPv4 = ip
				} else {
					p.IPv6 = ip
				}
				c.Ports = append(c.Ports, p)
			}
			es, err := rules.Parse(out)
			if err != nil {
				t.Fatal(err)
			}
			c.Out = rules.Resolve(es, rules.Env{}, true)
			m[c.ID] = c
		}
		return m
	}
	for _, tc := range []struct{ why, old, next, want string }{
		{"nothing changed", "a 10.0.0.2 > 10.0.0.3:80; b 10.0.0.3", "a 10.0.0.2 > 10.0.0.3:80; b 10.0.0.3", ""},
		{"only gains", "a 10.0.0.2; b 10.0.0.3", "a 10.0.0.2 > 10.0.0.3; b 10.0.0.3", ""},
		{"one peer lost", "a 10.0.0.2 > 10.0.0.3, 1.1.1.1; b 10.0.0.3", "a 10.0.0.2 > 1.1.1.1; b 10.0.0.3", "10.0.0.2-10.0.0.3"},
		{"lost at both ends, cut once", "a 10.0.0.2 > 10.0.0.3; b 10.0.0.3 > 10.0.0.2", "a 10.0.0.2; b 10.0.0.3", "10.0.0.2-10.0.0.3"},
		{"peers with adjacent addresses: not all of a's", "a 10.0.0.2 > 10.0.0.3, 10.0.0.4, 1.1.1.1; b 10.0.0.3; c 10.0.0.4", "a 10.0.0.2 > 1.1.1.1; b 10.0.0.3; c 10.0.0.4", "10.0.0.2-10.0.0.3 10.0.0.2-10.0.0.4"},
		{"a peer gone: its address, once for all", "a 10.0.0.2 > 10.0.0.4; b 10.0.0.3 > 10.0.0.4; c 10.0.0.4", "a 10.0.0.2; b 10.0.0.3", "10.0.0.4"},
		{"a peer back at another address", "a 10.0.0.2 > 10.0.0.4; c 10.0.0.4", "a 10.0.0.2 > 10.0.0.5; c 10.0.0.5", "10.0.0.4"},
		{"a subnet lost", "a 10.0.0.2+fd00::2 > 10.9.0.0/16, 10.0.0.3; b 10.0.0.3", "a 10.0.0.2+fd00::2; b 10.0.0.3", "10.0.0.2"},
		{"a range next to a peer lost", "a 10.0.0.2 > 10.0.0.3-10.0.0.9; b 10.0.0.3", "a 10.0.0.2; b 10.0.0.3", "10.0.0.2"},
		{"an address outside, by family", "a 10.0.0.2+fd00::2 > 1.1.1.1, 2001:db8::1", "a 10.0.0.2+fd00::2", "1.1.1.1-10.0.0.2 2001:db8::1-fd00::2"},
		{"a family it doesn't have", "a 10.0.0.2 > 2001:db8::/32", "a 10.0.0.2", ""},
		{"one port of two", "a 10.0.0.2 > 1.1.1.1:80, 1.1.1.1:81", "a 10.0.0.2 > 1.1.1.1:80", "1.1.1.1-10.0.0.2"},
	} {
		cut, pairs := revoked(parse(tc.old), parse(tc.next))
		var got []string
		for a := range maps.Keys(cut) {
			got = append(got, a.String())
		}
		for p := range pairs {
			got = append(got, fmt.Sprintf("%s-%s", p[0], p[1]))
		}
		slices.Sort(got)
		if g := strings.Join(got, " "); g != tc.want {
			t.Errorf("%s: cut %q, want %q", tc.why, g, tc.want)
		}
	}
}

// TestCutAddrs checks that only addresses with connections are cut, wherever
// they are in one, and that none counts as cut if the listing can't be read.
func TestCutAddrs(t *testing.T) {
	defer func(p string) { conntrackPath = p }(conntrackPath)
	const (
		v4   = "tcp      6 299 ESTABLISHED src=10.0.0.1 dst=192.0.2.1 sport=5 dport=80 src=10.0.0.2 dst=10.0.0.3 sport=80 dport=5 [ASSURED] mark=0 use=1"
		ping = "icmp     1 29 src=10.0.0.4 dst=10.0.0.40 type=8 code=0 id=1 [UNREPLIED] src=10.0.0.40 dst=10.0.0.4 type=0 code=0 id=1 mark=0 use=1"
		v6   = "udp      17 29 src=fd00:0000:0000:0000:0000:0000:0000:0001 dst=fd00::9 sport=5 dport=80 src=fd00::9 dst=fd00::1 sport=80 dport=5 mark=0 use=1"
	)
	addrs := map[netip.Addr]bool{}
	for _, a := range []string{"10.0.0.1", "10.0.0.2", "10.0.0.3", "10.0.0.4", "10.0.0.5", "fd00::1", "fd00::2"} {
		addrs[netip.MustParseAddr(a)] = true
	}
	for _, tc := range []struct{ name, ipv4, ipv6, cut, failed string }{
		{"some have connections", "echo '" + v4 + "'; echo '" + ping + "'", "echo '" + v6 + "'", "10.0.0.1 10.0.0.2 10.0.0.3 10.0.0.4 fd00::1", ""},
		{"none has", "true", "true", "", ""},
		{"the listing fails", "echo '" + v4 + "'; exit 1", "echo '" + v6 + "'", "fd00::1", "10.0.0.1 10.0.0.2 10.0.0.3 10.0.0.4 10.0.0.5"},
		{"a line can't be read", "echo '" + v4 + "'", "echo 'udp from fd00::1'; echo '" + v6 + "'", "10.0.0.1 10.0.0.2 10.0.0.3", "fd00::1 fd00::2"},
		{"a cut fails", "echo '" + ping + "'; touch $0.down", "true", "10.0.0.4", "10.0.0.4"},
	} {
		dir := t.TempDir()
		conntrackPath = filepath.Join(dir, "conntrack")
		cuts := filepath.Join(dir, "cuts")
		script := "#!/bin/sh\ncase \"$1 $3\" in\n'-L ipv4') " + tc.ipv4 + ";;\n'-L ipv6') " + tc.ipv6 + ";;\n*) echo \"$5\" >>" + cuts + "; ! [ -e $0.down ];;\nesac\n"
		if err := os.WriteFile(conntrackPath, []byte(script), 0o755); err != nil {
			t.Fatal(err)
		}
		var failed []string
		for a := range cutAddrs(addrs) {
			failed = append(failed, a.String())
		}
		slices.Sort(failed)
		if got := strings.Join(failed, " "); got != tc.failed {
			t.Errorf("%s: failed for %q, want %q", tc.name, got, tc.failed)
		}
		b, _ := os.ReadFile(cuts)
		cut := strings.Fields(string(b))
		slices.Sort(cut)
		if got := strings.Join(slices.Compact(cut), " "); got != tc.cut {
			t.Errorf("%s: cut %q, want %q", tc.name, got, tc.cut)
		}
	}
}

// TestMarkOpen checks that the connections of the addresses that have any get
// both marks, by the two places a container's own address has in one, and that
// a listing or an update that fails is reported, but not one that finds none.
func TestMarkOpen(t *testing.T) {
	defer func(p string) { conntrackPath = p }(conntrackPath)
	const (
		out = "tcp      6 299 ESTABLISHED src=10.0.0.1 dst=192.0.2.1 sport=5 dport=80 src=192.0.2.1 dst=198.51.100.1 sport=80 dport=5 [ASSURED] mark=0 use=1"
		in  = "udp      17 29 src=192.0.2.1 dst=198.51.100.1 sport=5 dport=80 src=10.0.0.2 dst=192.0.2.1 sport=80 dport=5 mark=0 use=1"
		v6  = "udp      17 29 src=fd00::1 dst=fd00::9 sport=5 dport=80 src=fd00::9 dst=fd00::1 sport=80 dport=5 mark=0 use=1"
	)
	addrs := map[netip.Addr]bool{}
	for _, a := range []string{"10.0.0.1", "10.0.0.2", "10.0.0.3", "fd00::1"} {
		addrs[netip.MustParseAddr(a)] = true
	}
	const none = `echo "conntrack v1.4.8 (conntrack-tools): 0 flow entries have been updated." >&2; exit 1`
	for _, tc := range []struct {
		name, list, update string
		marked             string
		fails              bool
	}{
		{"some have connections", "echo '" + out + "'; echo '" + in + "'", "true", "ipv4:10.0.0.1 ipv4:10.0.0.2 ipv6:fd00::1", false},
		{"an update finds none", "echo '" + out + "'", none, "ipv4:10.0.0.1 ipv6:fd00::1", false},
		{"an update fails", "echo '" + out + "'", "exit 1", "ipv4:10.0.0.1 ipv6:fd00::1", true},
		{"the listing fails", "exit 1", "true", "ipv6:fd00::1", true},
	} {
		dir := t.TempDir()
		conntrackPath = filepath.Join(dir, "conntrack")
		calls := filepath.Join(dir, "calls")
		script := "#!/bin/sh\ncase \"$1 $3\" in\n'-L ipv4') " + tc.list + ";;\n'-L ipv6') echo '" + v6 + "';;\n*) echo \"$*\" >>" + calls + "; " + tc.update + ";;\nesac\n"
		if err := os.WriteFile(conntrackPath, []byte(script), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := markOpen(addrs); (err != nil) != tc.fails {
			t.Errorf("%s: markOpen returned %v, want an error: %v", tc.name, err, tc.fails)
		}
		var want []string
		for _, m := range strings.Fields(tc.marked) {
			fam, a, _ := strings.Cut(m, ":")
			for _, f := range []string{"--orig-src", "--reply-src"} {
				want = append(want, "-U -f "+fam+" "+f+" "+a+" --mark 0x30000000/0x30000000")
			}
		}
		b, _ := os.ReadFile(calls)
		got := strings.Split(strings.TrimSpace(string(b)), "\n")
		slices.Sort(got)
		slices.Sort(want)
		if !slices.Equal(got, want) {
			t.Errorf("%s: ran conntrack %q, want %q", tc.name, got, want)
		}
	}
	conntrackPath = filepath.Join(t.TempDir(), "none")
	if err := markOpen(nil); err != nil {
		t.Errorf("markOpen of no address ran conntrack: %v", err)
	}
}
