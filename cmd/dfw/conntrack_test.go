package main

import (
	"fmt"
	"maps"
	"net/netip"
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
