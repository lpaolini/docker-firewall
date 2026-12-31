package nft

import (
	"flag"
	"net"
	"net/netip"
	"os"
	"regexp"
	"slices"
	"strings"
	"testing"

	"dfw/internal/netlink"
	"dfw/internal/rules"
)

var update = flag.Bool("update", false, "rewrite golden files")

func sample() Ruleset {
	mac, _ := net.ParseMAC("02:42:0a:c9:fa:02")
	mac2, _ := net.ParseMAC("02:42:0a:c9:fb:02")
	env := rules.Env{
		Peers: []rules.Peer{{Name: "p-b-1", Service: "b",
			Addrs: []netip.Addr{netip.MustParseAddr("10.201.250.3"), netip.MustParseAddr("fd00:250::3")}}},
		HostAddrs: []netip.Addr{netip.MustParseAddr("10.0.2.15")},
		Gateways:  []netip.Addr{netip.MustParseAddr("10.201.250.1"), netip.MustParseAddr("fd00:250::1")},
		DNS:       []netip.Addr{netip.MustParseAddr("10.0.2.3")},
	}
	out, _ := rules.Parse("[b]:5432, 10.10.20.20, internet, [2001:db8::/32]:443/tcp, 10.20.0.0/16:icmp")
	in, _ := rules.Parse("[b]:8080/tcp, host:80, lan:icmp")
	// Counted as dfw check shows them: by the other end.
	count := func(es []rules.Entry, out bool, line string, idx ...int) Counted {
		var sel []rules.Entry
		for _, i := range idx {
			sel = append(sel, es[i])
		}
		return Counted{Line: line, Allow: rules.Resolve(sel, env, out)}
	}
	return Ruleset{Open: []string{"docker0", "br-0123456789ab"}, Blocked: []int{14}, Containers: []Container{
		{
			ID: "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
			Ports: []Port{
				{Ifindex: 11, MAC: mac, IPv4: netip.MustParseAddr("10.201.250.2"), IPv6: netip.MustParseAddr("fd00:250::2"),
					Subnet6: netip.MustParsePrefix("fd00:250::/64")},
				{Ifindex: 12, MAC: mac2, IPv4: netip.MustParseAddr("10.201.251.2")},
			},
			In: rules.Resolve(in, env, false), Out: rules.Resolve(out, env, true),
			CountOut: []Counted{count(out, true, "[b] 5432", 0), count(out, true, "internet any", 2),
				count(out, true, "2001:db8::/32 443/tcp", 3), count(out, true, "10.20.0.0/16 icmp", 4)},
			CountIn: []Counted{count(in, false, "[b] 8080/tcp", 0), count(in, false, "lan icmp", 2)},
		},
		{
			ID:    "fedcba9876543210fedcba9876543210fedcba9876543210fedcba9876543210",
			Ports: []Port{{Ifindex: 13, MAC: mac, IPv4: netip.MustParseAddr("10.201.250.9")}},
		},
	}, Peers: []netip.Addr{
		netip.MustParseAddr("10.201.250.2"), netip.MustParseAddr("fd00:250::2"), netip.MustParseAddr("10.201.251.2"),
		netip.MustParseAddr("10.201.250.9"), netip.MustParseAddr("10.201.250.3"), netip.MustParseAddr("fd00:250::3"),
	}}
}

func TestRenderGolden(t *testing.T) {
	for name, tb := range map[string]Ruleset{"base": {}, "sample": sample()} {
		got := Render(tb)
		path := "testdata/" + name + ".nft"
		if *update {
			if err := os.WriteFile(path, []byte(got), 0o644); err != nil {
				t.Fatal(err)
			}
		}
		want, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		if got != string(want) {
			t.Errorf("%s: Render differs from %s (run go test -update to accept):\n%s", name, path, got)
		}
		// The generated text must be valid for the real nft, when available.
		if os.Geteuid() == 0 {
			if _, err := os.Stat(Path); err == nil {
				if err := Check(got); err != nil {
					t.Errorf("%s: nft --check: %v", name, err)
				}
			}
		}
	}
}

// TestGeneration checks what dfw run relies on to skip reading the table: the
// ruleset's generation changes with every change to it, and with nothing
// else. It runs with the other kernel tests.
func TestGeneration(t *testing.T) {
	if os.Getenv("DFW_TEST_APPLY") != "1" {
		t.Skip("set DFW_TEST_APPLY=1 to load rules into the kernel")
	}
	defer Delete()
	gen := func() uint32 {
		g, err := netlink.NftGeneration()
		if err != nil {
			t.Fatal(err)
		}
		return g
	}
	text := Render(sample())
	if err := Apply(text); err != nil {
		t.Fatal(err)
	}
	was := gen()
	if _, err := List(nil); err != nil {
		t.Fatal(err)
	}
	if now := gen(); now != was {
		t.Errorf("reading the table changed the generation from %d to %d", was, now)
	}
	for _, change := range []struct {
		name string
		do   func() error
	}{
		{"loading the same table again", func() error { return Apply(text) }},
		{"adding a rule", func() error { return Apply("add rule bridge fw from_host accept\n") }},
		{"adding an element", func() error { return Apply("add element bridge fw open_bridges { br9 }\n") }},
		{"a change to another table", func() error { return Apply("add table ip other\ndelete table ip other\n") }},
		{"deleting the table", Delete},
	} {
		if err := change.do(); err != nil {
			t.Fatalf("%s: %v", change.name, err)
		}
		now := gen()
		if now == was {
			t.Errorf("%s left the generation at %d", change.name, was)
		}
		was = now
	}
}

// TestApplyAndVerify loads the sample into the kernel and reads it back.
// It changes the host's ruleset, so it runs only with DFW_TEST_APPLY=1 on
// a disposable machine.
func TestApplyAndVerify(t *testing.T) {
	if os.Getenv("DFW_TEST_APPLY") != "1" {
		t.Skip("set DFW_TEST_APPLY=1 to load rules into the kernel")
	}
	defer Delete()
	cs := sample()
	if err := Apply(Render(cs)); err != nil {
		t.Fatal(err)
	}
	// nft prints an index as the name of the host interface that has it,
	// as dfw run's callers map back through netlink.
	st, err := List(hostIfnames(t))
	if err != nil {
		t.Fatal(err)
	}
	if d := Diff(Intended(cs), st); d != "" {
		t.Fatalf("kernel differs from intent: %s", d)
	}
	// Changing one element must show up as a difference.
	if d := Diff(Intended(Ruleset{Open: cs.Open[1:], Blocked: cs.Blocked, Containers: cs.Containers}), st); d == "" {
		t.Fatal("Diff missed a changed bridge set")
	}
	cs.Containers[0].Out.Any = cs.Containers[0].Out.Any[1:]
	if d := Diff(Intended(cs), st); d == "" {
		t.Fatal("Diff missed a changed set")
	}
	fp := st.Rules
	if err := Apply("add rule bridge fw from_container accept\n"); err != nil {
		t.Fatal(err)
	}
	st2, _ := List(hostIfnames(t))
	if st2.Rules == fp || Diff(Intended(sample()), st2) == "" {
		t.Fatal("an added rule was not detected")
	}
}

// TestMissingErrors reads nft's errors as a Raspberry Pi OS 6.18 kernel gives
// them, from a stand-in nft, and treats any other failure as an error.
func TestMissingErrors(t *testing.T) {
	defer func(p string) { Path = p }(Path)
	fake := func(script string) {
		Path = t.TempDir() + "/nft"
		if err := os.WriteFile(Path, []byte("#!/bin/sh\nin=$(cat)\n"+script), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	fake(`case "$in" in
*ibrname*) echo 'Error: Could not process rule: Operation not supported' >&2; exit 1;;
*"ct state"*) echo 'Error: Could not process rule: Protocol error' >&2; exit 1;;
esac
`)
	miss, err := Missing()
	if err != nil || len(miss) != 2 || miss[0].Name != "nft_meta_bridge" || miss[1].Name != "nf_conntrack_bridge" {
		t.Fatalf("got %v, %v; want both modules missing", miss, err)
	}
	fake("echo 'Error: Could not process rule: Operation not permitted' >&2; exit 1\n")
	if miss, err := Missing(); err == nil {
		t.Fatalf("got %v and no error for a failure that isn't a missing module", miss)
	}
}

// TestMissing probes the kernel, which must have every module (Debian's and
// Ubuntu's do). It runs with the other kernel tests.
func TestMissing(t *testing.T) {
	if os.Getenv("DFW_TEST_APPLY") != "1" {
		t.Skip("set DFW_TEST_APPLY=1 to probe the kernel")
	}
	miss, err := Missing()
	if err != nil {
		t.Fatal(err)
	}
	if len(miss) > 0 {
		t.Fatalf("kernel lacks %v", miss)
	}
}

func hostIfnames(t *testing.T) map[string]int {
	ifs, err := net.Interfaces()
	if err != nil {
		t.Fatal(err)
	}
	m := map[string]int{}
	for _, i := range ifs {
		m[i.Name] = i.Index
	}
	return m
}

func TestValidID(t *testing.T) {
	for id, ok := range map[string]bool{
		"0123456789abcdef":  true,
		"0123456789abcde":   false,
		"0123456789ABCDEF":  false,
		"0123456789abcdeg0": false,
		"0123456789abcd;f":  false,
	} {
		if ValidID(id) != ok {
			t.Errorf("ValidID(%q) = %v", id, !ok)
		}
	}
}

func TestValidIfname(t *testing.T) {
	for name, ok := range map[string]bool{
		"docker0": true, "br-0123456789ab": true, "cni-podman0": true, "": false,
		"0123456789abcdef": false, `a"b`: false, "a b": false, "a}": false,
	} {
		if ValidIfname(name) != ok {
			t.Errorf("ValidIfname(%q) = %v", name, !ok)
		}
	}
	// Unsafe names are left out, so their bridge stays blocked.
	if r := Render(Ruleset{Open: []string{`x" accept`}}); strings.Contains(r, "accept\"") {
		t.Errorf("unsafe name rendered:\n%s", r)
	}
}

func TestLinkLocal(t *testing.T) {
	mac, _ := net.ParseMAC("02:42:0a:d2:00:05")
	if got := LinkLocal(mac).String(); got != "fe80::42:aff:fed2:5" {
		t.Errorf("LinkLocal = %s", got)
	}
}

// TestChainOrder locks in the ordering a container's chains depend on to be
// safe. A frame a container can put on the wire with CAP_NET_RAW (any
// ethertype, including an 802.1Q/802.1ad VLAN tag, any source MAC or IP) must
// meet a drop before any accept can let it out. nftables reads a VLAN tag's
// TPID as the ether type, so the first rule's ethertype allow-list drops
// tagged and other non-IP frames (verified against nft 1.1.3 in the bridge
// family). If these rules are ever reordered, a crafted frame could escape.
//
// A container's chains start by jumping to the guard chains, which hold the
// checks that don't depend on its rules; the guards return only connections
// from (or to) the port's own addresses that the rules haven't judged yet.
func TestChainOrder(t *testing.T) {
	out, in := chains(sample().Containers[0])
	if out[0] != "jump "+guardOut || in[0] != "jump "+guardIn {
		t.Fatalf("a container's chains don't start with the jump to their guard:\nout[0]=%q\nin[0]=%q", out[0], in[0])
	}
	for _, ch := range [][]string{out[1:], in[1:]} {
		for _, r := range ch {
			if strings.Contains(r, "jump") || strings.Contains(r, "goto") || strings.Contains(r, "return") {
				t.Errorf("a container's chain leaves it again after the guard: %q", r)
			}
		}
	}
	gout, gin := guards[guardOut], guards[guardIn]
	const ethDrop = "ether type != { arp, ip, ip6 } drop"
	if gout[0] != ethDrop || gin[0] != ethDrop {
		t.Fatalf("ethertype allow-list is not the first rule of both guards:\nout[0]=%q\nin[0]=%q", gout[0], gin[0])
	}
	// index reports the index of the first rule containing want, or -1.
	index := func(rules []string, want string) int {
		for i, r := range rules {
			if strings.Contains(r, want) {
				return i
			}
		}
		return -1
	}
	firstAccept := func(rules []string) int {
		for i, r := range rules {
			if strings.HasSuffix(r, " accept") {
				return i
			}
		}
		return len(rules)
	}
	// The out guard pins the source MAC before anything is accepted, so a
	// spoofed sender can't use even the ARP or ND accepts.
	if i := index(gout, "ether saddr != @"); i < 0 || i >= firstAccept(gout) {
		t.Errorf("out guard does not pin the source MAC (rule %d) before its first accept (rule %d)", i, firstAccept(gout))
	}
	// The source-address pins must precede every rule that accepts an IP
	// packet by its destination, so a container can't source traffic as a
	// peer. All of those are in the container's chain, after the guard; the
	// guard's own ND accepts match "iif . ip6 daddr" and are gated by their
	// own source set instead.
	for _, pin := range []string{"ip saddr != @", "ip6 saddr != @"} {
		if pi := index(gout, pin); pi < 0 {
			t.Errorf("out guard lacks the %q pin", pin)
		}
	}
	for i, r := range gout {
		if strings.HasSuffix(r, " accept") && !strings.HasSuffix(r, " ct state established accept") &&
			!strings.Contains(r, "@port_arp") && !strings.Contains(r, "@port_nd ") {
			t.Errorf("out guard accepts by something other than its own identity (rule %d): %q", i, r)
		}
	}
	// Counting rules only count: they must never decide a packet's fate. And
	// they count a connection once, while it lacks the mark their chain's
	// accept gives it: one that is never answered stays new, so every packet
	// of it gets to them.
	for mark, ch := range map[string][]string{LetOut: out[1 : len(out)-1], LetIn: in[1 : len(in)-1]} {
		for _, r := range ch {
			if !strings.Contains(r, "counter") {
				continue
			}
			if strings.HasSuffix(r, " accept") || strings.HasSuffix(r, " drop") {
				t.Errorf("counting rule has a verdict: %q", r)
			}
			if !strings.HasPrefix(r, "ct mark & "+mark+" == 0 ") {
				t.Errorf("counting rule counts every packet of a connection that isn't answered: %q", r)
			}
		}
	}
	// What a chain accepts gets that chain's mark, or its next packets are
	// dropped, and never the other's, or it would speak for the other end.
	for mark, ch := range map[string][]string{LetOut: out, LetIn: in} {
		n := 0
		for _, r := range ch {
			if strings.HasSuffix(r, " accept") {
				n++
				if !strings.HasSuffix(r, " ct mark set ct mark | "+mark+" accept") {
					t.Errorf("rule accepts without the mark %s: %q", mark, r)
				}
			}
		}
		if n == 0 {
			t.Errorf("the sample's chain with mark %s accepts nothing", mark)
		}
	}
	// A guard ends with what it does to connections. The packets of an
	// established one pass only with the mark of the port's own container:
	// let out if it started the connection, let in if it answers it. And only
	// if it wasn't refused since (that mark set), which is dropped. Only what
	// the end that started a connection sends may return to be judged by the
	// rules. A reply never may: the rules would take it for a new connection
	// the other way. What is related to a connection passes into a container
	// like the connection's own packets. What a container sends as related
	// goes to a chain of its own, whose rules no other packet meets.
	for name, g := range map[string]struct {
		rules            []string
		started, answers string // the mark each direction needs
		states, related  string
	}{"out": {gout, LetOut, LetIn, "established", "goto " + relatedOut}, "in": {gin, LetIn, LetOut, "established,related", "drop"}} {
		want := []string{
			"ct direction original ct mark & (" + Denied + " | " + g.started + ") == " + g.started + " ct state " + g.states + " accept",
			"ct direction reply ct mark & (" + Denied + " | " + g.answers + ") == " + g.answers + " ct state " + g.states + " accept",
			"ct mark & " + Denied + " != 0 drop",
			"ct state != { new, established } " + g.related,
			"ct direction reply drop",
		}
		if got := g.rules[len(g.rules)-len(want):]; !slices.Equal(got, want) {
			t.Errorf("%s guard ends with %q, want %q", name, got, want)
		}
		for _, r := range g.rules[:len(g.rules)-len(want)] {
			if strings.Contains(r, "ct ") {
				t.Errorf("%s guard looks at the connection before those: %q", name, r)
			}
		}
	}
	// Conntrack relates an ICMP error to the connection of the packet it
	// quotes, whoever sends it. So what a container sends as related passes
	// only if the connection has the mark of that direction and the end that
	// sends in that direction has one of the port's own addresses. Nothing
	// returns from there to the container's rules, which would take it for
	// a new connection.
	wantRelated := []string{
		"ct direction original ct mark & " + LetOut + " != 0 iif . ct original ip saddr @port_ip4 accept",
		"ct direction reply ct mark & " + LetIn + " != 0 iif . ct reply ip saddr @port_ip4 accept",
		"ct direction original ct mark & " + LetOut + " != 0 iif . ct original ip6 saddr @port_ip6 accept",
		"ct direction reply ct mark & " + LetIn + " != 0 iif . ct reply ip6 saddr @port_ip6 accept",
		"drop",
	}
	if !slices.Equal(relatedOutRules, wantRelated) {
		t.Errorf("the chain for what a container sends as related is %q, want %q", relatedOutRules, wantRelated)
	}
	if rendered := Render(sample()); !strings.Contains(rendered, "\tchain "+relatedOut+" {\n\t\t"+strings.Join(wantRelated, "\n\t\t")+"\n\t}\n") {
		t.Errorf("the table lacks the chain %s with those rules", relatedOut)
	}
	if n := Intended(sample()).Chains[relatedOut].Rules; n != len(wantRelated) {
		t.Errorf("the intended state counts %d rules in %s, want %d", n, relatedOut, len(wantRelated))
	}
	if LetOut == LetIn || LetOut == Denied || LetIn == Denied {
		t.Errorf("the marks %s, %s and %s aren't three", LetOut, LetIn, Denied)
	}
}

// TestMarks checks that a table of this version is known to mark what it lets
// through, and one of 0.2.3 not to: dfw run marks the connections open under
// such a table, once.
func TestMarks(t *testing.T) {
	if !Intended(Ruleset{}).Marks() {
		t.Error("the table doesn't count as marking the connections it lets through")
	}
	js, err := os.ReadFile("testdata/sample.json")
	if err != nil {
		t.Fatal(err)
	}
	if st, err := parseState(js, nil); err != nil || !st.Marks() {
		t.Errorf("the sample's listing doesn't count as marking: %v", err)
	}
	// As 0.2.3 lists a table with one container.
	old := `{"nftables": [{"chain": {"family": "bridge", "table": "fw", "name": "from_container", "hook": "prerouting", "prio": -150, "policy": "accept"}},
		{"chain": {"family": "bridge", "table": "fw", "name": "c0123456789abcdef_out"}},
		{"chain": {"family": "bridge", "table": "fw", "name": "c0123456789abcdef_in"}}]}`
	if st, err := parseState([]byte(old), nil); err != nil || st.Marks() {
		t.Errorf("a table of 0.2.3 counts as marking: %v", err)
	}
}

// TestCountingOnly checks that counting changes nothing else: without its
// line counters and the rules that count into them, the table is the one
// rendered without counting. TestChainOrder checks those rules have no verdict.
func TestCountingOnly(t *testing.T) {
	with, without := sample(), sample()
	for i := range without.Containers {
		without.Containers[i].CountIn, without.Containers[i].CountOut = nil, nil
	}
	re := regexp.MustCompile(`(?m)^\t(\t.* counter name |counter )c[0-9a-f]{16}_(in|out)_[0-9a-f]{16}( \{ \})?\n`)
	got := Render(with)
	if n := len(re.FindAllString(got, -1)); n != 6+15 {
		t.Fatalf("found %d line counters and counting rules, want 6+15", n)
	}
	if got, want := re.ReplaceAllString(got, ""), Render(without); got != want {
		t.Errorf("counting changed more than counting:\n%s", got)
	}
}

// Check validates ruleset text without applying it.
func Check(text string) error {
	_, err := run(text, "--check", "-f", "-")
	return err
}

// TestParseState checks that a real nft listing of the sample (recorded with
// nft 1.1.3: unshare -rn sh -c 'nft -f testdata/sample.nft &&
// nft -j list table bridge fw') reads back as intended, without root.
func TestParseState(t *testing.T) {
	js, err := os.ReadFile("testdata/sample.json")
	if err != nil {
		t.Fatal(err)
	}
	st, err := parseState(js, nil)
	if err != nil {
		t.Fatal(err)
	}
	if d := Diff(Intended(sample()), st); d != "" {
		t.Fatalf("listing differs from intent: %s", d)
	}
	// Without /etc/protocols, nft gives protocols by number. And an interface
	// may have a protocol's name.
	bare := strings.NewReplacer(`, "tcp", `, `, 6, `, `, "udp", `, `, 17, `).Replace(string(js))
	for _, js := range []string{string(js), bare} {
		st, err := parseState([]byte(js), map[string]int{"tcp": 77})
		if err != nil {
			t.Fatal(err)
		}
		if d := Diff(Intended(sample()), st); d != "" {
			t.Errorf("listing differs from intent: %s", d)
		}
	}
	if bare == string(js) {
		t.Fatal("the sample names no protocol")
	}
	for _, n := range counters(sample().Containers[0]) {
		if v, ok := st.Counters[n]; !ok || v != 0 {
			t.Errorf("counter %s reads %d, %v; want 0, true", n, v, ok)
		}
	}
	changed := sample()
	changed.Containers[0].Out.Any = changed.Containers[0].Out.Any[1:]
	if Diff(Intended(changed), st) == "" {
		t.Fatal("Diff missed a changed set")
	}
}
