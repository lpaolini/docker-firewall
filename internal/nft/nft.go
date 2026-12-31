// Package nft renders dfw's bridge table as nft text, applies it with the
// nft tool, and checks what the kernel holds against what was intended.
package nft

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"net"
	"net/netip"
	"os/exec"
	"slices"
	"strconv"
	"strings"
	"time"

	"dfw/internal/rules"
)

// Table identity and placement. Priority -150 runs after bridge conntrack
// (-200) and before br_netfilter (0), so chains see the addresses a container
// actually sends to, before Docker's NAT (gate test, questions 1 and 2).
const (
	Family   = "bridge"
	Table    = "fw"
	Priority = -150
)

// Path of the nft tool. Never looked up in $PATH.
var Path = "/usr/sbin/nft"

// Port is one of a container's veths, with the identity it may send as.
type Port struct {
	Ifindex int // host side of the veth
	MAC     net.HardwareAddr
	IPv4    netip.Addr   // invalid if none
	IPv6    netip.Addr   // invalid if none
	Subnet6 netip.Prefix // the on-link IPv6 subnet, if any
}

// Denied marks connections that a container's inbound chain refused, which are
// deleted when the table changes, so that ones it allows then can start.
const Denied = "0x40000000"

// LetOut and LetIn mark connections that the outbound chain of the container
// that started them accepted, and the inbound chain of the one they go to.
//
// That a connection is established doesn't show that: conntrack confirms what
// the host routes, such as to a published port, before the bridge sees it. The
// frame may then be dropped as its port is blocked or its source forged, or
// never sent, as when the container doesn't answer ARP. The container could
// still answer the connection.
const (
	LetOut = "0x20000000"
	LetIn  = "0x10000000"
)

// LinkLocal returns the EUI-64 link-local address the kernel derives from mac.
func LinkLocal(mac net.HardwareAddr) netip.Addr {
	b := [16]byte{0: 0xfe, 1: 0x80}
	if len(mac) == 6 {
		copy(b[8:], []byte{mac[0] ^ 2, mac[1], mac[2], 0xff, 0xfe, mac[3], mac[4], mac[5]})
	}
	return netip.AddrFrom16(b)
}

// Container is everything the table holds for one container.
type Container struct {
	ID      string // full hex ID
	Ports   []Port
	In, Out rules.Allow
	// Lines to count the new connections of, as dfw check shows them.
	CountIn, CountOut []Counted
}

// Counted is one line of dfw check: its text, and what it allows.
type Counted struct {
	Line  string
	Allow rules.Allow
}

// CounterName names the counter of one line of a container's chain dir ("in"
// or "out"), or of the chain's drops when line is "". Only a hash of the line
// goes into the table.
func CounterName(id, dir, line string) string {
	if line == "" {
		return Key(id) + "_" + dir + "_drop"
	}
	h := sha256.Sum256([]byte(line))
	return Key(id) + "_" + dir + "_" + hex.EncodeToString(h[:8])
}

// counters returns the names of a container's counters.
func counters(c Container) []string {
	var out []string
	for _, d := range []struct {
		dir   string
		lines []Counted
	}{{"out", c.CountOut}, {"in", c.CountIn}} {
		for _, l := range d.lines {
			out = append(out, CounterName(c.ID, d.dir, l.Line))
		}
		out = append(out, CounterName(c.ID, d.dir, ""))
	}
	return out
}

// Key is the container's prefix for chain and set names.
func Key(id string) string { return "c" + id[:16] }

// ValidID reports whether id is safe to use in names.
func ValidID(id string) bool {
	if len(id) < 16 {
		return false
	}
	_, err := hex.DecodeString(id[:16])
	return err == nil && strings.ToLower(id) == id
}

type set struct {
	name, typ string
	interval  bool
	elems     []string
}

// portSets returns the sets that hold every filtered port's identity, keyed
// by the port's interface index, so a frame can be checked only against the
// port it arrives on or leaves by. They are shared by all containers: one set
// of each kind for the whole table keeps its transaction small.
func portSets(t Ruleset) []set {
	mac := set{name: "port_mac", typ: "iface_index . ether_addr"}
	arp := set{name: "port_arp", typ: "iface_index . ether_addr . ipv4_addr"}
	ip4 := set{name: "port_ip4", typ: "iface_index . ipv4_addr"}
	ip6 := set{name: "port_ip6", typ: "iface_index . ipv6_addr"}
	nd := set{name: "port_nd", typ: "iface_index . ipv6_addr"}
	ndd := set{name: "port_ndd", typ: "iface_index . ipv6_addr", interval: true}
	for _, c := range t.Containers {
		for _, p := range c.Ports {
			i := strconv.Itoa(p.Ifindex)
			m := p.MAC.String()
			mac.elems = append(mac.elems, i+" . "+m)
			if p.IPv4.IsValid() {
				arp.elems = append(arp.elems, i+" . "+m+" . "+p.IPv4.String())
				ip4.elems = append(ip4.elems, i+" . "+p.IPv4.String())
			}
			// Neighbour discovery: as itself, to link-local and multicast
			// addresses, or on its own subnet. Never routed beyond the bridge.
			nd.elems = append(nd.elems, i+" . "+LinkLocal(p.MAC).String())
			ndd.elems = append(ndd.elems, i+" . fe80::/10", i+" . ff02::/16")
			if p.IPv6.IsValid() {
				ip6.elems = append(ip6.elems, i+" . "+p.IPv6.String())
				nd.elems = append(nd.elems, i+" . "+p.IPv6.String())
				if p.Subnet6.IsValid() {
					ndd.elems = append(ndd.elems, i+" . "+rules.PrefixRange(p.Subnet6).String())
				}
			}
		}
	}
	return []set{mac, arp, ip4, ip6, nd, ndd}
}

// sets returns a container's named sets in a fixed order: its allow-lists,
// leaving out the empty ones, which need no set and no rule.
func sets(c Container) []set {
	k := Key(c.ID)
	var out []set
	for _, s := range append(allowSets(k+"_o", c.Out), allowSets(k+"_i", c.In)...) {
		if len(s.elems) > 0 {
			out = append(out, s)
		}
	}
	return out
}

// AllowSetNames returns the names a container's allow sets have when they
// are in the table: only those that hold something are.
func AllowSetNames(id string) []string {
	var out []string
	for _, s := range append(allowSets(Key(id)+"_o", rules.Allow{}), allowSets(Key(id)+"_i", rules.Allow{})...) {
		out = append(out, s.name)
	}
	return out
}

// allowSets returns the sets that hold an allow-list, named prefix and a
// suffix, in the order of allowMatch.
func allowSets(prefix string, a rules.Allow) []set {
	any4, any6 := rules.Split(a.Any)
	icmp4, icmp6 := rules.Split(a.ICMP)
	const port = " . inet_proto . inet_service"
	ss := []set{
		{name: prefix + "4", typ: "ipv4_addr", elems: strs(any4, "")},
		{name: prefix + "4p", typ: "ipv4_addr" + port},
		{name: prefix + "6", typ: "ipv6_addr", elems: strs(any6, "")},
		{name: prefix + "6p", typ: "ipv6_addr" + port},
		{name: prefix + "4i", typ: "ipv4_addr", elems: strs(icmp4, "")},
		{name: prefix + "6i", typ: "ipv6_addr", elems: strs(icmp6, "")},
	}
	for _, pk := range portKeys(a) {
		v4, v6 := rules.Split(a.Ports[pk])
		suffix := " . " + rules.ProtoName(pk.Proto) + " . " + strconv.Itoa(int(pk.Port))
		ss[1].elems = append(ss[1].elems, strs(v4, suffix)...)
		ss[3].elems = append(ss[3].elems, strs(v6, suffix)...)
	}
	for i := range ss {
		ss[i].interval = true
	}
	return ss
}

func portKeys(a rules.Allow) []rules.PortKey {
	keys := slices.Collect(maps.Keys(a.Ports))
	slices.SortFunc(keys, func(a, b rules.PortKey) int {
		return int(a.Proto)<<16 + int(a.Port) - int(b.Proto)<<16 - int(b.Port)
	})
	return keys
}

// allowMatch matches a new connection against each of allowSets' sets: the
// first verb is the address field (daddr out, saddr in), the second the set.
// The :icmp sets allow pings: ICMP errors about a connection pass as related
// to it, so an echo request is the only ICMP message they need to start.
var allowMatch = []string{
	"ip %s %s",
	"ip %s . meta l4proto . th dport %s",
	"ip6 %s %s",
	"ip6 %s . meta l4proto . th dport %s",
	"icmp type echo-request ip %s %s",
	"icmpv6 type echo-request ip6 %s %s",
}

// inlineMax is the most addresses a counting rule matches one rule each.
// Beyond that, a rule matches them in an anonymous set. The kernel loads a
// rule without a set much faster: each anonymous set costs it a pass over
// the whole transaction and over the table's sets.
const inlineMax = 4

// countMatches returns the matches a counted line needs, by kind, family
// and, for ports, by protocol and port. Each set they use holds addresses
// only: a set that pairs ranges with ports costs the kernel far more to load.
// Resolve keeps a line's kinds disjoint, and its ranges of one kind too, so
// a packet meets at most one of them.
func countMatches(a rules.Allow, field string) []string {
	var out []string
	add := func(rs []rules.Range, format string, args ...any) {
		switch {
		case len(rs) == 0:
		case len(rs) <= inlineMax:
			for _, r := range rs {
				out = append(out, fmt.Sprintf(format, append([]any{field, r.String()}, args...)...))
			}
		default:
			out = append(out, fmt.Sprintf(format, append([]any{field, "{ " + strings.Join(strs(rs, ""), ", ") + " }"}, args...)...))
		}
	}
	for _, fam := range []struct {
		ip, icmp string
		v6       bool
	}{{"ip", "icmp", false}, {"ip6", "icmpv6", true}} {
		pick := func(rs []rules.Range) []rules.Range {
			v4, v6 := rules.Split(rs)
			if fam.v6 {
				return v6
			}
			return v4
		}
		add(pick(a.Any), fam.ip+" %s %s")
		for _, pk := range portKeys(a) {
			add(pick(a.Ports[pk]), fam.ip+" %s %s meta l4proto %s th dport %d", rules.ProtoName(pk.Proto), pk.Port)
		}
		add(pick(a.ICMP), fam.icmp+" type echo-request "+fam.ip+" %s %s")
	}
	return out
}

// allowRules returns the rules of c's chain dir for new connections: the
// rules counting each line, then the accepts.
//
// A connection stays new until its other end answers, so every packet of one
// that is never answered, such as one-way UDP, gets here. It is counted only
// while it lacks the mark that the accept below gives it: once.
func allowRules(c Container, dir string) []string {
	field, mark, a, lines := "daddr", LetOut, c.Out, c.CountOut
	if dir == "in" {
		field, mark, a, lines = "saddr", LetIn, c.In, c.CountIn
	}
	var out []string
	for _, l := range lines {
		for _, m := range countMatches(l.Allow, field) {
			out = append(out, "ct mark & "+mark+" == 0 "+m+" counter name "+CounterName(c.ID, dir, l.Line))
		}
	}
	for i, s := range allowSets(Key(c.ID)+"_"+dir[:1], a) {
		if len(s.elems) > 0 {
			out = append(out, fmt.Sprintf(allowMatch[i], field, "@"+s.name)+" ct mark set ct mark | "+mark+" accept")
		}
	}
	return out
}

func strs(rs []rules.Range, suffix string) []string {
	out := make([]string, len(rs))
	for i, r := range rs {
		out[i] = r.String() + suffix
	}
	return out
}

// Guard chains: the checks every container's chains start with, which don't
// depend on its rules. Each container's chain jumps to its guard first; the
// guard accepts or drops what the rules needn't judge, and returns only
// connections of the port's own IP addresses that they haven't judged yet
// (docs/how-it-works.md).
//
// A guard accepts the packets of a connection only if the port's own container
// let it through: out if it started it, else in. An established connection may
// lack that mark: it was tracked while the port was blocked, say, and the
// container sent on it before its peer did again. So the rules judge what the
// end that started it sends, as if it were new. Dropping that instead would
// block an allowed connection for as long as both ends keep trying. What the
// other end sends never passes unjudged.
const (
	guardOut   = "guard_out"
	guardIn    = "guard_in"
	relatedOut = "related_out"
)

// ARP and neighbour discovery pass without rules, so they are held to their
// plain size and can't carry data: ARP to its 28 bytes (46 with padding), ND
// to 24 bytes and one 8-byte link-layer address option.
var guards = map[string][]string{
	guardOut: {
		"ether type != { arp, ip, ip6 } drop",
		"iif . ether saddr != @port_mac drop",
		"ether type arp meta length <= 46 iif . arp saddr ether . arp saddr ip @port_arp accept",
		"ether type arp drop",
		"icmpv6 type nd-neighbor-solicit ip6 hoplimit 255 ip6 length <= 32 iif . ip6 saddr @port_nd iif . ip6 daddr @port_ndd accept",
		"icmpv6 type nd-neighbor-advert ip6 hoplimit 255 ip6 length <= 32 iif . ip6 saddr @port_nd iif . icmpv6 taddr @port_nd iif . ip6 daddr @port_ndd accept",
		"ether type ip iif . ip saddr != @port_ip4 drop",
		"ether type ip6 iif . ip6 saddr != @port_ip6 drop",
		letThrough("original", LetOut, "established"),
		letThrough("reply", LetIn, "established"),
		"ct mark & " + Denied + " != 0 drop",
		"ct state != { new, established } goto " + relatedOut,
		"ct direction reply drop",
	},
	guardIn: {
		"ether type != { arp, ip, ip6 } drop",
		"ether type arp accept",
		"icmpv6 type { nd-neighbor-solicit, nd-neighbor-advert } ip6 hoplimit 255 accept",
		// Frames flooded to every port must not reach the wrong container.
		"ether type ip oif . ip daddr != @port_ip4 drop",
		"ether type ip6 oif . ip6 daddr != @port_ip6 drop",
		letThrough("original", LetIn, "established,related"),
		letThrough("reply", LetOut, "established,related"),
		"ct mark & " + Denied + " != 0 drop",
		"ct state != { new, established } drop",
		"ct direction reply drop",
	},
}

// letThrough accepts one direction of the connections that have mark, and
// weren't refused since, in one of states. Most packets are of such a
// connection, so they meet these rules before the ones for the others.
func letThrough(direction, mark, states string) string {
	return "ct direction " + direction + " ct mark & (" + Denied + " | " + mark + ") == " + mark + " ct state " + states + " accept"
}

// relatedOutRules judge what a container sends that is neither new nor of an
// established connection: what conntrack relates to a connection (an ICMP
// error, or the first packet of a connection that a conntrack helper
// expected), and what it can't place, which is dropped.
//
// Conntrack relates an ICMP error to the connection of the packet it quotes,
// as sent by the end that received that packet, whoever sends it. So a
// container could send errors about a connection between two others, to make
// it fail or to reach an end that its rules don't let it reach. These rules
// accept what is related to a connection only if that end is the container:
// the address it has in the connection must be one of the port's own. Where
// an error goes is the kernel's check: conntrack relates one only if it is
// addressed to the sender of the quoted packet.
//
// The guard gets here with goto, so nothing returns to the container's rules,
// which would take it for a new connection.
var relatedOutRules = []string{
	sentBy("original", LetOut, "ip", "@port_ip4"),
	sentBy("reply", LetIn, "ip", "@port_ip4"),
	sentBy("original", LetOut, "ip6", "@port_ip6"),
	sentBy("reply", LetIn, "ip6", "@port_ip6"),
	"drop",
}

// sentBy accepts what goes in direction of a connection that has mark, if the
// end that sends in that direction has one of the port's own addresses.
func sentBy(direction, mark, family, set string) string {
	return "ct direction " + direction + " ct mark & " + mark + " != 0 iif . ct " + direction + " " + family + " saddr " + set + " accept"
}

// chains returns a container's two chains (docs/how-it-works.md).
func chains(c Container) (out, in []string) {
	out = append(append([]string{"jump " + guardOut}, allowRules(c, "out")...), "counter name "+CounterName(c.ID, "out", "")+" drop")
	in = append(append([]string{"jump " + guardIn}, allowRules(c, "in")...), "ct mark set ct mark | "+Denied+" counter name "+CounterName(c.ID, "in", "")+" drop")
	return out, in
}

var baseChains = []struct{ name, hook, dir, match string }{
	{"from_container", "prerouting", "out", "iif"},
	{"to_container", "postrouting", "in", "oif"},
}

// Ruleset is everything dfw's table holds.
type Ruleset struct {
	// Open lists the bridges dfw leaves alone: every bridge but the filtered
	// networks'. A veth on any other bridge is blocked unless a container's
	// chains claim it, so a bridge dfw hasn't seen yet starts out blocked.
	Open []string
	// Blocked lists veths that are always dropped: those of filtered
	// containers on other networks.
	Blocked    []int
	Containers []Container
	// Peers lists the addresses of every container on the filtered networks.
	// A container's frames reach its peers through the bridge, never through
	// the host, so a frame the host sends into a veth from one of these
	// addresses is spoofed: from_host drops it. Otherwise a LAN host could
	// send to a published port as a peer the inbound rules trust.
	Peers []netip.Addr
}

// ValidIfname reports whether name is a safe interface name to write into
// a ruleset.
func ValidIfname(name string) bool {
	if name == "" || len(name) > 15 {
		return false
	}
	for _, c := range name {
		if !(c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c == '-' || c == '_' || c == '.') {
			return false
		}
	}
	return true
}

func portMap(t Ruleset, dir string) []string {
	var els []string
	for _, c := range t.Containers {
		for _, p := range c.Ports {
			els = append(els, fmt.Sprintf("%d : jump %s_%s", p.Ifindex, Key(c.ID), dir))
		}
	}
	for _, i := range t.Blocked {
		els = append(els, fmt.Sprintf("%d : drop", i))
	}
	return els
}

// peerSets returns the sets from_host checks sources against.
func peerSets(t Ruleset) []set {
	var rs []rules.Range
	for _, a := range t.Peers {
		if a.IsValid() {
			rs = append(rs, rules.AddrRange(a.Unmap()))
		}
	}
	v4, v6 := rules.Split(rules.Normalize(rs))
	return []set{
		{name: "peers4", typ: "ipv4_addr", interval: true, elems: strs(v4, "")},
		{name: "peers6", typ: "ipv6_addr", interval: true, elems: strs(v6, "")},
	}
}

// fromHost is the chain for frames the host sends into a bridge: routed,
// such as to a published port, or its own.
var fromHost = []string{
	`oifname "veth*" ip saddr @peers4 counter drop`,
	`oifname "veth*" ip6 saddr @peers6 counter drop`,
}

func openBridges(t Ruleset) []string {
	var els []string
	for _, b := range t.Open {
		if ValidIfname(b) {
			els = append(els, `"`+b+`"`)
		}
	}
	return els
}

// Render returns one nft transaction that replaces the whole table. nft
// applies a file atomically, so packets see either the old table or the new
// one, never a gap.
func Render(t Ruleset) string {
	var b strings.Builder
	w := func(format string, a ...any) { fmt.Fprintf(&b, format, a...) }
	w("add table %s %s\ndelete table %s %s\ntable %s %s {\n", Family, Table, Family, Table, Family, Table)
	w("\tset open_bridges {\n\t\ttype ifname\n")
	writeElems(&b, openBridges(t))
	w("\t}\n")
	for _, s := range append(peerSets(t), portSets(t)...) {
		writeSet(&b, s)
	}
	for _, bc := range baseChains {
		w("\tmap %s_by_port {\n\t\ttype iface_index : verdict\n", bc.dir)
		writeElems(&b, portMap(t, bc.dir))
		w("\t}\n")
	}
	for _, bc := range baseChains {
		w("\tchain %s {\n\t\ttype filter hook %s priority %d; policy accept;\n", bc.name, bc.hook, Priority)
		w("\t\t%s vmap @%s_by_port\n", bc.match, bc.dir)
		w("\t\t%sname \"veth*\" meta %cbrname != @open_bridges counter drop\n\t}\n", bc.match, bc.match[0])
	}
	for _, g := range []string{guardOut, guardIn} {
		w("\tchain %s {\n", g)
		for _, r := range guards[g] {
			w("\t\t%s\n", r)
		}
		w("\t}\n")
	}
	w("\tchain %s {\n", relatedOut)
	for _, r := range relatedOutRules {
		w("\t\t%s\n", r)
	}
	w("\t}\n")
	w("\tchain from_host {\n\t\ttype filter hook output priority %d; policy accept;\n", Priority)
	for _, r := range fromHost {
		w("\t\t%s\n", r)
	}
	w("\t}\n")
	for _, c := range t.Containers {
		for _, n := range counters(c) {
			w("\tcounter %s { }\n", n)
		}
		for _, s := range sets(c) {
			writeSet(&b, s)
		}
		out, in := chains(c)
		for _, ch := range []struct {
			dir   string
			rules []string
		}{{"out", out}, {"in", in}} {
			w("\tchain %s_%s {\n", Key(c.ID), ch.dir)
			for _, r := range ch.rules {
				w("\t\t%s\n", r)
			}
			w("\t}\n")
		}
	}
	w("}\n")
	return b.String()
}

func writeSet(b *strings.Builder, s set) {
	fmt.Fprintf(b, "\tset %s {\n\t\ttype %s\n", s.name, s.typ)
	if s.interval {
		b.WriteString("\t\tflags interval\n")
	}
	writeElems(b, s.elems)
	b.WriteString("\t}\n")
}

func writeElems(b *strings.Builder, els []string) {
	if len(els) > 0 {
		fmt.Fprintf(b, "\t\telements = { %s }\n", strings.Join(els, ",\n\t\t\t     "))
	}
}

// ErrNoTable means the table doesn't exist.
var ErrNoTable = errors.New("table bridge fw does not exist")

func run(stdin string, args ...string) ([]byte, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, Path, args...)
	cmd.Stdin = strings.NewReader(stdin)
	var out, errb bytes.Buffer
	cmd.Stdout, cmd.Stderr = &out, &errb
	if err := cmd.Run(); err != nil {
		msg := strings.TrimSpace(errb.String())
		if strings.Contains(msg, "No such file or directory") && slices.Contains(args, "table") {
			return nil, ErrNoTable
		}
		return nil, fmt.Errorf("nft %s: %v: %s", strings.Join(args, " "), err, msg)
	}
	return out.Bytes(), nil
}

// Apply loads ruleset text as one transaction.
func Apply(text string) error {
	_, err := run(text, "-f", "-")
	return err
}

// Delete removes the table.
func Delete() error {
	_, err := run("", "delete", "table", Family, Table)
	return err
}

// Module is a kernel module the table needs that some kernels are built
// without (Raspberry Pi OS's, for one).
type Module struct {
	Name, Config string
	probe, err   string // a rule that needs it, and nft's error without it
}

var modules = []Module{
	{"nft_meta_bridge", "CONFIG_NFT_BRIDGE_META", `meta ibrname "x"`, "Operation not supported"},
	{"nf_conntrack_bridge", "CONFIG_NF_CONNTRACK_BRIDGE", "ct state new", "Protocol error"},
}

// Missing returns the modules the kernel lacks. nft -c has the kernel check a
// rule that needs each, then discards it, so nothing changes.
func Missing() ([]Module, error) {
	var miss []Module
	for _, m := range modules {
		_, err := run(fmt.Sprintf("table %s dfw_probe { chain c { %s accept; }; }\n", Family, m.probe), "-c", "-f", "-")
		switch {
		case err == nil:
		case strings.Contains(err.Error(), m.err):
			miss = append(miss, m)
		default:
			return nil, err
		}
	}
	return miss, nil
}

// State is the table as the kernel holds it.
type State struct {
	Chains   map[string]Chain
	Sets     map[string][]string // sets and maps: canonical elements, sorted
	Rules    string              // fingerprint of every rule, ignoring counters
	Counters map[string]uint64   // named counters: packets
}

// Marks reports whether the table marks the connections it lets through
// (LetOut, LetIn). The tables of versions up to 0.2.3 don't, and have no guard
// chains.
func (st *State) Marks() bool {
	_, ok := st.Chains[guardOut]
	return ok
}

// Chain is one chain's properties.
type Chain struct {
	Hook   string
	Prio   int
	Policy string
	Rules  int
}

// List reads the table from the kernel. ifnames maps interface names, which
// nft prints instead of indexes, back to indexes.
func List(ifnames map[string]int) (*State, error) {
	out, err := run("", "-j", "list", "table", Family, Table)
	if err != nil {
		return nil, err
	}
	return parseState(out, ifnames)
}

func parseState(js []byte, ifnames map[string]int) (*State, error) {
	var doc struct {
		Nftables []map[string]json.RawMessage `json:"nftables"`
	}
	if err := json.Unmarshal(js, &doc); err != nil {
		return nil, fmt.Errorf("parse nft json: %w", err)
	}
	st := &State{Chains: map[string]Chain{}, Sets: map[string][]string{}, Counters: map[string]uint64{}}
	h := sha256.New()
	for _, obj := range doc.Nftables {
		switch {
		case obj["chain"] != nil:
			var c struct {
				Name, Hook, Policy string
				Prio               int
			}
			if err := json.Unmarshal(obj["chain"], &c); err != nil {
				return nil, err
			}
			ch := st.Chains[c.Name]
			ch.Hook, ch.Prio, ch.Policy = c.Hook, c.Prio, c.Policy
			st.Chains[c.Name] = ch
		case obj["rule"] != nil:
			var r struct {
				Chain string
				Expr  any
			}
			if err := json.Unmarshal(obj["rule"], &r); err != nil {
				return nil, err
			}
			ch := st.Chains[r.Chain]
			ch.Rules++
			st.Chains[r.Chain] = ch
			b, _ := json.Marshal(stripCounters(r.Expr))
			fmt.Fprintf(h, "%s\x00%s\n", r.Chain, b)
		case obj["set"] != nil || obj["map"] != nil:
			raw := obj["set"]
			if raw == nil {
				raw = obj["map"]
			}
			var s struct {
				Name string
				Elem []any
			}
			if err := json.Unmarshal(raw, &s); err != nil {
				return nil, err
			}
			els := []string{}
			for _, e := range s.Elem {
				if n, ok := e.(string); ok && s.Name == "open_bridges" {
					els = append(els, `"`+n+`"`) // interface names, not indexes
				} else {
					els = append(els, canon(e, ifnames))
				}
			}
			slices.Sort(els)
			st.Sets[s.Name] = els
		case obj["counter"] != nil:
			var c struct {
				Name    string
				Packets uint64
			}
			if err := json.Unmarshal(obj["counter"], &c); err != nil {
				return nil, err
			}
			st.Counters[c.Name] = c.Packets
		}
	}
	st.Rules = hex.EncodeToString(h.Sum(nil))
	return st, nil
}

func stripCounters(v any) any {
	switch t := v.(type) {
	case map[string]any:
		for k, x := range t {
			if k == "counter" {
				t[k] = nil
			} else {
				t[k] = stripCounters(x)
			}
		}
	case []any:
		for i, x := range t {
			t[i] = stripCounters(x)
		}
	}
	return v
}

// canon renders a JSON set element in the same text form Render writes.
func canon(v any, ifnames map[string]int) string {
	switch t := v.(type) {
	case float64:
		return strconv.FormatInt(int64(t), 10)
	case string:
		if a, err := netip.ParseAddr(t); err == nil {
			return rules.AddrRange(a).String()
		}
		if i, ok := ifnames[t]; ok {
			return strconv.Itoa(i)
		}
		return t
	case []any: // map element: [key, verdict]
		if len(t) == 2 {
			if m, ok := t[1].(map[string]any); ok {
				for verdict, x := range m {
					tm, _ := x.(map[string]any)
					target, _ := tm["target"].(string)
					if target == "" {
						return canon(t[0], ifnames) + " : " + verdict
					}
					return canon(t[0], ifnames) + " : " + verdict + " " + target
				}
			}
		}
	case map[string]any:
		if x, ok := t["elem"]; ok {
			return canon(x.(map[string]any)["val"], ifnames)
		}
		if x, ok := t["concat"].([]any); ok {
			parts := make([]string, len(x))
			for i, p := range x {
				parts[i] = canon(p, ifnames)
			}
			// The middle one of three is a MAC or a protocol, never an
			// interface. nft gives a protocol's number where the system has
			// no /etc/protocols.
			if len(x) == 3 {
				switch m := x[1].(type) {
				case string:
					parts[1] = m
				case float64:
					parts[1] = rules.ProtoName(uint8(m))
				}
			}
			return strings.Join(parts, " . ")
		}
		if x, ok := t["prefix"].(map[string]any); ok {
			a, err := netip.ParseAddr(fmt.Sprint(x["addr"]))
			if err == nil {
				return rules.PrefixRange(netip.PrefixFrom(a, int(x["len"].(float64)))).String()
			}
		}
		if x, ok := t["range"].([]any); ok && len(x) == 2 {
			lo, err1 := netip.ParseAddr(fmt.Sprint(x[0]))
			hi, err2 := netip.ParseAddr(fmt.Sprint(x[1]))
			if err1 == nil && err2 == nil {
				return rules.Range{Lo: lo, Hi: hi}.String()
			}
		}
	}
	b, _ := json.Marshal(v)
	return string(b)
}

// Intended returns the state Render(t) should produce, apart from the rule
// fingerprint.
func Intended(t Ruleset) *State {
	st := &State{Chains: map[string]Chain{}, Sets: map[string][]string{}}
	open := openBridges(t)
	slices.Sort(open)
	st.Sets["open_bridges"] = append([]string{}, open...)
	for _, bc := range baseChains {
		st.Chains[bc.name] = Chain{Hook: bc.hook, Prio: Priority, Policy: "accept", Rules: 2}
		els := portMap(t, bc.dir)
		slices.Sort(els)
		st.Sets[bc.dir+"_by_port"] = append([]string{}, els...)
	}
	st.Chains["from_host"] = Chain{Hook: "output", Prio: Priority, Policy: "accept", Rules: len(fromHost)}
	addSets(st, peerSets(t))
	addSets(st, portSets(t))
	for _, g := range []string{guardOut, guardIn} {
		st.Chains[g] = Chain{Rules: len(guards[g])}
	}
	st.Chains[relatedOut] = Chain{Rules: len(relatedOutRules)}
	for _, c := range t.Containers {
		addSets(st, sets(c))
		out, in := chains(c)
		st.Chains[Key(c.ID)+"_out"] = Chain{Rules: len(out)}
		st.Chains[Key(c.ID)+"_in"] = Chain{Rules: len(in)}
	}
	return st
}

func addSets(st *State, ss []set) {
	for _, s := range ss {
		els := append([]string{}, s.elems...)
		slices.Sort(els)
		st.Sets[s.name] = els
	}
}

// Diff describes how have differs from want, ignoring the rule fingerprint.
// It returns "" when they match.
func Diff(want, have *State) string {
	var d []string
	for name, c := range want.Chains {
		if h, ok := have.Chains[name]; !ok {
			d = append(d, "missing chain "+name)
		} else if h != c {
			d = append(d, fmt.Sprintf("chain %s is %+v, want %+v", name, h, c))
		}
	}
	for name := range have.Chains {
		if _, ok := want.Chains[name]; !ok {
			d = append(d, "unexpected chain "+name)
		}
	}
	for name, els := range want.Sets {
		if h, ok := have.Sets[name]; !ok {
			d = append(d, "missing set "+name)
		} else if !slices.Equal(h, els) {
			d = append(d, fmt.Sprintf("set %s holds %v, want %v", name, h, els))
		}
	}
	for name := range have.Sets {
		if _, ok := want.Sets[name]; !ok {
			d = append(d, "unexpected set "+name)
		}
	}
	slices.Sort(d)
	return strings.Join(d, "; ")
}
