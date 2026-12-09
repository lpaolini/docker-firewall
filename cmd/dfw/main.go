// Command dfw filters the traffic of the containers on chosen Docker networks,
// with allow rules from /etc/dfw/rules. See README.md.
package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"log"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"time"

	"dfw/internal/docker"
	"dfw/internal/netlink"
	"dfw/internal/nft"
	"dfw/internal/rules"
)

var (
	version    = "dev"
	dockerSock = "/var/run/docker.sock"
	dropIn     = "/etc/systemd/system/docker.service.d/dfw.conf"
	systemctl  = "/usr/bin/systemctl"
)

const dropInText = `# Written by "dfw enable"; removed by "dfw disable".
# Loads dfw's base table before Docker starts, so no container is ever
# unfiltered. If it fails, Docker does not start.
[Unit]
After=nftables.service

[Service]
ExecStartPre=/usr/sbin/dfw init
`

const usage = `usage: dfw <command>

  check [FILE]   check the rules in a specified file or all
  diff [FILE]    show what apply would change
  apply          apply all rules
  enable         start filtering
  disable        stop filtering
  version        print the version

See dfw(8).
`

func logf(format string, a ...any) { log.Printf(format, a...) }

func main() {
	log.SetFlags(0)
	if len(os.Args) < 2 {
		fmt.Fprint(os.Stderr, usage)
		os.Exit(2)
	}
	cmd, args := os.Args[1], os.Args[2:]
	fs := flag.NewFlagSet(cmd, flag.ExitOnError)
	fs.Usage = func() { fmt.Fprint(os.Stderr, usage) }
	_ = fs.Parse(args)
	if fs.NArg() > 1 || fs.NArg() == 1 && cmd != "check" && cmd != "diff" {
		fs.Usage()
		os.Exit(2)
	}
	var err error
	switch cmd {
	case "run":
		err = cmdRun()
	case "init":
		err = cmdInit()
	case "check":
		var errs int
		if errs, _, err = cmdCheck(fs.Arg(0), true); err == nil && errs > 0 {
			os.Exit(1)
		}
	case "diff":
		err = cmdDiff(fs.Arg(0))
	case "enable":
		err = cmdEnable()
	case "apply":
		err = cmdApply()
	case "disable":
		err = cmdDisable()
	case "active":
		if !isActive() {
			os.Exit(1)
		}
	case "version":
		fmt.Println(version)
	default:
		fs.Usage()
		os.Exit(2)
	}
	if err != nil {
		logf("error: %v", err)
		os.Exit(1)
	}
}

// cmdInit loads the base table if it is missing or damaged. It never touches
// an intact table, so containers keep their rules when Docker restarts.
func cmdInit() error {
	// docker.service may have no start timeout, so enforce our own.
	t := time.AfterFunc(60*time.Second, func() {
		logf("error: dfw init timed out")
		os.Exit(1)
	})
	defer t.Stop()
	links, err := netlink.Links(-1)
	if err != nil {
		return err
	}
	st, err := nft.List(ifnames(links))
	if err == nil && baseIntact(st) {
		return nil
	}
	if err != nil && !errors.Is(err, nft.ErrNoTable) {
		return err
	}
	if err == nil {
		logf("warning: the base table is damaged; replacing it, which blocks every container until dfw run fills it in")
	}
	if err := nft.Apply(nft.Render(bootRuleset())); err != nil {
		return err
	}
	// Only the base: dfw run may already have filled the table in again.
	if st, err = nft.List(ifnames(links)); err != nil {
		return err
	}
	if !baseIntact(st) {
		return errors.New("the base table did not load as intended")
	}
	return nil
}

// verify confirms the kernel's table is what rs intends.
func verify(rs nft.Ruleset) (*nft.State, error) {
	links, err := netlink.Links(-1)
	if err != nil {
		return nil, err
	}
	st, err := nft.List(ifnames(links))
	if err != nil {
		return nil, err
	}
	if d := nft.Diff(nft.Intended(rs), st); d != "" {
		return nil, errors.New("the kernel's table differs from what was applied: " + d)
	}
	return st, nil
}

func baseIntact(st *nft.State) bool {
	want := nft.Intended(nft.Ruleset{})
	for name, c := range want.Chains {
		if st.Chains[name] != c {
			return false
		}
	}
	for name := range want.Sets {
		if _, ok := st.Sets[name]; !ok {
			return false
		}
	}
	return true
}

// initLive loads the base table and every running container's rules in one
// transaction, then cuts all tracked connections of the filtered containers
// so that only allowed ones come back.
func initLive() error {
	cfg, hash, err := loadActive()
	if err != nil {
		return err
	}
	if len(cfg.Errors) > 0 { // also when it names no network
		return fmt.Errorf("the active rules in %s have errors, nothing was changed: %s", activeFile, strings.Join(cfg.Errors, "; "))
	}
	ctx, cancel := context.WithTimeout(context.Background(), 45*time.Second)
	defer cancel()
	w, err := gather(ctx, docker.New(dockerSock), cfg, nil)
	if err != nil {
		return fmt.Errorf("can't read Docker, nothing was changed: %w", err)
	}
	w.holdUnlisted(nil)
	rs := w.ruleset()
	// Until every connection is cut below, dfw run must not count the rules
	// as confirmed.
	if err := os.Remove(appliedFile); err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	if err := nft.Apply(nft.Render(rs)); err != nil {
		return err
	}
	if _, err := verify(rs); err != nil {
		return err
	}
	if err := saveOpen(cfg.Networks, rs.Open); err != nil {
		return err
	}
	failed := 0
	for _, c := range w.ctrs {
		for _, a := range c.addrs {
			if err := cutAddr(a); err != nil {
				logf("error: %v", err)
				failed++
			}
		}
	}
	if failed > 0 {
		return fmt.Errorf("rules are loaded, but connections of %d addresses could not be cut, so forbidden ones may survive; run it again", failed)
	}
	// Every connection was cut under these rules, so dfw run needn't again.
	if err := writeAtomic(appliedFile, []byte(hash+"\n")); err != nil {
		return err
	}
	logf("loaded rules for %d containers on networks %s and cut their existing connections", len(rs.Containers), strings.Join(cfg.Networks, ", "))
	return nil
}

// cmdCheck prints the rules and what each running container on the filtered
// networks would get. It returns the number of errors in the rules and the
// files it read. With note, it says if the rules differ from the applied ones.
func cmdCheck(file string, note bool) (int, []rules.File, error) {
	files, err := readRules(file)
	if err != nil {
		return 0, nil, err
	}
	cfg := rules.ParseConfig(files)
	if note && file == "" && serviceActive() && !sameAsActive(files) {
		fmt.Println("note: the rules differ from those applied; dfw diff shows how, and dfw apply applies them")
	}
	for _, e := range cfg.Errors {
		fmt.Printf("ERROR %s\n", e)
	}
	if len(cfg.Networks) == 0 {
		return len(cfg.Errors), files, nil
	}
	p, err := kernelProblem()
	if err != nil {
		return 0, nil, err
	}
	if p != "" {
		fmt.Printf("ERROR %s\n", p)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 45*time.Second)
	defer cancel()
	dc := docker.New(dockerSock)
	w, err := gather(ctx, dc, cfg, nil)
	if err != nil {
		return 0, nil, err
	}
	if v, err := dc.Version(ctx); err == nil {
		checkDockerVersion(v.Version)
	}
	// As dfw enable would judge them; a running dfw keeps open those it
	// already opened.
	w.holdUnlisted(nil)
	for _, b := range w.held {
		fmt.Printf("warning: bridge %s, which Docker doesn't list, is blocked until every filtered network exists, since it may be one's\n", b)
	}

	// Only informative: a failed read must never stop dfw apply.
	counts, err := counters()
	if err != nil {
		fmt.Printf("warning: can't read the connection counts: %v\n", err)
	}
	// One line per peer, its columns as wide as the longest in the output.
	width, pwidth := 0, 0
	if counts != nil {
		width = len("dropped")
	}
	for _, c := range w.ctrs {
		for _, es := range [][]rules.Entry{c.in, c.out} {
			for _, l := range group(es) {
				width, pwidth = max(width, len(l.peer)), max(pwidth, len(l.ports))
			}
		}
	}
	show := func(c *ctr, dir string, es []rules.Entry) {
		label := dir // on the first row only
		row := func(peer, ports, line string) {
			count := ""
			if n, ok := counts[nft.CounterName(c.info.ID, dir, line)]; ok {
				count = strconv.FormatUint(n, 10)
			} else if counts != nil {
				count = "-" // not in the table: not applied, or no veth
			}
			fmt.Println(strings.TrimRight(fmt.Sprintf("    %-6s %-*s  %-*s  %s", label, width, peer, pwidth, ports, count), " "))
			label = ""
		}
		for _, l := range group(es) {
			row(l.peer, l.ports, l.key())
		}
		if counts != nil {
			row("dropped", "", "")
		}
	}
	// By name, as the rules name them; w.ctrs stays in ID order.
	byName := slices.SortedFunc(slices.Values(w.ctrs), func(a, b *ctr) int { return strings.Compare(a.name, b.name) })
	shown := map[*ctr]string{} // the network each container is shown under
	for i, n := range cfg.Networks {
		if i > 0 {
			fmt.Println()
		}
		if b, ok := w.bridges[n]; ok {
			fmt.Printf("network %s (bridge %s)\n", n, b)
		} else {
			fmt.Printf("warning: network %s doesn't exist; its containers will be filtered once it does\n", n)
		}
		for _, c := range byName {
			if _, on := c.info.NetworkSettings.Networks[n]; !on {
				continue
			}
			if first, ok := shown[c]; ok {
				fmt.Printf("\n  [%s]: see network %s\n", c.name, first)
				continue
			}
			shown[c] = n
			fmt.Printf("\n  [%s]\n", c.name)
			for _, p := range c.ports {
				line := fmt.Sprintf("    port   %s  %s ", w.byIndex[p.Ifindex].Name, p.MAC)
				for _, a := range []netip.Addr{p.IPv4, p.IPv6} {
					if a.IsValid() {
						line += " " + a.String()
					}
				}
				fmt.Println(line)
			}
			show(c, "in", c.in)
			show(c, "out", c.out)
			for _, e := range c.errors {
				fmt.Printf("    ERROR   %s\n", e)
			}
			for _, e := range c.warnings {
				fmt.Printf("    warning %s\n", e)
			}
		}
	}
	for _, p := range w.problems {
		fmt.Printf("ERROR %s\n", p)
	}
	if u := w.unmatched(); len(u) > 0 {
		fmt.Println()
		for _, x := range u {
			fmt.Printf("warning %s\n", x)
		}
	}
	if len(w.unknown) > 0 {
		fmt.Println("\nports of filtered networks with no container behind them (blocked):")
		for _, l := range w.unknown {
			fmt.Printf("  %s (index %d)\n", l.Name, l.Index)
		}
	}
	fmt.Printf("\n%d containers, %d errors in the rules\n", len(w.ctrs), len(cfg.Errors))
	return len(cfg.Errors), files, nil
}

// line is one line of dfw check: the entries with the same other end.
type line struct {
	peer, ports string
	entries     []rules.Entry
}

// key identifies the line's counter in the table.
func (l line) key() string { return l.peer + " " + l.ports }

// group gathers entries into lines, in the order of their first entries.
func group(es []rules.Entry) []line {
	var out []line
	var ports [][]string
	for _, e := range es {
		peer, port := peerPort(e)
		i := slices.IndexFunc(out, func(l line) bool { return l.peer == peer })
		if i < 0 {
			i = len(out)
			out, ports = append(out, line{peer: peer}), append(ports, nil)
		}
		out[i].entries = append(out[i].entries, e)
		if !slices.Contains(ports[i], port) {
			ports[i] = append(ports[i], port)
		}
	}
	for i := range out {
		out[i].ports = strings.Join(ports[i], ", ")
	}
	return out
}

// counters returns the packets each of the table's counters has seen, or nil
// if there is no table.
func counters() (map[string]uint64, error) {
	st, err := nft.List(nil)
	if errors.Is(err, nft.ErrNoTable) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	return st.Counters, nil
}

// peerPort splits an entry into the other end of the connection and the
// port it goes to, which is always the receiver's.
func peerPort(e rules.Entry) (peer, port string) {
	switch {
	case e.IsICMP():
		port = "icmp"
	case e.Zone == rules.ZoneDNS:
		port = "53"
	case e.Port == 0:
		port = "any"
	default:
		port = strconv.Itoa(int(e.Port))
		if len(e.Protos) == 1 {
			port += "/" + rules.ProtoName(e.Protos[0])
		}
	}
	e.Port, e.Protos = 0, nil
	return e.String(), port
}

// kernelProblem names the modules dfw needs that the kernel lacks, if any.
func kernelProblem() (string, error) {
	miss, err := nft.Missing()
	if err != nil || len(miss) == 0 {
		return "", err
	}
	var s []string
	for _, m := range miss {
		s = append(s, m.Name+" ("+m.Config+")")
	}
	return "the kernel lacks " + strings.Join(s, " and ") + ", which dfw needs; Raspberry Pi OS kernels are built without them", nil
}

// checkRules prints what check prints and returns the rules being edited if they
// can be applied: exactly the files it checked, not a later read.
func checkRules() ([]rules.File, error) {
	errs, files, err := cmdCheck("", false)
	if err != nil {
		return nil, err
	}
	if errs > 0 { // also when they name no network
		return nil, fmt.Errorf("the rules have %d errors; nothing was changed", errs)
	}
	return files, nil
}

func cmdEnable() error {
	if serviceActive() {
		return errors.New("dfw is already enabled; use dfw apply to apply edited rules")
	}
	p, err := kernelProblem()
	if err != nil {
		return err
	}
	if p != "" {
		return errors.New(p + "; nothing was changed")
	}
	files, err := checkRules()
	if err != nil {
		return err
	}
	if _, err := saveActive(files); err != nil {
		return err
	}
	if err := initLive(); err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(dropIn), 0o755); err != nil {
		return err
	}
	if err := os.WriteFile(dropIn, []byte(dropInText), 0o644); err != nil {
		return err
	}
	for _, args := range [][]string{{"daemon-reload"}, {"enable", "--now", "dfw.service"}} {
		if err := systemd(args...); err != nil {
			return err
		}
	}
	logf("dfw is enabled")
	return nil
}

// cmdApply makes the running dfw apply the edited rules, and waits until it
// has.
func cmdApply() error {
	if !serviceActive() {
		return errors.New("dfw.service is not running; use dfw enable")
	}
	files, err := checkRules()
	if err != nil {
		return err
	}
	if sameAsActive(files) {
		logf("the rules are already the active ones; reapplying")
	}
	// dfw run writes it again once these rules are in force; an old copy
	// must not count as that.
	if err := os.Remove(appliedFile); err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	hash, err := saveActive(files)
	if err != nil {
		return err
	}
	if err := systemd("reload", "dfw.service"); err != nil {
		return err
	}
	for deadline := time.Now().Add(30 * time.Second); time.Now().Before(deadline); time.Sleep(200 * time.Millisecond) {
		if readApplied() == hash {
			logf("rules applied")
			return nil
		}
	}
	return errors.New("dfw run has not confirmed the new rules within 30 s; see journalctl -u dfw")
}

func serviceActive() bool {
	return exec.Command(systemctl, "is-active", "-q", "dfw.service").Run() == nil
}

func cmdDisable() error {
	if err := systemd("disable", "--now", "dfw.service"); err != nil {
		return err
	}
	if err := os.Remove(dropIn); err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	if err := systemd("daemon-reload"); err != nil {
		return err
	}
	if err := nft.Delete(); err != nil && !errors.Is(err, nft.ErrNoTable) {
		return err
	}
	logf("dfw is disabled; containers are no longer filtered")
	return nil
}

func systemd(args ...string) error {
	out, err := exec.Command(systemctl, args...).CombinedOutput()
	if err != nil {
		return fmt.Errorf("systemctl %s: %v: %s", strings.Join(args, " "), err, strings.TrimSpace(string(out)))
	}
	return nil
}

func isActive() bool {
	if _, err := os.Stat(dropIn); err == nil {
		return true
	}
	_, err := nft.List(nil)
	return !errors.Is(err, nft.ErrNoTable)
}
