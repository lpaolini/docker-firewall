package main

import (
	"errors"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"dfw/internal/docker"
	"dfw/internal/nft"
	"dfw/internal/rules"
)

// testRunner returns a runner as dfw run has at start, for Docker dc, with
// files of its own. The script tool stands in for nft and conntrack.
func testRunner(t *testing.T, tool string, dc *docker.Client) *runner {
	n, c, act, app, st := nft.Path, conntrackPath, activeFile, appliedFile, stateFile
	dir := t.TempDir()
	nft.Path, conntrackPath = filepath.Join(dir, "tool"), filepath.Join(dir, "tool")
	activeFile, appliedFile, stateFile = filepath.Join(dir, "rules.json"), filepath.Join(dir, "applied"), filepath.Join(dir, "open-bridges")
	if err := os.WriteFile(nft.Path, []byte("#!/bin/sh\n"+tool+"\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { nft.Path, conntrackPath, activeFile, appliedFile, stateFile = n, c, act, app, st })
	return &runner{dc: dc, changed: make(chan struct{}, 1), applied: map[string]nft.Container{}, known: map[int]bool{},
		logged: map[string]bool{}, strays: map[int]time.Time{}, pending: map[netip.Addr]bool{}, cleared: map[int]bool{}}
}

// TestConfirmsLoadedRules checks that dfw apply is only told that its rules are
// in force once the table is made from them, not when they were just read.
func TestConfirmsLoadedRules(t *testing.T) {
	for _, tc := range []struct {
		name string
		fail func(d *fake, nftDown string)
	}{
		{"Docker doesn't answer", func(d *fake, _ string) { d.down[""] = true }},
		{"the table doesn't load", func(_ *fake, nftDown string) {
			if err := os.WriteFile(nftDown, nil, 0o644); err != nil {
				t.Fatal(err)
			}
		}},
	} {
		nftDown := filepath.Join(t.TempDir(), "down")
		d := dockerFake(t)
		// The stand-in lists nothing, so no table reads back by itself.
		r := testRunner(t, "cat >/dev/null; ! [ -e "+nftDown+" ]", d.Client)
		// apply is dfw apply's part, up to where it waits. It returns the
		// hash it waits for.
		apply := func(text string) string {
			if err := os.Remove(appliedFile); err != nil && !os.IsNotExist(err) {
				t.Fatal(err)
			}
			hash, err := saveActive([]rules.File{{Name: "rules", Text: text}})
			if err != nil {
				t.Fatal(err)
			}
			return hash
		}
		// readBack is what happens once the table in the kernel reads back as
		// the one last loaded, as after a repair.
		readBack := func() {
			r.ok = true
			r.markApplied()
		}

		old := apply("network web\n")
		r.reconcile()
		if got := readApplied(); got != "" {
			t.Errorf("%s: confirmed %q before the table was read back", tc.name, got)
		}
		// The new rules come before the old ones' table was read back.
		hash := apply("network free\n")
		tc.fail(d, nftDown)
		if !r.reconcile() {
			t.Errorf("%s: the reconcile didn't fail", tc.name)
		}
		readBack()
		if got := readApplied(); got != old {
			t.Errorf("%s: confirmed %q, want the old rules' %q (the new ones' is %q)", tc.name, got, old, hash)
		}
		clear(d.down)
		os.Remove(nftDown)
		r.reconcile()
		readBack()
		if got := readApplied(); got != hash {
			t.Errorf("%s: confirmed %q once it works again, want the new rules' %q", tc.name, got, hash)
		}
	}
}

// TestRepairsWhileReading checks that a deleted table is restored while
// Docker doesn't answer, not only once it does or is given up on.
func TestRepairsWhileReading(t *testing.T) {
	gone := filepath.Join(t.TempDir(), "gone")
	r := testRunner(t, `case $1 in
-f) cat >/dev/null; rm -f `+gone+`;;
-j) ! [ -e `+gone+` ] || { echo "Error: No such file or directory" >&2; exit 1; };;
esac`, dockerFake(t).Client)
	if _, err := saveActive([]rules.File{{Name: "rules", Text: "network web\nallow [web] -> internet\n"}}); err != nil {
		t.Fatal(err)
	}
	if r.reconcile(); r.text == "" {
		t.Fatal("the rules weren't applied")
	}
	// It takes connections, and never answers.
	silent, err := net.Listen("unix", filepath.Join(t.TempDir(), "sock"))
	if err != nil {
		t.Fatal(err)
	}
	defer silent.Close()
	r.dc = docker.New(silent.Addr().String())
	done := make(chan bool)
	go func() { done <- r.reconcile() }()
	if err := os.WriteFile(gone, nil, 0o644); err != nil {
		t.Fatal(err)
	}
	// Within restoreGap of the load above, so the repair waits for that first.
	fill(r.changed)
	for end := time.Now().Add(5 * time.Second); ; time.Sleep(10 * time.Millisecond) {
		if _, err := os.Stat(gone); os.IsNotExist(err) {
			break
		}
		if time.Now().After(end) {
			t.Fatal("the table is still gone after 5 s")
		}
	}
	select {
	case <-done:
		t.Error("the reading had ended, so this tested nothing")
	default:
		silent.Close()
		<-done
	}
}

// TestCheckSkipsUnchanged checks that a notified change to the table is read
// back, unless the ruleset's generation shows that nothing changed since the
// table last read back as intended. The 30-second check always reads it.
func TestCheckSkipsUnchanged(t *testing.T) {
	defer func(f func() (uint32, error)) { nftGeneration = f }(nftGeneration)
	lists := filepath.Join(t.TempDir(), "lists")
	r := testRunner(t, `[ "$1" != -j ] || echo >>`+lists+`; echo '{"nftables": []}'`, nil)
	for _, tc := range []struct {
		name                string
		notified, ok, genOK bool
		now                 uint32
		err                 error
		reads               bool
	}{
		{"notified, the generation is the same", true, true, true, 7, nil, false},
		{"notified, the generation changed", true, true, true, 8, nil, true},
		{"notified, the generation can't be read", true, true, true, 7, errors.New("no"), true},
		{"notified, no generation was recorded", true, true, false, 7, nil, true},
		{"notified, the table didn't read back as intended", true, false, true, 7, nil, true},
		{"the 30-second check", false, true, true, 7, nil, true},
	} {
		os.Remove(lists)
		r.ok, r.gen, r.genOK = tc.ok, 7, tc.genOK
		nftGeneration = func() (uint32, error) { return tc.now, tc.err }
		r.check(tc.notified)
		_, err := os.Stat(lists)
		if read := err == nil; read != tc.reads {
			t.Errorf("%s: the table was read: %v, want %v", tc.name, read, tc.reads)
		}
	}
}

// TestUnmarked checks whose connections are marked as let through when dfw
// run starts: those of the containers that the table it finds has rules for,
// if it is of a version that didn't mark them, and only until the first load.
func TestUnmarked(t *testing.T) {
	old := &nft.State{Chains: map[string]nft.Chain{"from_container": {}, "c0123456789abcdef_out": {}}}
	now := nft.Intended(nft.Ruleset{})
	port := func(i int, v4, v6 string) nft.Port {
		p := nft.Port{Ifindex: i, IPv4: netip.MustParseAddr(v4)}
		if v6 != "" {
			p.IPv6 = netip.MustParseAddr(v6)
		}
		return p
	}
	rs := nft.Ruleset{Containers: []nft.Container{
		{ID: webID, Ports: []nft.Port{port(7, "10.0.0.2", "fd00::2"), port(8, "10.0.1.2", "")}},
		{ID: "f" + webID[1:], Ports: []nft.Port{port(9, "10.0.0.3", "")}}, // new to the rules
	}}
	for _, tc := range []struct {
		name   string
		prev   *nft.State
		cutAll bool
		want   string
	}{
		{"a table of 0.2.3", old, false, "10.0.0.2 10.0.1.2 fd00::2"},
		{"a table of 0.2.3, and every connection is cut", old, true, ""},
		{"a table that marks", now, false, ""},
		{"after the first load", nil, false, ""},
	} {
		r := &runner{prev: tc.prev, cutAll: tc.cutAll, known: map[int]bool{7: true, 8: true}}
		var got []string
		for a := range r.unmarked(rs) {
			got = append(got, a.String())
		}
		slices.Sort(got)
		if g := strings.Join(got, " "); g != tc.want {
			t.Errorf("%s: marks the connections of %q, want %q", tc.name, g, tc.want)
		}
	}
}
