package docker

import (
	"context"
	"errors"
	"io"
	"net"
	"net/http"
	"path/filepath"
	"testing"
	"time"
)

// TestEventsTimeout checks that opening the events stream gives up on a
// Docker that accepts the connection and answers nothing, as one still
// starting behind its systemd socket does: dfw run opens the stream from its
// only loop, which would repair nothing meanwhile. A stream that is open
// stays open, however long Docker has no event to send.
func TestEventsTimeout(t *testing.T) {
	old := timeout
	timeout = 250 * time.Millisecond
	defer func() { timeout = old }()
	for _, answers := range []bool{false, true} {
		sock := filepath.Join(t.TempDir(), "sock")
		l, err := net.Listen("unix", sock)
		if err != nil {
			t.Fatal(err)
		}
		srv := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if !answers {
				<-r.Context().Done()
				return
			}
			w.(http.Flusher).Flush()
			time.Sleep(2 * timeout)
			io.WriteString(w, `{"Type":"container","Action":"start"}`)
		})}
		go srv.Serve(l)
		defer srv.Close()

		ch := make(chan Event, 1)
		err = New(sock).Events(context.Background(), ch)
		if !answers {
			if err == nil {
				t.Error("Events opened a stream that Docker never answered")
			}
			continue
		}
		if err != nil {
			t.Fatalf("Events: %v", err)
		}
		if e, open := <-ch; !open || e.Action != "start" {
			t.Errorf("got event %+v (stream open: %v) after a pause longer than the timeout, want the start event", e, open)
		}
	}
}

// TestRefusesPodman checks that no answer of Podman's is taken for Docker's:
// it leaves out the networks' bridges, and dfw would open a filtered one.
func TestRefusesPodman(t *testing.T) {
	for _, podman := range []bool{false, true} {
		sock := filepath.Join(t.TempDir(), "sock")
		l, err := net.Listen("unix", sock)
		if err != nil {
			t.Fatal(err)
		}
		srv := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if podman {
				w.Header().Set("Libpod-API-Version", "5.4.2")
			}
			switch r.URL.Path {
			case "/version", "/containers/web/json":
				io.WriteString(w, "{}")
			case "/events":
			default:
				io.WriteString(w, "[]")
			}
		})}
		go srv.Serve(l)
		defer srv.Close()

		c, ctx := New(sock), context.Background()
		calls := map[string]func() error{
			"Networks": func() error { _, err := c.Networks(ctx); return err },
			"Running":  func() error { _, err := c.Running(ctx, []string{"web"}); return err },
			"All":      func() error { _, err := c.All(ctx); return err },
			"Inspect":  func() error { _, err := c.Inspect(ctx, "web"); return err },
			"Version":  func() error { _, err := c.Version(ctx); return err },
			"Events":   func() error { return c.Events(ctx, make(chan Event, 1)) },
		}
		for name, call := range calls {
			if err := call(); errors.Is(err, ErrPodman) != podman || !podman && err != nil {
				t.Errorf("%s, answered by Podman: %v: got %v", name, podman, err)
			}
		}
	}
}
