package main

import (
	"io"
	"net"
	"net/http"
	"path/filepath"
	"testing"

	"dfw/internal/docker"
)

// fake is a Docker whose socket answers GET requests with the bodies in
// paths, or 500 for those in down ("" for all).
type fake struct {
	*docker.Client
	paths map[string]string
	down  map[string]bool
}

func serve(t *testing.T, paths map[string]string) *fake {
	sock := filepath.Join(t.TempDir(), "sock")
	f := &fake{Client: docker.New(sock), paths: paths, down: map[string]bool{}}
	l, err := net.Listen("unix", sock)
	if err != nil {
		t.Fatal(err)
	}
	srv := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, ok := f.paths[r.URL.Path]
		switch {
		case f.down[""] || f.down[r.URL.Path]:
			http.Error(w, "down", http.StatusInternalServerError)
		case !ok:
			http.Error(w, "no such path", http.StatusNotFound)
		default:
			io.WriteString(w, body)
		}
	})}
	go srv.Serve(l)
	t.Cleanup(func() { srv.Close() })
	return f
}

const webID = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"

// dockerFake runs web on network web. Its other filterable network is free.
func dockerFake(t *testing.T) *fake {
	return serve(t, map[string]string{
		"/networks": `[{"Id":"d0","Name":"bridge","Driver":"bridge","Options":{"com.docker.network.bridge.name":"docker0"}},
			{"Id":"aaaaaaaaaaaa1234","Name":"web","Driver":"bridge"},
			{"Id":"bbbbbbbbbbbb1234","Name":"free","Driver":"bridge"}]`,
		"/version":         `{"Version":"26.1.5+dfsg1"}`,
		"/containers/json": `[{"Id":"` + webID + `","Names":["/web"]}]`,
		"/containers/" + webID + "/json": `{"Id":"` + webID + `","Name":"/web","State":{"Running":true},
			"NetworkSettings":{"Networks":{"web":{"NetworkID":"aaaaaaaaaaaa1234","IPAddress":"172.18.0.2","Gateway":"172.18.0.1"}}}}`,
	})
}
