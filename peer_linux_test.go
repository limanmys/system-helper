//go:build linux

package main

import (
	"context"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func unixClient(path string) *http.Client {
	return &http.Client{
		Timeout: 5 * time.Second,
		Transport: &http.Transport{
			DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
				return (&net.Dialer{}).DialContext(ctx, "unix", path)
			},
		},
	}
}

func serve(t *testing.T, allowed map[uint32]bool) (string, string) {
	t.Helper()
	dir := filepath.Join(t.TempDir(), "sock")
	path := filepath.Join(dir, "system.sock")
	listener, err := listenSocket(dir, path, -1)
	if err != nil {
		t.Fatal(err)
	}
	mux := http.NewServeMux()
	mux.HandleFunc("/ping", func(w http.ResponseWriter, r *http.Request) { _, _ = w.Write([]byte("pong")) })
	handler := peerMiddleware(allowed)(tokenMiddleware("secret")(mux))
	srv := &http.Server{Handler: handler, ConnContext: peerConnContext}
	go srv.Serve(listener)
	t.Cleanup(func() { srv.Close() })
	return dir, path
}

func get(t *testing.T, path, token string) (int, string) {
	t.Helper()
	req, _ := http.NewRequest("GET", "http://helper/ping", nil)
	if token != "" {
		req.Header.Set(TokenHeader, token)
	}
	resp, err := unixClient(path).Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(resp.Body)
	return resp.StatusCode, string(body)
}

func TestSocketAllowsPermittedPeer(t *testing.T) {
	dir, path := serve(t, map[uint32]bool{uint32(os.Getuid()): true})

	if code, body := get(t, path, "secret"); code != 200 || body != "pong" {
		t.Fatalf("allowed peer: %d %q", code, body)
	}
	if code, _ := get(t, path, ""); code != 404 {
		t.Fatalf("missing token: %d, want 404", code)
	}

	dirInfo, _ := os.Stat(dir)
	sockInfo, _ := os.Stat(path)
	if dirInfo.Mode().Perm() != 0750 || sockInfo.Mode().Perm() != 0660 {
		t.Fatalf("modes: dir %o socket %o", dirInfo.Mode().Perm(), sockInfo.Mode().Perm())
	}
}

func TestSocketRejectsOtherPeerEvenWithToken(t *testing.T) {
	_, path := serve(t, map[uint32]bool{uint32(os.Getuid()) + 12345: true})
	if code, _ := get(t, path, "secret"); code != 404 {
		t.Fatalf("unauthorized peer with valid token: %d, want 404", code)
	}
}

func TestListenSocketReplacesStaleSocket(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "sock")
	path := filepath.Join(dir, "system.sock")
	first, err := listenSocket(dir, path, -1)
	if err != nil {
		t.Fatal(err)
	}
	first.Close()
	os.WriteFile(path, nil, 0600) // leftover file
	second, err := listenSocket(dir, path, -1)
	if err != nil {
		t.Fatalf("stale socket not replaced: %v", err)
	}
	second.Close()
}
