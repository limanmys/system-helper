package main

import (
	"encoding/hex"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
)

func TestGenerateTokenIsRandomHex(t *testing.T) {
	seen := map[string]bool{}
	for i := 0; i < 100; i++ {
		token, err := generateToken()
		if err != nil {
			t.Fatal(err)
		}
		if b, err := hex.DecodeString(token); err != nil || len(b) != 32 {
			t.Fatalf("token %q is not 32 hex-encoded bytes", token)
		}
		if seen[token] {
			t.Fatal("duplicate token")
		}
		seen[token] = true
	}
}

func TestRotateKeyReplacesKeyWithPrivateFile(t *testing.T) {
	path := filepath.Join(t.TempDir(), "service.key")
	if err := os.WriteFile(path, []byte("old-weak-key"), 0755); err != nil {
		t.Fatal(err)
	}

	first, err := rotateKey(path, -1, -1)
	if err != nil {
		t.Fatal(err)
	}
	second, err := rotateKey(path, -1, -1)
	if err != nil {
		t.Fatal(err)
	}
	if first == second {
		t.Fatal("key was not rotated")
	}

	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if string(data) != second {
		t.Fatalf("file contains %q, want the latest key", data)
	}
	info, _ := os.Stat(path)
	if info.Mode().Perm() != 0600 {
		t.Fatalf("mode = %o, want 600", info.Mode().Perm())
	}
	entries, _ := os.ReadDir(filepath.Dir(path))
	if len(entries) != 1 {
		t.Fatalf("temporary files left behind: %v", entries)
	}
}

func TestTokenMatches(t *testing.T) {
	cases := []struct {
		got, want string
		ok        bool
	}{
		{"abc", "abc", true},
		{"abd", "abc", false},
		{"", "", false},
		{"", "abc", false},
		{"abc", "", false},
		{"abcd", "abc", false},
	}
	for _, c := range cases {
		if tokenMatches(c.got, c.want) != c.ok {
			t.Errorf("tokenMatches(%q, %q) = %v", c.got, c.want, !c.ok)
		}
	}
}

func TestTokenOnlyAcceptedFromHeader(t *testing.T) {
	handler := tokenMiddleware("secret")(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))

	cases := []struct {
		name   string
		url    string
		header string
		want   int
	}{
		{"header", "/extensionRun?command=id", "secret", 200},
		{"query only", "/extensionRun?command=id&liman_token=secret", "", 404},
		{"wrong header", "/extensionRun", "wrong", 404},
		{"empty header", "/extensionRun?liman_token=", "", 404},
	}
	for _, c := range cases {
		req := httptest.NewRequest("GET", c.url, nil)
		if c.header != "" {
			req.Header.Set(TokenHeader, c.header)
		}
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, req)
		if rec.Code != c.want {
			t.Errorf("%s: status %d, want %d", c.name, rec.Code, c.want)
		}
	}
}
