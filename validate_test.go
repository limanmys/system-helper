package main

import (
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
)

func TestValidators(t *testing.T) {
	ids := map[string]bool{
		"c9329ce0-c23c-11ea-b3de-0242ac130004": true,
		"c9329ce0c23c11eab3de0242ac130004":     true,
		"../../etc":                            false,
		"c9329ce0-c23c-11ea-b3de-0242ac13000":  false,
		"c9329ce0c23c11eab3de0242ac130004;id":  false,
		"":                                     false,
	}
	for v, want := range ids {
		if validExtensionID(v) != want {
			t.Errorf("validExtensionID(%q) != %v", v, want)
		}
	}

	names := map[string]bool{"domain": true, "liman-netex": true, "ext_2": true, "..": false, "../etc": false, "a/b": false, "": false, "Domain": false}
	for v, want := range names {
		if validExtensionName(v) != want {
			t.Errorf("validExtensionName(%q) != %v", v, want)
		}
	}

	certs := map[string]bool{
		"liman-dc.example.com_636": true,
		"liman-10.0.0.5_636":       true,
		"liman-::1_636":            true,
		"samba_dc_636":             true,
		"../../etc/cron.d/x":       false,
		"liman-..x_636":            false,
		".hidden":                  false,
		"a/b":                      false,
		"":                         false,
	}
	for v, want := range certs {
		if validCertificateName(v) != want {
			t.Errorf("validCertificateName(%q) != %v", v, want)
		}
	}

	dns := map[string]bool{"": true, "8.8.8.8": true, "2001:4860:4860::8888": true, "8.8.8.8\nnameserver 1.2.3.4": false, "dns.google": false}
	for v, want := range dns {
		if validDNSServer(v) != want {
			t.Errorf("validDNSServer(%q) != %v", v, want)
		}
	}
}

func TestParsePackages(t *testing.T) {
	if p, ok := parsePackages("php8.4-smbclient"); !ok || len(p) != 1 {
		t.Fatalf("single package rejected: %v %v", p, ok)
	}
	if p, ok := parsePackages("  smbclient  krb5-user=1.20 libc6:amd64 "); !ok || len(p) != 3 {
		t.Fatalf("package list rejected: %v %v", p, ok)
	}
	for _, bad := range []string{"", "-o APT::Update::Pre-Invoke::=id", "pkg --allow-unauthenticated", "pkg;id", "pkg$(id)"} {
		if _, ok := parsePackages(bad); ok {
			t.Errorf("parsePackages(%q) accepted", bad)
		}
	}
}

func TestValidTemporaryFile(t *testing.T) {
	dir := t.TempDir()
	other := t.TempDir()
	uid := uint32(os.Getuid())
	allowed := map[uint32]bool{uid: true}

	good := filepath.Join(dir, "cert")
	os.WriteFile(good, []byte("x"), 0600)
	secret := filepath.Join(other, "secret")
	os.WriteFile(secret, []byte("x"), 0600)
	link := filepath.Join(dir, "link")
	os.Symlink(secret, link)
	hard := filepath.Join(dir, "hard")
	os.WriteFile(filepath.Join(dir, "orig"), []byte("x"), 0600)
	os.Link(filepath.Join(dir, "orig"), hard)
	sub := filepath.Join(dir, "sub")
	os.Mkdir(sub, 0700)
	os.WriteFile(filepath.Join(sub, "cert"), []byte("x"), 0600)

	cases := map[string]bool{
		good:                         true,
		link:                         false, // symlink to a file elsewhere
		hard:                         false, // hard link
		secret:                       false, // outside the directory
		filepath.Join(sub, "cert"):   false, // nested directory
		dir + "/../" + "x":           false,
		dir + "//cert":               false, // not clean
		filepath.Join(dir, "absent"): false,
		sub:                          false, // directory
	}
	for path, want := range cases {
		if got := validTemporaryFileIn(dir, path, allowed); got != want {
			t.Errorf("validTemporaryFileIn(%q) = %v, want %v", path, got, want)
		}
	}
	if validTemporaryFileIn(dir, good, map[uint32]bool{uid + 1: true}) {
		t.Error("file owned by another user accepted")
	}
}

// Missing or invalid parameters must answer 400 instead of panicking.
func TestHandlersRejectMissingParameters(t *testing.T) {
	handlers := map[string]http.HandlerFunc{
		"/dns?server1=1.1.1.1%0Anameserver%201.2.3.4": dnsHandler,
		"/userAdd":                     userAddHandler,
		"/userRemove?extension_id=../": userRemoveHandler,
		"/fixPermissions?extension_id=c9329ce0c23c11eab3de0242ac130004&extension_name=../../etc": permissionFixHandler,
		"/certificateAdd?tmpPath=/etc/shadow&targetName=x":                                       certificateAddHandler(map[uint32]bool{0: true}),
		"/certificateRemove?targetName=../../../etc/passwd":                                      certificateRemoveHandler,
		"/installPackages?packages=-oAPT::x=y":                                                   packageInstallHandler,
		"/fixExtensionKeysPermission":                                                            fixExtensionKeyHandler,
		"/extensionRun":                                                                          runExtensionHandler,
	}
	for url, h := range handlers {
		rec := httptest.NewRecorder()
		func() {
			defer func() {
				if r := recover(); r != nil {
					t.Errorf("%s panicked: %v", url, r)
				}
			}()
			h.ServeHTTP(rec, httptest.NewRequest("GET", url, nil))
		}()
		if rec.Code != http.StatusBadRequest {
			t.Errorf("%s: status %d, want 400", url, rec.Code)
		}
	}
}
