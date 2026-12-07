package main

import (
	"crypto/rand"
	"crypto/subtle"
	"encoding/hex"
	"log"
	"net/http"
	"os"
	"os/user"
	"path/filepath"
	"strconv"
	"time"
)

// TokenHeader carries the service key. Tokens are never accepted in the URL.
const TokenHeader = "X-Liman-Token"

// failedAuthDelay slows down token guessing.
const failedAuthDelay = 500 * time.Millisecond

// generateToken returns 32 bytes from the OS CSPRNG, hex encoded.
func generateToken() (string, error) {
	buf := make([]byte, 32)
	if _, err := rand.Read(buf); err != nil {
		return "", err
	}
	return hex.EncodeToString(buf), nil
}

// rotateKey writes a new random key to path and returns it. The file is
// written to a temporary file with 0600 permissions, owned by uid:gid, and
// renamed into place, so readers never see a partial or wider-permission file.
func rotateKey(path string, uid, gid int) (string, error) {
	token, err := generateToken()
	if err != nil {
		return "", err
	}

	tmp, err := os.CreateTemp(filepath.Dir(path), ".service.key-*")
	if err != nil {
		return "", err
	}
	tmpName := tmp.Name()
	defer os.Remove(tmpName)

	if err := tmp.Chmod(0600); err != nil {
		tmp.Close()
		return "", err
	}
	if uid >= 0 && gid >= 0 {
		if err := tmp.Chown(uid, gid); err != nil {
			tmp.Close()
			return "", err
		}
	}
	if _, err := tmp.WriteString(token); err != nil {
		tmp.Close()
		return "", err
	}
	if err := tmp.Sync(); err != nil {
		tmp.Close()
		return "", err
	}
	if err := tmp.Close(); err != nil {
		return "", err
	}
	if err := os.Rename(tmpName, path); err != nil {
		return "", err
	}

	return token, nil
}

// tokenMatches compares tokens in constant time and never accepts empty ones.
func tokenMatches(got, want string) bool {
	if got == "" || want == "" {
		return false
	}
	return subtle.ConstantTimeCompare([]byte(got), []byte(want)) == 1
}

// tokenMiddleware requires the service key in the X-Liman-Token header.
func tokenMiddleware(token string) func(http.Handler) http.Handler {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if !tokenMatches(r.Header.Get(TokenHeader), token) {
				log.Println("Invalid Auth Token Received")
				time.Sleep(failedAuthDelay)
				http.NotFound(w, r)
				return
			}
			next.ServeHTTP(w, r)
		})
	}
}

// lookupLimanUser returns the uid and gid of the liman user, or -1, -1.
func lookupLimanUser() (int, int) {
	u, err := user.Lookup(LimanUser)
	if err != nil {
		log.Println("Cannot find user " + LimanUser + ", only root may use the helper")
		return -1, -1
	}
	uid, errUID := strconv.Atoi(u.Uid)
	gid, errGID := strconv.Atoi(u.Gid)
	if errUID != nil || errGID != nil {
		return -1, -1
	}
	return uid, gid
}
