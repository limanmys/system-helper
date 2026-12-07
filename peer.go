package main

import (
	"errors"
	"log"
	"net"
	"net/http"
	"os"
)

type peerUIDKey struct{}

// peerMiddleware only lets connections from allowed UIDs through. The UID is
// taken from the kernel (SO_PEERCRED) when the connection is accepted, so it
// cannot be forged by the client.
func peerMiddleware(allowed map[uint32]bool) func(http.Handler) http.Handler {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			uid, ok := r.Context().Value(peerUIDKey{}).(uint32)
			if !ok || !allowed[uid] {
				log.Println("Rejected connection from unauthorized peer")
				http.NotFound(w, r)
				return
			}
			next.ServeHTTP(w, r)
		})
	}
}

// listenSocket creates dir (root:gid 0750) and a Unix socket inside it
// (root:gid 0660), replacing a stale socket from a previous run.
func listenSocket(dir, path string, gid int) (net.Listener, error) {
	if err := os.MkdirAll(dir, 0750); err != nil {
		return nil, err
	}
	info, err := os.Lstat(dir)
	if err != nil {
		return nil, err
	}
	if !info.IsDir() || info.Mode()&os.ModeSymlink != 0 {
		return nil, errors.New("socket directory is not a directory")
	}
	if gid >= 0 {
		if err := os.Chown(dir, 0, gid); err != nil {
			return nil, err
		}
	}
	if err := os.Chmod(dir, 0750); err != nil {
		return nil, err
	}

	if err := os.Remove(path); err != nil && !os.IsNotExist(err) {
		return nil, err
	}
	listener, err := net.Listen("unix", path)
	if err != nil {
		return nil, err
	}
	if gid >= 0 {
		if err := os.Chown(path, 0, gid); err != nil {
			listener.Close()
			return nil, err
		}
	}
	if err := os.Chmod(path, 0660); err != nil {
		listener.Close()
		return nil, err
	}
	return listener, nil
}
