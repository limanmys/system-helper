//go:build !linux

package main

import (
	"context"
	"net"
)

// peerConnContext cannot read peer credentials outside Linux, so no UID is
// recorded and peerMiddleware rejects every request.
func peerConnContext(ctx context.Context, _ net.Conn) context.Context {
	return ctx
}
