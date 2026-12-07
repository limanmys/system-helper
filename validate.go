package main

import (
	"net"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"syscall"
)

var (
	// Extension ids are UUIDs, sent with or without dashes.
	extensionIDPattern = regexp.MustCompile(`^[A-Fa-f0-9]{8}-?[A-Fa-f0-9]{4}-?[A-Fa-f0-9]{4}-?[A-Fa-f0-9]{4}-?[A-Fa-f0-9]{12}$`)
	// Extension directory names (core sends them lowercased).
	extensionNamePattern = regexp.MustCompile(`^[a-z0-9_-]{1,64}$`)
	// Certificate names look like "liman-<host>_<port>"; hosts may be IPv6.
	certificateNamePattern = regexp.MustCompile(`^[A-Za-z0-9_][A-Za-z0-9_.:-]{0,200}$`)
	// Debian/RPM package names, optionally with a version or architecture.
	packagePattern = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9+.:~_=-]{0,127}$`)
)

// temporaryCertificateDir is where core writes certificates before installing them.
const temporaryCertificateDir = "/tmp"

func validExtensionID(id string) bool {
	return extensionIDPattern.MatchString(id)
}

func validExtensionName(name string) bool {
	return extensionNamePattern.MatchString(name)
}

func validCertificateName(name string) bool {
	return certificateNamePattern.MatchString(name) && !strings.Contains(name, "..")
}

// validDNSServer accepts an empty value or a plain IP address, which keeps
// newlines and extra directives out of resolv.conf.
func validDNSServer(server string) bool {
	return server == "" || net.ParseIP(server) != nil
}

// parsePackages splits a whitespace separated package list and validates each name.
func parsePackages(raw string) ([]string, bool) {
	packages := strings.Fields(raw)
	if len(packages) == 0 {
		return nil, false
	}
	for _, name := range packages {
		if !packagePattern.MatchString(name) {
			return nil, false
		}
	}
	return packages, true
}

// validTemporaryCertificate only accepts a regular file directly inside /tmp
// (no symlinks, no other directories) owned by an allowed user.
func validTemporaryCertificate(path string, allowedOwners map[uint32]bool) bool {
	return validTemporaryFileIn(temporaryCertificateDir, path, allowedOwners)
}

func validTemporaryFileIn(dir, path string, allowedOwners map[uint32]bool) bool {
	if path == "" || strings.ContainsRune(path, 0) {
		return false
	}
	clean := filepath.Clean(path)
	if clean != path || filepath.Dir(clean) != dir {
		return false
	}
	info, err := os.Lstat(clean)
	if err != nil || !info.Mode().IsRegular() {
		return false
	}
	stat, ok := info.Sys().(*syscall.Stat_t)
	if !ok || stat.Nlink != 1 {
		return false
	}
	return allowedOwners[uint32(stat.Uid)]
}
