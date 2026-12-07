package main

import (
	"log"
	"net/http"
	"os"
	"os/exec"
	"strings"
	"time"

	"github.com/gorilla/mux"
	"github.com/joho/godotenv"
)

// Version of the system helper
const Version = "1.4"

// ExtensionsPath : Liman's Extension Folder
const ExtensionsPath = "/liman/extensions/"

// LimanUser : Just in case if liman user changed to something else.
const LimanUser = "liman"

// DefaultShell : Default sh shell
const DefaultShell = "/bin/bash"

// ResolvPath : Dns server' configuration path.
const ResolvPath = "/etc/resolv.conf"

// DNSOptions : Options to have multiple dns servers
const DNSOptions = "options rotate timeout:1 retries:1"

// AuthKeyPath : Key Path for liman to auth with this system
const AuthKeyPath = "/liman/keys/service.key"

// ExtensionKeysPath : Extension Key' Path to fix permissions
const ExtensionKeysPath = "/liman/keys/"

// CorePath : Liman core installation path
const CorePath = "/liman/server"

// SocketDir and SocketPath : the helper only listens on this Unix socket.
// The directory is root:liman 0750 and the socket root:liman 0660; on top of
// that every connection's peer UID is checked (SO_PEERCRED).
const SocketDir = "/run/liman_system"
const SocketPath = SocketDir + "/system.sock"

func main() {
	err := godotenv.Load(CorePath + "/.env")
	if err != nil {
		log.Fatalln("Cannot read Liman environment file")
	}

	log.Println("Starting Liman System Helper")
	log.Println("Version : " + Version)

	limanUID, limanGID := lookupLimanUser()

	// A fresh key on every start: keys from older versions were predictable.
	token, err := rotateKey(AuthKeyPath, limanUID, limanGID)
	if err != nil {
		log.Fatalln("Cannot store service key: " + err.Error())
	}

	allowed := map[uint32]bool{0: true}
	if limanUID >= 0 {
		allowed[uint32(limanUID)] = true
	}

	r := mux.NewRouter()
	r.HandleFunc("/dns", dnsHandler)
	r.HandleFunc("/userAdd", userAddHandler)
	r.HandleFunc("/userRemove", userRemoveHandler)
	r.HandleFunc("/fixPermissions", permissionFixHandler)
	r.HandleFunc("/certificateAdd", certificateAddHandler(allowed))
	r.HandleFunc("/installPackages", packageInstallHandler)
	r.HandleFunc("/certificateRemove", certificateRemoveHandler)
	r.HandleFunc("/fixExtensionKeysPermission", fixExtensionKeyHandler)
	r.HandleFunc("/extensionRun", runExtensionHandler)
	r.Use(loggingMiddleware)
	r.Use(peerMiddleware(allowed))
	r.Use(tokenMiddleware(token))

	listener, err := listenSocket(SocketDir, SocketPath, limanGID)
	if err != nil {
		log.Fatalln("Cannot listen on " + SocketPath + ": " + err.Error())
	}

	server := &http.Server{
		Handler:           r,
		ConnContext:       peerConnContext,
		ReadHeaderTimeout: 10 * time.Second,
	}
	log.Println("Service started at unix:" + SocketPath)
	log.Fatal(server.Serve(listener))
}

func loggingMiddleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		log.Println(r.URL.Path)
		next.ServeHTTP(w, r)
	})
}

// queryParam returns the first value of a query parameter and whether it was sent.
func queryParam(r *http.Request, name string) (string, bool) {
	values, ok := r.URL.Query()[name]
	if !ok || len(values) == 0 {
		return "", false
	}
	return values[0], true
}

func badRequest(w http.ResponseWriter, message string) {
	w.WriteHeader(http.StatusBadRequest)
	_, _ = w.Write([]byte(message + "\n"))
}

func respond(w http.ResponseWriter, ok bool, success, failure string) {
	if ok {
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(success + "\n"))
		return
	}
	w.WriteHeader(http.StatusNotAcceptable)
	_, _ = w.Write([]byte(failure + "\n"))
}

func dnsHandler(w http.ResponseWriter, r *http.Request) {
	server1, _ := queryParam(r, "server1")
	server2, _ := queryParam(r, "server2")
	server3, _ := queryParam(r, "server3")
	for _, server := range []string{server1, server2, server3} {
		if !validDNSServer(server) {
			badRequest(w, "Invalid DNS server")
			return
		}
	}
	respond(w, setDNSServers(server1, server2, server3), "DNS updated!", "DNS update failed!")
}

func packageInstallHandler(w http.ResponseWriter, r *http.Request) {
	raw, ok := queryParam(r, "packages")
	if !ok {
		badRequest(w, "packages parameter is missing")
		return
	}
	packages, valid := parsePackages(raw)
	if !valid {
		badRequest(w, "Invalid package name")
		return
	}

	command := "if [ -z '$(find /var/cache/apt/pkgcache.bin -mmin -60)' ]; then sudo apt-get update; fi;"
	go func() {
		executeCommand(command)
		// Package names are validated (no leading "-"), so they cannot be read as options.
		args := []string{"apt-get", "install", "-o", "Dpkg::Use-Pty=0", "-o", "Dpkg::Options::='--force-confdef'", "-o", "Dpkg::Options::='--force-confold'"}
		args = append(args, packages...)
		args = append(args, "-qqy", "--force-yes")
		cmd := exec.Command("sudo", args...)
		cmd.Env = append(os.Environ(), "DEBIAN_FRONTEND=noninteractive")
		cmd.Run()
	}()

	w.WriteHeader(http.StatusOK)
	_, _ = w.Write([]byte("Installation requested!\n"))
}

func fixExtensionKeyHandler(w http.ResponseWriter, r *http.Request) {
	extensionID, ok := queryParam(r, "extension_id")
	if !ok || !validExtensionID(extensionID) {
		badRequest(w, "Invalid extension_id")
		return
	}
	respond(w, fixExtensionKeys(extensionID), "Key permissions updated!", "Key permission update failed!")
}

func userAddHandler(w http.ResponseWriter, r *http.Request) {
	extensionID, ok := queryParam(r, "extension_id")
	if !ok || !validExtensionID(extensionID) {
		badRequest(w, "Invalid extension_id")
		return
	}
	respond(w, addUser(cleanDash(extensionID)), "New User Added!", "User add failed!")
}

func userRemoveHandler(w http.ResponseWriter, r *http.Request) {
	extensionID, ok := queryParam(r, "extension_id")
	if !ok || !validExtensionID(extensionID) {
		badRequest(w, "Invalid extension_id")
		return
	}
	respond(w, removeUser(cleanDash(extensionID)), "User Removed!", "User remove failed!")
}

func cleanDash(text string) string {
	return strings.ReplaceAll(text, "-", "")
}

func permissionFixHandler(w http.ResponseWriter, r *http.Request) {
	extensionID, okID := queryParam(r, "extension_id")
	extensionName, okName := queryParam(r, "extension_name")
	if !okID || !okName || !validExtensionID(extensionID) || !validExtensionName(extensionName) {
		badRequest(w, "Invalid extension_id or extension_name")
		return
	}

	result := fixExtensionPermissions(extensionID, extensionName)
	result = fixExtensionKeys(extensionID) && result
	respond(w, result, "Permissions fixed!", "Permission fix failed!")
}

func certificateAddHandler(allowedOwners map[uint32]bool) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		tmpPath, okPath := queryParam(r, "tmpPath")
		targetName, okName := queryParam(r, "targetName")
		if !okPath || !okName || !validCertificateName(targetName) {
			badRequest(w, "Invalid tmpPath or targetName")
			return
		}
		if !validTemporaryCertificate(tmpPath, allowedOwners) {
			badRequest(w, "Invalid tmpPath")
			return
		}
		respond(w, addSystemCertificate(tmpPath, targetName), "New Certificate Added!", "Certificate add failed!")
	}
}

func certificateRemoveHandler(w http.ResponseWriter, r *http.Request) {
	targetName, ok := queryParam(r, "targetName")
	if !ok || !validCertificateName(targetName) {
		badRequest(w, "Invalid targetName")
		return
	}
	respond(w, removeSystemCertificate(targetName), "Certificate removed!", "Certificate remove failed!")
}

func runExtensionHandler(w http.ResponseWriter, r *http.Request) {
	command, ok := queryParam(r, "command")
	if !ok {
		badRequest(w, "command parameter is missing")
		return
	}
	output := runExtensionCommand(command)
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write([]byte(output))
}

func runExtensionCommand(command string) string {
	out, _ := exec.Command(DefaultShell, "-c", command).Output()
	return string(out)
}

func fixExtensionKeys(extensionID string) bool {
	_, err := exec.Command("chmod", "-R", "700", "--", ExtensionKeysPath+extensionID).Output()
	if err != nil {
		return false
	}

	if os.Getenv("CONTAINER_MODE") != "true" {
		_, err = exec.Command("chown", "-R", "--", cleanDash(extensionID)+":"+LimanUser, ExtensionKeysPath+extensionID).Output()
	} else {
		_, err = exec.Command("chown", "-R", "--", "extuser:"+LimanUser, ExtensionKeysPath+extensionID).Output()
	}

	return err == nil
}

func addUser(username string) bool {
	log.Println("Adding System User : " + username)
	_, err := exec.Command("useradd", "-r", "-s", DefaultShell, "--", username).Output()
	if err == nil {
		log.Println("System User Added : " + username)
		return true
	}
	log.Println(err)
	return false
}

func removeUser(username string) bool {
	log.Println("Removing System User : " + username)
	_, err := exec.Command("userdel", "--", username).Output()
	if err == nil {
		log.Println("System User Removed : " + username)
		return true
	}
	log.Println(err)
	return false
}

func fixExtensionPermissions(extensionID string, extensionName string) bool {
	_, err := exec.Command("chmod", "-R", "770", "--", ExtensionsPath+extensionName).Output()
	log.Println("Fixing Extension Permissions")
	if err != nil {
		log.Println(err)
		return false
	}

	if os.Getenv("CONTAINER_MODE") != "true" {
		_, err = exec.Command("chown", "-R", "--", cleanDash(extensionID)+":"+LimanUser, ExtensionsPath+extensionName).Output()
	} else {
		_, err = exec.Command("chown", "-R", "--", "extuser:"+LimanUser, ExtensionsPath+extensionName).Output()
	}
	if err == nil {
		log.Println("Extension Permissions Fixed")
		return true
	}
	log.Println(err)
	return false
}

func addSystemCertificate(tmpPath string, targetName string) bool {
	certPath, certUpdateCommand := getCertificateStrings()
	log.Println("Adding System Certificate")
	_, err := exec.Command("mv", "-f", "--", tmpPath, certPath+targetName+".crt").Output()
	if err != nil {
		log.Println(err)
		return false
	}

	_, err = executeCommand(certUpdateCommand + " 2>&1")
	if err == nil {
		log.Println("System Certificate Added")
		return true
	}
	log.Println(err)
	return false
}

func removeSystemCertificate(targetName string) bool {
	log.Println("Removing System Certificate")
	certPath, certUpdateCommand := getCertificateStrings()
	_, err := exec.Command("rm", "--", certPath+targetName+".crt").Output()
	if err != nil {
		log.Println(err)
		return false
	}

	_, err = executeCommand(certUpdateCommand)
	if err == nil {
		log.Println("System Certificate Removed")
		return true
	}
	log.Println(err)
	return false
}

func getCertificateStrings() (string, string) {
	certPath := "/usr/local/share/ca-certificates/"
	certUpdateCommand := "update-ca-certificates"
	if isCentOs() {
		certPath = "/etc/pki/ca-trust/source/anchors/"
		certUpdateCommand = "sudo update-ca-trust"
	}
	return certPath, certUpdateCommand
}

func setDNSServers(server1 string, server2 string, server3 string) bool {
	_, err := exec.Command("chattr", "-i", ResolvPath).Output()
	log.Println("Updating DNS Servers")
	if err != nil {
		log.Println(err)
		return false
	}
	newData := DNSOptions + "\n"
	for _, server := range []string{server1, server2, server3} {
		if server != "" {
			newData += "nameserver " + server + "\n"
		}
	}

	err = os.WriteFile(ResolvPath, []byte(newData), 0644)
	if err != nil {
		log.Println(err)
		return false
	}

	_, err = exec.Command("chattr", "+i", ResolvPath).Output()
	if err != nil {
		log.Println(err)
		return false
	}
	log.Println("DNS Servers Updated")
	return true
}

func isCentOs() bool {
	_, err := os.Stat("/etc/redhat-release")
	return !os.IsNotExist(err)
}

func executeCommand(input string) (string, error) {
	cmd := exec.Command(DefaultShell, "-c", input)
	stdout, err := cmd.Output()
	return string(stdout), err
}
