package main

// Where csq-socks keeps its files on a router: the link, the settings and what the server's owner sent in /etc/csq-socks (flash; kept
// over a firmware update by /lib/upgrade/keep.d/csq-socks), the log and the state in memory, so an idle tunnel writes no flash.

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"
)

const (
	service  = "/etc/init.d/csq-socks"
	program  = "/usr/bin/csq-socks"
	libDir   = "/usr/libexec/csq-socks"
	keepFile = "/lib/upgrade/keep.d/csq-socks"
	clockHot = "/etc/hotplug.d/ntp/90-csq-socks"
	ifaceHot = "/etc/hotplug.d/iface/90-csq-socks"
)

var modePath, lanPath, clockPath string

func setPaths() {
	exeDir, dataDir = libDir, "/etc/csq-socks"
	placeFiles()
	run = "/tmp/csq-socks"
	factsPath, logPath = filepath.Join(run, "facts.json"), filepath.Join(run, "client.log")
	modePath, lanPath, clockPath = filepath.Join(dataDir, "mode"), filepath.Join(dataDir, "lan"), filepath.Join(run, "clock")
	// the router's own zone: Go knows no /etc/TZ
	if out, err := exec.Command("date", "+%z").Output(); err == nil {
		if t, err := time.Parse("-0700", strings.TrimSpace(string(out))); err == nil {
			_, secs := t.Zone()
			time.Local = time.FixedZone("", secs)
		}
	}
}

func ensureData() error {
	for _, d := range []string{dataDir, run} {
		if err := os.MkdirAll(d, 0o700); err != nil {
			return err
		}
	}
	return nil
}

func migrate() {}
func liftOld() {}

// The way that comes back after a power cut: "tun" or "up", one word; "new" behind it until it has worked once.
// The home's interfaces as they were last: at power-on the home is shut before the network can be asked for them.
func saveLan(lan []string) {
	if l := strings.Join(lan, "\n") + "\n"; l != strings.Join(readLan(), "\n")+"\n" {
		say(replaceFile(lanPath, []byte(l)))
	}
}

func readLan() []string {
	b, _ := os.ReadFile(lanPath)
	return strings.Fields(string(b))
}

func readMode() (mode string, worked bool) {
	b, err := os.ReadFile(modePath)
	if err != nil {
		return "", false
	}
	mode, rest, _ := strings.Cut(strings.TrimSpace(string(b)), " ")
	return mode, rest == ""
}

func saveMode(line string) error {
	if err := ensureData(); err != nil {
		return err
	}
	return replaceFile(modePath, []byte(line+"\n"))
}
