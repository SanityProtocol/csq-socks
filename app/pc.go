//go:build !linux

package main

import "os"

// A computer, not a router: what app/ does on OpenWrt alone (sys_linux.go, tun_linux.go) is nothing here

const (
	router     = false
	thisDevice = "этот компьютер"

	commandsLine = "Команды: csq-socks up [ПОРТ] | tun | status | log | down | set | set -token | set -mtu N -dns X -port N -streams N -calls X -routes X | set -reset"
)

func ownCommand([]string) (bool, error) { return false, nil }
func onLine(string)                     {}
func connectedLines(string, state)      {}
func startNote(string)                  {}
func statusHead(state, bool)            {}
func stopShut() bool                    { return false }
func lastTry() (string, string)         { return "", "" }
func setNow()                           {}
func cutLog()                           {}
func reportSaid(string)                 {}
func coreEnv(string) []string           { return nil }
func reportMore() map[string]string     { return nil }

// reportDirs: where csq-socks log puts its file: the folder one is in, or the home one
func reportDirs() []string {
	home, _ := os.UserHomeDir()
	return []string{".", home, os.TempDir()}
}
