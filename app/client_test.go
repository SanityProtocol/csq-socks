package main

import (
	"os"
	"path/filepath"
	"runtime"
	"testing"
)

// what a stream heard before another one was let in is not why the client ended later (tun would leave it down)
func TestTurnedAway(t *testing.T) {
	log, vk := logPath, vkPath
	defer func() { logPath, vkPath = log, vk }()
	logPath, vkPath = filepath.Join(t.TempDir(), "log"), filepath.Join(t.TempDir(), "vk.json")
	if err := os.WriteFile(vkPath, []byte(`{"token":"t","user_id":"1"}`), 0o600); err != nil {
		t.Fatal(err)
	}
	const (
		ready  = "[ВОРКЕР #1] [READY] Поток готов ✓"
		denied = "[С СЕРВЕРА] Ответ сервера: групп 0, отказ denied"
		token  = "VK_TOKEN_NEEDED"
		full   = "[ВОРКЕР #2] Ошибка подключения, изолированный повтор через 5 с: AUTH_RETRY: достигнут лимит устройств для этого пароля"
	)
	for _, c := range []struct {
		lines []string
		want  bool
	}{
		{[]string{denied}, true},
		{[]string{token}, true},
		{[]string{full}, true},
		{[]string{denied, ready}, false},
		{[]string{ready, token, ready}, false},
		{[]string{full, ready}, false},
		{[]string{ready, denied}, true},
		{[]string{ready, token, ready, token}, true}, // asked again, and nobody let in since
		{[]string{ready}, false},
	} {
		cl := &clientRun{}
		for _, l := range c.lines {
			cl.note(l, refusedDevice(l) != "")
		}
		if cl.turnedAway() != c.want {
			t.Errorf("%q: turned away %v", c.lines, !c.want)
		}
	}
	// and from a client's own output
	if runtime.GOOS == "windows" || os.Getuid() != 0 {
		t.Skip("a client of its own needs sh, and on a router root")
	}
	for _, c := range []struct {
		lines []string
		want  bool
	}{{[]string{ready, token}, true}, {[]string{ready, token, ready}, false}, {[]string{denied}, true}} {
		cl, err := startClient("/bin/sh", []string{"-c", "printf '%s\\n' \"$@\"; read x; read y", "sh", c.lines[0], c.lines[len(c.lines)/2], c.lines[len(c.lines)-1]},
			nil, "\n\n", nil, func(l string) bool { return false }, "")
		if err != nil {
			t.Fatal(err)
		}
		<-cl.exited
		if cl.turnedAway() != c.want {
			t.Errorf("a client that printed %q: turned away %v", c.lines, !c.want)
		}
	}
}
