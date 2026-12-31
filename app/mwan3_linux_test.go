package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// mwan3 as the kernel shows it, against the kernel itself (CSQ_NETNS=1, see TestKernel)
func TestMwan3(t *testing.T) {
	if os.Getenv("CSQ_NETNS") == "" {
		t.Skip("CSQ_NETNS")
	}
	optWas, modeWas := optPath, modePath
	defer func() { optPath, modePath = optWas, modeWas }()
	optPath, modePath = filepath.Join(t.TempDir(), "settings.json"), filepath.Join(t.TempDir(), "mode")
	ip := func(args ...string) {
		t.Helper()
		if out, err := command("ip", args...); err != nil {
			t.Fatal(args, err, out)
		}
	}
	if err := setNft("table inet " + nftTable + " {\n}\n"); err != nil { // as a stopped tun leaves a home that is shut
		t.Fatal(err)
	}
	defer setNft("")
	rules := func(do string) { // what its service puts in as it starts, with the mask it is shipped with and one line of the provider's
		ip("rule", do, "pref", "2061", "fwmark", "0x3d00/0x3f00", "blackhole")
		ip("rule", do, "pref", "2062", "fwmark", "0x3e00/0x3f00", "unreachable")
		ip("rule", do, "pref", "2001", "fwmark", "0x100/0x3f00", "lookup", "1")
	}
	both, open := []string{"mwan3", "мимо туннеля", "сайты могут не открываться"}, "block здесь дом не закрывает"
	check := func(state string, runs bool) {
		t.Helper()
		if mwan3Runs() != runs {
			t.Errorf("%s: runs %v", state, !runs)
		}
		for _, mode := range []string{"tun", "up"} {
			for _, fallback := range []string{"", "block"} {
				if err := os.WriteFile(optPath, []byte(`{"fallback":"`+fallback+`"}`), 0o600); err != nil {
					t.Fatal(err)
				}
				if err := os.WriteFile(modePath, []byte(mode+"\n"), 0o600); err != nil {
					t.Fatal(err)
				}
				for where, said := range map[string]string{
					"start":                    printed(func() { startNote(mode) }),
					"status":                   printed(func() { statusHead(state0(mode, "lost"), true) }),
					"status, works":            printed(func() { statusHead(state0(mode, "up"), true) }),
					"status, stopped and shut": printed(func() { statusHead(state0(mode, "lost"), false) }),
				} {
					warn := runs && mode == "tun"
					for _, w := range both {
						if where != "start" && w == "мимо туннеля" {
							continue // status has words of its own for a home without a tunnel
						}
						if strings.Contains(said, w) != warn {
							t.Errorf("%s, %s, fallback %q, %s: %q is wrong in %q", state, mode, fallback, where, w, said)
						}
					}
					if strings.Contains(said, open) != (warn && fallback == "block") {
						t.Errorf("%s, %s, fallback %q, %s: block in %q", state, mode, fallback, where, said)
					}
					if strings.Count(said, "Внимание") > 1 {
						t.Error("twice:", said)
					}
				}
			}
		}
	}
	check("absent", false)
	if err := os.MkdirAll("/var/run/mwan3/iface_state", 0o755); err != nil {
		t.Fatal(err)
	}
	defer os.RemoveAll("/var/run/mwan3")
	check("installed, stopped", false)
	ip("rule", "add", "pref", "2001", "fwmark", "0x10000/0xff0000", "lookup", "256") // another program's, at such a place
	check("stopped, another program's rule", false)
	ip("rule", "del", "pref", "2001")
	rules("add")
	check("running", true)
	rules("del")
	check("stopped again", false)
}

func state0(mode, phase string) state { return state{Mode: mode, Phase: phase, TIP: "10.66.69.2"} }
