package main

import (
	"encoding/json"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func said(from string, to ...string) string {
	if to == nil {
		to = []string{}
	}
	m, _ := json.Marshal(map[string]any{"version": 1, "from": from, "to": to})
	e, _ := json.Marshal(map[string]string{"networks": string(m)})
	return string(e)
}

func TestParseNets(t *testing.T) {
	tip := netip.MustParseAddr("10.66.67.5")
	home := []netip.Prefix{netip.MustParsePrefix("192.168.1.0/24"), netip.MustParsePrefix("100.70.0.0/16")}
	good := func(want, from string, to ...string) {
		t.Helper()
		if f, n, err := parseNets(said(from, to...), tip, home); err != nil || f.String()+" "+names(n) != want {
			t.Error(from, to, f, n, err)
		}
	}
	good("10.66.67.0/24 192.168.1.0/24, 192.168.7.0/24", "10.66.67.0/24", "192.168.1.0/24", "192.168.7.9/24")
	good("10.66.67.0/24 192.168.1.10/32", "10.66.67.0/24", "192.168.1.10/32")
	bad := func(why, said string, home ...netip.Prefix) {
		t.Helper()
		if _, n, err := parseNets(said, tip, home); err == nil || !strings.Contains(err.Error(), why) || len(n) > 0 {
			t.Error(said, n, err)
		}
	}
	// what a server could take a router's own traffic with
	for _, from := range []string{"0.0.0.0/0", "0.0.0.0/1", "10.0.0.0/8", "10.66.0.0/16", "10.66.66.0/23", "8.8.8.0/24", "10.66.68.0/24"} {
		bad("такого быть не должно", said(from, "192.168.1.0/24"))
	}
	bad("совпадают с сетью этого роутера 10.66.0.0/16", said("10.66.67.0/24", "192.168.1.0/24"), netip.MustParsePrefix("10.66.0.0/16"))
	bad("совпадают с сетью этого роутера 10.66.67.64/26", said("10.66.67.0/24", "192.168.1.0/24"), netip.MustParsePrefix("10.66.67.64/26"))
	for _, to := range []string{"0.0.0.0/0", "128.0.0.0/1", "127.0.0.0/8", "224.0.0.0/8", "fd00::/64", "10.66.67.0/28", "192.168.1.1", "x", "192.168.1.128/25", "192.168.0.0/16"} {
		bad("не прочитано", said("10.66.67.0/24", "192.168.1.0/24", to))
	}
	bad("не прочитано", said("10.66.67.0/24", "10.1.0.0/24", "10.2.0.0/24", "10.3.0.0/24", "10.4.0.0/24", "10.5.0.0/24", "10.6.0.0/24", "10.7.0.0/24", "10.8.0.0/24", "10.9.0.0/24"))
	for _, s := range []string{"", "{", `{"networks":"x"}`, `{"networks":"{\"version\":2,\"from\":\"10.66.67.0/24\",\"to\":[\"192.168.1.0/24\"]}"}`, said("", "192.168.1.0/24")} {
		bad("не прочитано", s)
	}
	tip = netip.MustParseAddr("8.8.8.5") // a public address of its own does not make the others its own
	bad("такого быть не должно", said("8.8.8.0/24", "192.168.1.0/24"))
	tip = netip.MustParseAddr("100.64.3.5")
	good("100.64.3.0/24 192.168.1.0/24", "100.64.3.0/24", "192.168.1.0/24")
	// nothing to open: whatever it says of its own addresses
	if _, n, err := parseNets(said("0.0.0.0/0"), tip, home); err != nil || n != nil {
		t.Error(n, err)
	}
}

func TestNetsAreHeard(t *testing.T) {
	netsSaid.Store(nil)
	onLine("2026-12-24 x " + eventPrefix + "NETWORKS|" + said("10.66.67.0/24"))
	onLine(eventPrefix + "NETWORKS|" + said("10.66.67.0/24", "192.168.1.0/24")) // the newest counts
	select {
	case <-netsCame:
	default:
		t.Error("nobody is told")
	}
	if s := netsSaid.Load(); s == nil || !strings.Contains(*s, "192.168.1.0/24") {
		t.Error(s)
	}
	netsSaid.Store(nil)
}

func TestNetworksOption(t *testing.T) {
	o, err := applyOpts(settings{}, []string{"-networks", "on"})
	if err != nil || !o.Networks || !strings.HasSuffix(o.String(), " · -networks on") {
		t.Error(o, err)
	}
	for _, v := range []string{"off", "default"} {
		if n, err := applyOpts(o, []string{"-networks=" + v}); err != nil || n.Networks || !strings.HasSuffix(n.String(), " · -networks off") {
			t.Error(v, n, err)
		}
	}
	if n, _ := applyOpts(o, []string{"-reset"}); n.Networks {
		t.Error("reset keeps it")
	}
	if _, err := applyOpts(o, []string{"-networks", "yes"}); err == nil {
		t.Error("yes")
	}
}

// the home's owner allows one server: another one's link does not get in by it
func TestNetworksAreOneServers(t *testing.T) {
	was := []string{dataDir, cfgPath, optPath, run, typed}
	defer func() { dataDir, cfgPath, optPath, run, typed = was[0], was[1], was[2], was[3], was[4] }()
	dataDir = t.TempDir()
	run, typed = filepath.Join(dataDir, "run"), filepath.Join(dataDir, "typed")
	cfgPath, optPath = filepath.Join(dataDir, "conn.json"), filepath.Join(dataDir, "settings.json")
	t.Setenv("PATH", dataDir) // no uci of anybody's
	if err := saveOpts(settings{MTU: 1400, Networks: true}); err != nil {
		t.Fatal(err)
	}
	for _, s := range []struct {
		host, password string
		on             bool
	}{{"a.example", "p", true}, {"A.example", "another", true}, {"b.example", "p", false}, {"a.example", "p", false}} { // the first link of all keeps it
		if err := saveLink(conn{Line: "2.5", Host: s.host, Port: "56000", Password: s.password}); err != nil {
			t.Fatal(err)
		}
		if c, _ := loadConn(); c.Host != s.host || c.Password != s.password || loadOpts() != (settings{MTU: 1400, Networks: s.on}) {
			t.Error(s, c, loadOpts())
		}
	}
}

// what the owner typed and did not commit is neither seen nor committed with ours, and is there again, also after a kill
func TestTypedIsTheOwners(t *testing.T) {
	was := []string{run, typed}
	defer func() { run, typed = was[0], was[1] }()
	run, typed = filepath.Join(t.TempDir(), "run"), filepath.Join(t.TempDir(), "typed")
	at := filepath.Join(typed, "firewall")
	read := func() string { b, _ := os.ReadFile(at); return string(b) }
	os.MkdirAll(typed, 0o700)
	os.WriteFile(at, []byte("one\n"), 0o600)
	if err := alone(func() error {
		if read() != "" {
			t.Error("seen:", read())
		}
		return os.WriteFile(at, []byte("two\n"), 0o600) // typed meanwhile
	}); err != nil || read() != "one\ntwo\n" {
		t.Error(err, read())
	}
	os.Rename(at, filepath.Join(run, "typed-firewall")) // a kill in the middle
	if alone(func() error { return nil }); read() != "one\ntwo\n" {
		t.Error("lost:", read())
	}
}

func TestOpenText(t *testing.T) {
	n := netip.MustParsePrefix
	from, a, b := n("10.66.67.0/24"), n("192.168.1.0/24"), n("192.168.0.0/24")
	if s := openText(from, []netip.Prefix{a}, []netip.Prefix{n("192.168.1.0/25")}); !strings.Contains(s, "открыто: 192.168.1.0/24. Они приходят с адресов 10.66.67.0/24.") || strings.Contains(s, "нет") {
		t.Error(s)
	}
	if s := openText(from, []netip.Prefix{a, b}, []netip.Prefix{a}); !strings.Contains(s, "открыто: 192.168.1.0/24.") || !strings.Contains(s, "роутера нет 192.168.0.0/24:") {
		t.Error(s)
	}
	if s := openText(from, []netip.Prefix{b}, []netip.Prefix{a}); strings.Contains(s, "открыто") || !strings.Contains(s, "роутера нет 192.168.0.0/24:") {
		t.Error(s)
	}
}
