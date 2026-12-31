package main

import (
	"encoding/binary"
	"fmt"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"
)

func TestOwnersDNS(t *testing.T) {
	for _, c := range []struct {
		port, noresolv, resolv, servers string
		keep                            string
		own                             bool
	}{
		{"", "", "/tmp/resolv.conf.d/resolv.conf.auto", "", "", false},
		{"53", "0", "", "", "", false},
		{"54", "", "", "", "", true},                            // AdGuard Home on 53
		{"", "1", "", "127.0.0.1#5053", "127.0.0.1", true},      // https-dns-proxy, Podkop
		{"", "", "/etc/my.conf", "", "", true},                  // a list of his own
		{"", "1", "", "1.1.1.3", "1.1.1.3", true},               // a second dnsmasq, with a filter
		{"", "", "", "/corp/192.168.5.1", "192.168.5.1", false}, // and for some sites alone
		{"", "", "", "/corp/x/192.168.5.1#5353 /lab/192.168.5.1 /y/", "192.168.5.1", false},
		{"", "", "", "/corp/10.0.0.53@10.0.0.2 /home/fd00::53", "10.0.0.53,fd00::53", false},
		{"", "", "", "/corp/192.168.5.1 9.9.9.9", "192.168.5.1,9.9.9.9", true},
	} {
		keep, own := ownersDNS(c.port, c.noresolv, c.resolv, c.servers)
		if own != c.own || strings.Join(keep, ",") != c.keep {
			t.Errorf("%+v: %v %v", c, keep, own)
		}
	}
}

// a home whose tunnel dies: when the core is replaced, in seconds (0: never), by the run's own look every 5 s
func TestPulse(t *testing.T) {
	for _, c := range []struct {
		name                 string
		routed, listed, idle bool // the server's routes; sites past the tunnel load all the time; nothing is sent
		mute                 bool // the server lets no question through
		from, to             int  // the tunnel brings nothing meanwhile
		earliest, latest     int
	}{
		{"alive", false, false, false, false, 0, 0, 0, 0},
		{"alive under routes", true, true, false, false, 0, 0, 0, 0},
		{"idle", true, false, true, false, 40, 9999, 0, 0},
		{"no questions", true, true, false, true, 0, 0, 0, 0},
		{"no questions, no sites past it", true, false, false, true, 0, 0, 0, 0},
		{"dead, no routes", false, false, false, false, 300, 9999, 360, 370},
		{"dead at once under routes", true, false, false, false, 5, 9999, 60, 90},
		{"dead in the first minute", true, false, false, false, 40, 9999, 100, 150},
		{"the same, sites past it load", true, true, false, false, 40, 9999, 100, 150},
		{"dead later", true, true, false, false, 300, 9999, 330, 400},
		{"dead, no questions, no sites past it", true, false, false, true, 300, 9999, 360, 430},
		{"a gap of 15 s", true, true, false, false, 300, 315, 0, 0},
		{"a gap of 15 s at a question", true, true, false, false, 370, 385, 0, 0},
		{"no questions, 30 s of traffic in 5 minutes", true, false, false, true, 0, 0, 0, 0},
	} {
		began := time.Now()
		p, n, up, at := pulse{heard: began}, int64(0), int64(0), 0
		for s := 5; s <= 1200 && at == 0; s += 5 {
			dead := s >= c.from && s < c.to
			if !c.idle && (!strings.Contains(c.name, "30 s of traffic") || s%300 <= 30) {
				up += 100
				if !dead || c.listed {
					n += 100
				}
			}
			now := began.Add(time.Duration(s) * time.Second)
			if p.due(now, n, up, c.routed) {
				up += 50
				if p.gone(now, n, !dead && !c.mute) {
					at = s
				}
			}
		}
		if (at == 0) != (c.latest == 0) || at < c.earliest || at > c.latest {
			t.Errorf("%s: replaced at %d s, want %d to %d", c.name, at, c.earliest, c.latest)
		}
	}
}

func TestNames(t *testing.T) {
	if got := nameservers("# Interface wan\nnameserver 10.0.9.3\nsearch lan\nnameserver fec0::3%eth1\nnameserver 9.9.9.9\n"); strings.Join(got, ",") != "10.0.9.3,9.9.9.9" {
		t.Error(got)
	}
	if got := present([]string{"br-lan", "l*", "zz*"}); !slices.Contains(got, "lo") || !slices.Contains(got, "br-lan") || slices.ContainsFunc(got, func(n string) bool { return strings.Contains(n, "*") }) {
		t.Error(got)
	}
}

func TestHomeWays(t *testing.T) {
	h := &home{lan: []string{"br-guest", "br-lan"}, index: 7, dns: netip.MustParseAddr("1.1.1.1"), keep: []string{"192.168.5.1", "fd00::53"}}
	if r := h.rules(wayNone); r != nil || h.routes(wayNone) != nil || h.table(wayNone) != "" {
		t.Error("none", r)
	}
	r := h.rules(wayTunnel)
	if len(r) != 11 { // two networks, two rules each, and the mark's: IPv4 and IPv6; the names' (IPv4)
		t.Errorf("%d %+v", len(r), r)
	}
	for _, x := range r {
		if x.pref < prefFirst || x.pref > prefLast {
			t.Error("outside our places", x)
		}
		if x.table == ourTable && x.iif == "" && x.mark == 0 {
			t.Error("the router's own traffic", x)
		}
	}
	tun, shut := h.table(wayTunnel), h.table(wayBlocked)
	if !strings.Contains(tun, "dnat ip to 1.1.1.1") || !strings.Contains(tun, "ip daddr 192.168.5.1 accept\nip6 daddr fd00::53 accept\nmeta nfproto ipv6 reject") || strings.Contains(tun, "reject\n}\n}") {
		t.Error(tun)
	}
	if strings.Contains(shut, "dnat") || !strings.Contains(shut, "th dport 53 reject") {
		t.Error(shut)
	}
	// what is refused is refused by us, not by the route: in the tunnel IPv6 alone, blocked everything
	if strings.Count(tun, "oifname \"csqtt0\" meta nfproto ipv6 ") != 2 || strings.Count(tun, "oifname \"csqtt0\"") != 2 || !strings.Contains(tun, "reject with tcp reset") {
		t.Error(tun)
	}
	if strings.Count(shut, "oifname \"csqtt0\"") != 2 || strings.Contains(shut, "ipv6") || !strings.Contains(shut, "reject with tcp reset") {
		t.Error(shut)
	}
	all := []defRoute{{}, {v6: true}, {dev: 7}, {v6: true, dev: 7}}
	if len(h.rules(wayBlocked)) != 10 || !slices.Equal(h.routes(wayBlocked), all) || !slices.Equal(h.routes(wayTunnel), all) {
		t.Error("routes")
	}
	if g := (&home{lan: h.lan, guard: true}).table(wayBlocked); !strings.Contains(g, "original reject\n") || strings.Contains(h.table(wayBlocked), "original reject") {
		t.Error("only while the router's network starts:", g)
	}
	if early := (&home{lan: h.lan}).routes(wayBlocked); !slices.Equal(early, all[:2]) { // at power-on there is no csqtt0 yet
		t.Error(early)
	}
	h.dns = noAddr // his own DNS: nothing of ours touches it
	if s := h.table(wayTunnel); strings.Contains(s, "dnat") || strings.Contains(s, "names") {
		t.Error(s)
	}
}

func TestNetlinkForm(t *testing.T) {
	b := ipRule{pref: 31000, iif: "br-lan", table: 254, suppress: true}.body()
	a := unpack(b[12:])
	if len(b)%4 != 0 || b[0] != 2 || b[7] != 1 || string(a[3]) != "br-lan\x00" || binary.NativeEndian.Uint32(a[14]) != 1 || len(a[14]) != 4 || binary.NativeEndian.Uint32(a[15]) != 254 {
		t.Errorf("%x", b)
	}
	if len(unpack([]byte{200, 0, 1, 0, 5})) != 0 || len(unpack([]byte{5, 0, 1, 0, 9, 0})) != 1 {
		t.Error("a broken attribute")
	}
}

func TestStreams(t *testing.T) {
	for l, want := range map[string]int64{
		`__CSQTT_EVENT__|STATS|{"active":10,"dormant":false}`: 10,
		`x __CSQTT_EVENT__|STATS|{"active":3,"waiting":true}`: 0,
		`__CSQTT_EVENT__|STATS|{"active":0}`:                  0,
		`__CSQTT_EVENT__|READY|{"worker":1}`:                  -1,
		`__CSQTT_EVENT__|STATS|{"active"`:                     -1,
	} {
		streams.Store(-1)
		onLine(l)
		if streams.Load() != want {
			t.Errorf("%s: %d", l, streams.Load())
		}
	}
}

func TestRouterOptions(t *testing.T) {
	good := func(want string, args ...string) {
		t.Helper()
		if o, err := applyOpts(settings{}, args); err != nil || !strings.HasPrefix(o.String(), want) {
			t.Error(args, o, err)
		}
	}
	good("-fallback block", "-fallback", "block")
	good("-fallback direct", "-fallback=block", "-fallback", "direct")
	good("-fallback direct · -mtu 1400 · -dns 9.9.9.9", "-mtu", "1400", "-dns", "9.9.9.9")
	for _, a := range [][]string{{"-fallback", "x"}, {"-fallback"}, {"-port", "1089"}, {"-dns", "https://dns.google/dns-query"}, {"-dns", "tls://1.1.1.1"}, {"-dns", "192.168.1.5"}, {"-dns", "1.1.1.1,8.8.8.8"}} {
		if o, err := applyOpts(settings{}, a); err == nil {
			t.Error(a, o)
		}
	}
}

func TestMode(t *testing.T) {
	d := t.TempDir()
	dataDir, run = filepath.Join(d, "a"), filepath.Join(d, "b")
	modePath = filepath.Join(dataDir, "mode")
	if m, _ := readMode(); m != "" {
		t.Error(m)
	}
	saveMode("tun new")
	if m, w := readMode(); m != "tun" || w {
		t.Error(m, w)
	}
	saveMode("up")
	if m, w := readMode(); m != "up" || !w {
		t.Error(m, w)
	}
	i, _ := os.Stat(dataDir)
	if i.Mode().Perm() != 0o700 {
		t.Error(i.Mode())
	}
}

func TestCutLog(t *testing.T) {
	logPath = filepath.Join(t.TempDir(), "l")
	f, _ := os.OpenFile(logPath, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o600) // the core's own, open all along
	f.WriteString(strings.Repeat("a", logTop) + "\n" + strings.Repeat("0123456\n", logTop/8) + "end\n")
	cutLog()
	f.WriteString("after\n")
	b, _ := os.ReadFile(logPath)
	if len(b) > logTop/4+6 || len(b) < logTop/4-8 || !strings.HasPrefix(string(b), "0123456\n") || !strings.HasSuffix(string(b), "0123456\nend\nafter\n") {
		t.Error(len(b))
	}
	cutLog()
	if i, _ := os.Stat(logPath); i.Size() != int64(len(b)) {
		t.Error("cut again")
	}
}

// against the kernel itself: only where the tests run as root in a network namespace of their own (CSQ_NETNS=1)
func TestKernel(t *testing.T) {
	if os.Getenv("CSQ_NETNS") == "" {
		t.Skip("CSQ_NETNS")
	}
	f, index, err := makeTun(adapter)
	if err != nil {
		t.Fatal(err)
	}
	ips := func() string {
		out, _ := command("ip", "-4", "-o", "addr", "show", adapter)
		var l []string
		for _, w := range strings.Fields(out) {
			if strings.Contains(w, "/") {
				l = append(l, w)
			}
		}
		return strings.Join(l, " ")
	}
	for _, a := range []string{"10.66.69.2", "10.66.69.2", "10.66.69.7"} {
		if err := setAddress(index, netip.MustParseAddr(a), 1400); err != nil || ips() != a+"/32" {
			t.Fatal(a, err, ips())
		}
	}
	h := &home{lan: []string{"br-lan", "br-two"}, index: index}
	show := func(v string) string {
		out, _ := command("ip", v, "rule")
		r, _ := command("ip", v, "route", "show", "table", "8989")
		return out + r
	}
	for _, w := range []way{wayTunnel, wayTunnel, wayBlocked, wayTunnel, wayNone, wayNone, wayBlocked, wayNone} {
		want := h.rules(w)
		if err := setRoutes(h.routes(w)); err != nil {
			t.Fatal(w, err)
		}
		if err := setRules(want); err != nil {
			t.Fatal(w, err)
		}
		there, err := rulesThere()
		if err != nil || len(there) != len(want) {
			t.Fatal(w, err, there)
		}
		for _, r := range want {
			if !there[r] {
				t.Errorf("%d: %+v not there: %+v", w, r, there)
			}
		}
		got := show("-4") + show("-6")
		if (w != wayNone) != (strings.Count(got, "default dev csqtt0") == 2) || (w != wayNone) != (strings.Count(got, "unreachable default") == 2) {
			t.Errorf("%d: %s", w, got)
		}
		if w == wayNone && (strings.Contains(got, "unreachable") || strings.Contains(got, adapter) || strings.Contains(got, "8989:")) {
			t.Errorf("left behind: %s", got)
		}
	}
	for _, mtu := range []int{1200, 1400} { // below 1280 the interface has no IPv6: the unreachable route is there alone
		setAddress(index, netip.MustParseAddr("10.66.69.7"), mtu)
		if i, _ := net.InterfaceByIndex(int(index)); i.MTU != mtu {
			req, _ := command("ip", "link", "set", adapter, "mtu", fmt.Sprint(mtu))
			t.Log(req)
		}
		if err := setRoutes(h.routes(wayTunnel)); err != nil {
			t.Error(mtu, err)
		}
		if got := show("-6"); strings.Contains(got, "default dev csqtt0") != (mtu >= 1280) || !strings.Contains(got, "unreachable default") {
			t.Errorf("%d: %s", mtu, got)
		}
	}
	// the router's network takes the rules away as it starts: back at once
	setRules(h.rules(wayBlocked))
	if err := watchRules(func() { setRules(h.rules(wayBlocked)) }); err != nil {
		t.Fatal(err)
	}
	command("ip", "-4", "rule", "flush")
	command("ip", "-6", "rule", "flush")
	for i := 0; ; i++ {
		if there, _ := rulesThere(); len(there) == len(h.rules(wayBlocked)) {
			break
		}
		if i == 100 {
			t.Fatal("not put back:", show("-4"), show("-6"))
		}
		time.Sleep(10 * time.Millisecond)
	}
	setRoutes(nil)
	if nftThere() {
		t.Error("a table that is not there")
	}
	// the interface down: the home is shut all the same
	command("ip", "link", "set", adapter, "down")
	if err := setRoutes(h.routes(wayBlocked)); err != nil || strings.Count(show("-4")+show("-6"), "unreachable default") != 2 {
		t.Error("down", err)
	}
	if err := setUp(index, 1400); err != nil || setRoutes(h.routes(wayBlocked)) != nil || !strings.Contains(show("-4"), "default dev csqtt0") {
		t.Error("up again", err)
	}
	setRoutes(nil)
	// a route of the owner's into it outlives another address, the program and its next beginning
	command("ip", "route", "add", "192.0.2.0/24", "dev", adapter)
	his := func() bool {
		out, _ := command("ip", "route", "show", "192.0.2.0/24")
		return strings.Contains(out, adapter)
	}
	if err := setAddress(index, netip.MustParseAddr("10.66.69.9"), 1400); err != nil || ips() != "10.66.69.9/32" || !his() {
		t.Error("another address", err, ips(), his())
	}
	doorInKernel(t, index)
	f.Close()
	if !his() || keepTun(1400) != index || !his() {
		t.Error("the interface went with its file")
	}
	dropTun()
	if _, err := os.Stat("/sys/class/net/" + adapter); err == nil {
		t.Error("the interface outlives dropTun")
	}
}

// a core that runs on is told another address by a server started again; nobody reading them holds up its log
func TestAnotherAddress(t *testing.T) {
	if os.Getenv("CSQ_NETNS") == "" {
		t.Skip("CSQ_NETNS") // root: the core runs as a user of its own
	}
	dir, err := os.MkdirTemp("/tmp", "core")
	if err != nil {
		t.Fatal(err)
	}
	defer os.RemoveAll(dir)
	os.Chmod(dir, 0o755)
	logWas := logPath
	logPath = filepath.Join(dir, "client.log")
	defer func() { logPath = logWas }()
	core := filepath.Join(dir, "core")
	os.WriteFile(core, []byte(`#!/bin/sh
echo "Слушаю: 127.0.0.1:0 (порт 0)"
for i in 4 4 5 6 3 3; do echo "Tunnel IP: 10.66.69.$i/32 | DNS: 1.1.1.1"; done
echo last
`), 0o755)
	cl, err := startClient(core, nil, os.Environ(), "", make(chan string), nil, "")
	if err != nil {
		t.Fatal(err)
	}
	select {
	case <-cl.exited:
	case <-time.After(10 * time.Second):
		t.Fatal("held up")
	}
	time.Sleep(200 * time.Millisecond)
	if b, _ := os.ReadFile(logPath); !strings.Contains(string(b), "last") {
		t.Errorf("%s", b)
	}
	if f := <-cl.found; f[1] != "10.66.69.3" {
		t.Error(f)
	}
}

// doorInKernel: the home's networks with a uci of sh and a firewall that counts its reloads
func doorInKernel(t *testing.T, index uint32) {
	d := t.TempDir()
	was, path, carried := []string{dataDir, optPath, run, typed, initd, resolvFile, fwState}, os.Getenv("PATH"), streams.Load()
	defer func() {
		dataDir, optPath, run, typed, initd, resolvFile, fwState = was[0], was[1], was[2], was[3], was[4], was[5], was[6]
		os.Setenv("PATH", path)
		streams.Store(carried)
	}()
	dataDir, optPath, run, typed, initd, resolvFile = d, filepath.Join(d, "settings.json"), filepath.Join(d, "run"), filepath.Join(d, "typed"), d+"/", filepath.Join(d, "resolv")
	fwState = filepath.Join(d, "fw4.state")
	os.WriteFile(fwState, nil, 0o600)
	exe := func(name, s string) { os.WriteFile(filepath.Join(d, name), []byte("#!/bin/sh\n"+s), 0o755) }
	exe("uci", `S=`+d+`/state; touch $S
[ "$1" = -q ] && { sed -n "s|^$3=||p" $S | tr '\n' ' ' | sed 's/ $//'; exit; }
cat `+d+`/typed/firewall 2>/dev/null
while read verb rest; do case $verb in
delete) grep -v "^$rest[.=]" $S > $S.n; mv $S.n $S;;
set|add_list) echo "$rest" >> $S;;
esac; done
`)
	exe("firewall", "echo x >> "+d+"/reloads\n")
	exe("fw4", "echo lan9\n")
	os.Setenv("PATH", d+":"+path)
	command("ip", "link", "add", "lan9", "type", "dummy")
	defer command("ip", "link", "del", "lan9")
	command("ip", "addr", "add", "192.168.1.1/24", "dev", "lan9")
	command("ip", "link", "set", "lan9", "up")
	reloads := func() int { b, _ := os.ReadFile(d + "/reloads"); return len(b) / 2 }
	ours := func() (l []string) {
		routes, _ := mainRoutes()
		for _, r := range routes {
			if r.proto == ourRoute {
				l = append(l, r.to.String())
			}
		}
		return l
	}
	tip, now, door := netip.MustParseAddr("10.66.69.9"), time.Now(), &door{}
	say := func(s string) string { netsSaid.Store(&s); return door.look(index, tip, now) }
	stands := func(what, from string, n int) {
		t.Helper()
		got := strings.Join(ours(), " ")
		if got != from || uci("get", netsRule+".src_ip") != from || reloads() != n {
			t.Errorf("%s: routes %q, rule %q, %d reloads, status %q", what, got, uci("get", netsRule+".src_ip"), reloads(), door.text)
		}
	}
	one := said("10.66.69.0/24", "192.168.1.0/24")
	streams.Store(3)
	say(one)
	stands("off", "", 0)
	saveOpts(settings{Networks: true})
	if s := say(one); !strings.Contains(s, "открыто: 192.168.1.0/24.") {
		t.Error(s)
	}
	stands("on", "10.66.69.0/24", 1)
	os.MkdirAll(typed, 0o700)
	os.WriteFile(filepath.Join(typed, "firewall"), []byte("the owner's\n"), 0o600)
	say(one)
	stands("the same words", "10.66.69.0/24", 1)
	tip = netip.MustParseAddr("10.66.70.9")
	say(said("10.66.70.0/24", "192.168.1.0/24"))
	stands("other addresses", "10.66.70.0/24", 2)
	if b, _ := os.ReadFile(filepath.Join(typed, "firewall")); string(b) != "the owner's\n" {
		t.Errorf("what the owner typed: %q", b)
	}
	if door.late(now.Add(netsLate - time.Second)) {
		t.Error("asked before its word was late")
	}
	for i := 1; i < 5; i++ {
		at := now.Add(netsLate * time.Duration(i))
		if door.late(at) != (i < 4) || door.late(at) {
			t.Errorf("silence %d: three questions, one at a time", i)
		}
	}
	for i := 1; i < 4; i++ {
		at := now.Add(3*netsLate + netsQuiet*time.Duration(i))
		if door.late(at.Add(-time.Second)) || !door.late(at) || door.late(at) {
			t.Errorf("then one every five minutes, %d", i)
		}
	}
	streams.Store(0)
	door.asks = 20
	door.look(index, tip, now)
	if streams.Store(3); !door.late(now.Add(3*netsLate + netsQuiet)) {
		t.Error("a new connection after hours of silence, and hours to the next question")
	}
	say(said("10.66.70.0/24", "192.168.1.0/24"))
	streams.Store(0)
	if door.late(now.Add(netsLate)) {
		t.Error("asked without a stream")
	}
	streams.Store(3)
	if !door.late(now.Add(netsLate)) {
		t.Error("it spoke in between: asked again")
	}
	now = now.Add(netsQuiet - time.Second)
	door.look(index, tip, now)
	stands("four minutes of silence", "10.66.70.0/24", 2)
	streams.Store(0)
	now = now.Add(time.Hour)
	door.look(index, tip, now)
	streams.Store(3)
	now = now.Add(netsQuiet - time.Second)
	door.look(index, tip, now)
	stands("no streams, no silence", "10.66.70.0/24", 2)
	now = now.Add(2 * time.Second)
	door.look(index, tip, now)
	stands("silence", "", 3)
	// a firewall that does not take it: nothing stays, whatever was before
	exe("firewall", "echo x >> "+d+"/reloads; exit 1\n")
	if s := say(said("10.66.70.0/24", "192.168.1.0/24")); !strings.Contains(s, "Домашние сети") || strings.Contains(s, "открыто") {
		t.Error(s)
	}
	if len(ours()) > 0 || uci("get", netsRule) != "" {
		t.Error("a rule that could not be loaded:", ours(), uci("get", netsRule))
	}
	exe("firewall", "echo x >> "+d+"/reloads\n")
	say(said("10.66.70.0/24", "192.168.1.0/24"))
	// the owner stops it: it refuses a reload, and has nothing to take away
	exe("firewall", "exit 1\n")
	exe("fw4", "exit 1\n")
	if s := say(said("10.66.70.0/24", "192.168.1.0/24")); !strings.Contains(s, "закрыть не удалось") {
		t.Error("it runs, and did not take it:", s)
	}
	say("")
	exe("firewall", "echo x >> "+d+"/reloads\n")
	exe("fw4", "echo lan9\n")
	say(said("10.66.70.0/24", "192.168.1.0/24"))
	os.Remove(fwState)
	os.Remove(d + "/reloads")
	exe("firewall", "exit 1\n")
	exe("fw4", "exit 1\n")
	if s := say(said("10.66.70.0/24", "192.168.1.0/24")); !strings.Contains(s, "экран роутера выключен") {
		t.Error(s)
	}
	stands("a stopped firewall", "", 0)
	os.WriteFile(fwState, nil, 0o600)
	exe("firewall", "echo x >> "+d+"/reloads\n")
	exe("fw4", "echo lan9\n")
	say(said("10.66.70.0/24", "192.168.1.0/24"))
	stands("on again", "10.66.70.0/24", 1)
	// the link of another server is saved, and this run still goes to the one before: the permission is not its
	oldCfg, oldHost := cfgPath, netsHost
	cfgPath, netsHost = filepath.Join(d, "conn.json"), "a.example"
	saveConn(conn{Host: "b.example"})
	if s := say(said("10.66.70.0/24", "192.168.1.0/24")); !strings.Contains(s, "по прежней ссылке") || len(ours()) > 0 || uci("get", netsRule) != "" {
		t.Error("open to the server of the old link:", s, ours())
	}
	if len(coreEnv("a.example")) > 0 || len(coreEnv("B.example")) != 1 {
		t.Error("the permission is the saved link's server's")
	}
	cfgPath, netsHost = oldCfg, oldHost
	say(said("10.66.70.0/24", "192.168.1.0/24"))
	uciGone := func() { os.Remove(d + "/state") }
	uciGone() // in LuCI
	saveOpts(settings{})
	setNow()
	if len(ours()) > 0 {
		t.Error("off, the rule gone before:", ours())
	}
	// the owner's own routes
	saveOpts(settings{Networks: true})
	command("ip", "route", "add", "10.66.70.0/24", "dev", adapter)
	say(said("10.66.70.0/24", "192.168.1.0/24"))
	saveOpts(settings{})
	setNow()
	if out, _ := command("ip", "route", "show", "10.66.70.0/24"); !strings.Contains(out, adapter) {
		t.Error("the owner's route into it is gone")
	}
	command("ip", "route", "del", "10.66.70.0/24")
	p := netip.MustParsePrefix("10.66.70.0/24")
	for r, refused := range map[string]bool{"10.0.0.0/8": false, "0.0.0.0/1": false, "10.66.70.0/24": true, "10.66.70.8/32": true, "10.66.71.0/24": false} {
		command("ip", "route", "add", r, "dev", "lan9")
		if err := routeInto(p, index); (err != nil) != refused {
			t.Error(r, err)
		}
		routesOut()
		command("ip", "route", "del", r, "dev", "lan9")
	}
	for ip, refused := range map[string]bool{"10.66.70.53": true, "10.66.71.53": false} {
		os.WriteFile(resolvFile, []byte("nameserver "+ip+"\n"), 0o600)
		if err := routeInto(p, index); (err != nil) != refused {
			t.Error("the router's DNS server", ip, err)
		}
		routesOut()
	}
}
