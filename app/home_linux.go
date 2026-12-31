package main

// The home's way on a router: two rules send what comes in from the home's network to a table of ours whose default route is csqtt0; what
// the router itself sends, and the way back of a connection begun outside (a port forward), stay on the owner's own routes.
// Everything here is put in and taken out whole (home.put), and looked at again every few seconds.

import (
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"
)

const (
	adapter  = "csqtt0"
	nftTable = "csq_socks"
	ourTable = 8989

	// behind the rules of Podkop (105) and PBR (up to 30000), so what they send elsewhere stays an exception; before main (32766)
	prefFirst   = 30990
	prefOutside = prefFirst     // an answer to a connection begun outside
	prefNames   = prefFirst + 1 // dnsmasq's questions
	prefLocal   = 31000         // the home's own networks
	prefHome    = 31001
	prefLast    = 31001

	markOutside = 0x40000000
	markNames   = 0x20000000
)

type way int

const (
	wayNone    way = iota // no rule of ours: the provider's internet
	wayTunnel             // the home goes through csqtt0
	wayBlocked            // -fallback block, and no tunnel: the home has no internet
)

type home struct {
	now    way
	guard  bool     // and nothing leaves the home at all: no rule of ours may be left when the router's network starts
	names  []string // the home's interfaces as the firewall names them: tun* is every one that begins so
	lan    []string // and those that are there
	index  uint32   // csqtt0's
	dns    netip.Addr
	keep   []string // resolvers the owner named for some sites: they stay his
	nft    string   // what is in our table
	resets func()   // the firewall again, so that offloaded connections end
	mu     sync.Mutex
	over   bool // the program ends: nothing is put in any more
	ready  atomic.Bool
	quit   chan struct{} // hold's
	done   chan struct{}
	told   string
	stamp  string // edited's
}

func command(name string, args ...string) (string, error) {
	out, err := exec.Command(name, args...).CombinedOutput()
	if err != nil {
		return string(out), fmt.Errorf("%s: %v %s", name, err, strings.TrimSpace(string(out)))
	}
	return string(out), nil
}

func (h *home) rules(w way) (out []ipRule) {
	if w == wayNone {
		return nil
	}
	for _, v6 := range []bool{false, true} {
		out = append(out, ipRule{v6: v6, pref: prefOutside, mark: markOutside, table: 254})
		for _, l := range h.lan {
			out = append(out, ipRule{v6: v6, pref: prefLocal, iif: l, table: 254, suppress: true}, ipRule{v6: v6, pref: prefHome, iif: l, table: ourTable})
		}
	}
	if w == wayTunnel && h.dns.IsValid() {
		out = append(out, ipRule{pref: prefNames, mark: markNames, table: ourTable})
	}
	return out
}

func (h *home) routes(w way) []defRoute {
	if w == wayNone {
		return nil
	}
	out := []defRoute{{}, {v6: true}}
	if h.index != 0 { // what is refused goes there too: our table answers it (table), and without the table it still goes nowhere else
		out = append(out, defRoute{dev: h.index}, defRoute{v6: true, dev: h.index})
	}
	return out
}

// table: our nft table. dnsmasq asks as its own user: in the tunnel its questions go to the server's DNS, through csqtt0.
func (h *home) table(w way) string {
	if w == wayNone {
		return ""
	}
	quoted := func(l []string) string { return "\"" + strings.Join(l, "\", \"") + "\"" }
	var b strings.Builder
	p := func(f string, a ...any) { fmt.Fprintf(&b, f+"\n", a...) }
	p("table inet %s {", nftTable)
	p("chain outside {\ntype filter hook prerouting priority -155; policy accept;")
	p("iifname { %s } ct direction reply meta mark set meta mark | %#x\n}", quoted(h.lan), markOutside)
	// the route's own refusal is an ICMP message, and the kernel sends a device one of them a second: the rest would wait in vain
	refused := map[way]string{wayTunnel: "meta nfproto ipv6 "}[w]
	p("chain refused {\ntype filter hook forward priority -5; policy accept;")
	// software offload looks up the way of the answers with the mark of the packet that came in
	p("iifname != { %s } oifname { %s } ct direction original meta mark set meta mark | %#x", quoted(append(slices.Clone(h.lan), adapter)), quoted(h.lan), markOutside)
	if h.guard {
		out := fmt.Sprintf("iifname { %s } oifname != { %s } ct direction original", quoted(h.lan), quoted(h.lan))
		p("%s meta l4proto tcp reject with tcp reset\n%s reject", out, out)
	}
	p("oifname %q %smeta l4proto tcp reject with tcp reset\noifname %q %sreject\n}", adapter, refused, adapter, refused)
	switch {
	case w == wayTunnel && h.dns.IsValid():
		p("chain names {\ntype route hook output priority -155; policy accept;")
		p("meta skuid != \"dnsmasq\" accept\nmeta l4proto != { tcp, udp } accept\nth dport != 53 accept")
		p("ip daddr 127.0.0.0/8 accept\nip6 daddr ::1 accept")
		for _, k := range h.keep {
			p("%s daddr %s accept", map[bool]string{true: "ip6", false: "ip"}[strings.Contains(k, ":")], k)
		}
		p("meta nfproto ipv6 reject\nmeta mark set meta mark | %#x\n}", markNames)
		p("chain names_to {\ntype nat hook output priority -105; policy accept;\nmeta mark & %#x != 0 dnat ip to %s\n}", markNames, h.dns)
	case w == wayBlocked: // the router asks its provider, for its clock; the home does not
		p("chain names {\ntype filter hook input priority -5; policy accept;")
		p("iifname { %s } meta l4proto { tcp, udp } th dport 53 reject\n}", quoted(h.lan))
	}
	p("}")
	return b.String()
}

// put: the home goes w's way; the same again puts back what is missing. Refused half-way it goes the way of a tunnel that is down.
func (h *home) put(w way) error {
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.over && w != wayNone {
		return nil
	}
	return h.set(w)
}

// rulesStand: every rule of ours is there
func (h *home) rulesStand() bool {
	h.mu.Lock()
	defer h.mu.Unlock()
	there, err := rulesThere()
	return err == nil && h.now != wayNone && !slices.ContainsFunc(h.rules(h.now), func(r ipRule) bool { return !there[r] })
}

// again: somebody took a rule of ours away
func (h *home) again() {
	h.mu.Lock()
	defer h.mu.Unlock()
	if !h.over && h.now != wayNone {
		say(h.set(h.now))
	}
}

// tell: an error, once and not every few seconds
func (h *home) tell(err error) {
	now := ""
	if err != nil {
		now = err.Error()
	}
	if now != "" && now != h.told {
		fmt.Println(now)
	}
	h.told = now
}

// hold: while no tunnel run has the home it is shut or open by the settings as they are now, until take
func (h *home) hold() {
	h.quit, h.done = make(chan struct{}), make(chan struct{})
	go func() {
		defer close(h.done)
		var settled <-chan time.Time
		began, stood, asked := time.Now(), 0, true
		for {
			mode, worked := readMode()
			o := loadOpts()
			shut := mode == "tun" && worked && o.Fallback == "block"
			if h.index != 0 {
				setUp(h.index, o.eff().MTU) // the router's network takes it down as it starts
			}
			var err error
			asked = h.edited() || asked
			if shut && (asked || h.guard) {
				var v view
				if v, err = look(noAddr, true); err == nil {
					v.names = union(v.names, readLan()) // one that comes up late is the home's too
					h.see(v)
				}
				asked = false
			}
			lost := err
			if stood++; err != nil || !h.rulesStand() {
				stood = 0 // the router's network does not run yet, or took our rules away
			}
			h.mu.Lock()
			if !h.over && (!shut || stood >= 3 || time.Since(began) > 2*time.Minute) {
				h.guard = false
			}
			h.mu.Unlock()
			if shut {
				err = h.put(wayBlocked)
			} else if err = nil; mode != "" { // also in up: a tun before it may have left the home shut
				err = h.put(wayNone)
			}
			h.tell(errors.Join(lost, err))
			h.ready.Store(!h.guard)
			next := 5 * time.Second
			if h.guard {
				next = 300 * time.Millisecond
			} else if time.Since(began) < 2*time.Minute {
				next = time.Second
			}
			select {
			case <-h.quit:
				return
			case <-reread:
				asked, settled = true, time.After(3*time.Second) // and once more when the network's own reload is over
			case <-settled:
				asked = true
			case <-time.After(next):
			}
		}
	}()
}

// take: the home is the tunnel run's
func (h *home) take() {
	close(h.quit)
	<-h.done
}

// edited: the owner's configuration changed since the last time. LuCI's changes come with a HUP too, those from a shell may not.
func (h *home) edited() bool {
	now := ""
	for _, f := range []string{"network", "firewall", "dhcp"} {
		if i, err := os.Stat("/etc/config/" + f); err == nil {
			now += i.ModTime().String()
		}
	}
	was := h.stamp
	h.stamp = now
	return was != "" && was != now
}

func union(a, b []string) []string {
	a = append(slices.Clone(a), b...)
	slices.Sort(a)
	return slices.Compact(a)
}

// present: the interfaces those names mean now
func present(names []string) (out []string) {
	for _, n := range names {
		p, all := strings.CutSuffix(n, "*")
		if !all {
			out = append(out, n)
			continue
		}
		l, _ := net.Interfaces()
		for _, i := range l {
			if strings.HasPrefix(i.Name, p) && i.Name != adapter {
				out = append(out, i.Name)
			}
		}
	}
	return union(out, nil)
}

func (h *home) set(w way) error {
	if l := present(h.names); len(l) > 0 {
		h.lan = l
	}
	turned := w != h.now
	err := func() error {
		if t, there := h.table(w), nftThere(); t != h.nft || (t != "") != there {
			if err := setNft(t); err != nil {
				return err
			}
			turned = turned || t != h.nft || t == ""
			h.nft = t
		}
		if w == wayNone { // the rules first: a table without its routes sends on to the next rule
			if err := setRules(nil); err != nil {
				return err
			}
			return setRoutes(nil)
		}
		if err := setRoutes(h.routes(w)); err != nil {
			return err
		}
		return setRules(h.rules(w))
	}()
	if err != nil && w == wayTunnel { // half of it is worse than none
		if loadOpts().Fallback == "block" {
			h.set(wayBlocked)
		} else {
			h.set(wayNone)
		}
	}
	if err != nil { // shut half-way stays as it is, and is tried again: a failure of ours opens nothing
		return err
	}
	h.now = w
	if turned {
		if h.resets != nil {
			h.resets()
		}
		// dnsmasq forgets the answers of the other way, and later those it was still waiting for: the client looks the names of the
		// server's routes up as it connects
		forget := func() { command("ubus", "call", "service", "signal", `{"name":"dnsmasq","signal":1}`) }
		forget()
		if w == wayTunnel {
			time.AfterFunc(5*time.Second, forget)
		}
		// and begins with its resolvers anew, or for some seconds it goes on asking an IPv6 one, which is refused
		os.Chtimes(resolvFile, time.Now(), time.Now())
	}
	return err
}

func setNft(text string) error {
	if text == "" && !nftThere() {
		return nil
	}
	cmd := exec.Command("nft", "-f", "-")
	cmd.Stdin = strings.NewReader("table inet " + nftTable + "\ndelete table inet " + nftTable + "\n" + text)
	if out, err := cmd.CombinedOutput(); err != nil {
		return fmt.Errorf("nft: %v %s", err, strings.TrimSpace(string(out)))
	}
	return nil
}

func uci(args ...string) string {
	out, err := exec.Command("uci", append([]string{"-q"}, args...)...).Output()
	if err != nil {
		return ""
	}
	return strings.TrimSpace(string(out))
}

// view: what the owner's configuration says
type view struct {
	names []string   // the home's interfaces
	dns   netip.Addr // what dnsmasq asks through the tunnel; none: its questions go where they went
	keep  []string   // but these it asks directly
	own   bool       // the names are the owner's: he set up DNS himself
}

func (h *home) see(v view) {
	h.mu.Lock()
	h.names, h.keep, h.dns = v.names, v.keep, v.dns
	h.mu.Unlock()
}

var resolvFile = "/tmp/resolv.conf.d/resolv.conf.auto" // the provider's resolvers

// look: chosen: the address was typed with -dns, or is the server owner's order
func look(dns netip.Addr, chosen bool) (v view, err error) {
	out, _ := command("fw4", "-q", "zone", "lan")
	for _, d := range strings.Fields(out) {
		if d != adapter && !slices.Contains(v.names, d) {
			v.names = append(v.names, d)
		}
	}
	if len(v.names) == 0 {
		return v, errors.New("Не найдена домашняя сеть: в межсетевом экране нет зоны lan, или он выключен.")
	}
	slices.Sort(v.names)
	v.own = true
	for i := 0; ; i++ {
		s := func(option string) string { return uci("get", fmt.Sprintf("dhcp.@dnsmasq[%d]%s", i, option)) }
		if s("") == "" {
			break
		}
		keep, own := ownersDNS(s(".port"), s(".noresolv"), s(".resolvfile"), s(".server"))
		v.keep, v.own = append(v.keep, keep...), v.own && own
	}
	if _, err := command("/etc/init.d/dnsmasq", "enabled"); err != nil {
		v.own = true
	}
	b, _ := os.ReadFile(resolvFile)
	v4 := nameservers(string(b))
	if a, err := netip.ParseAddr(strings.Split(uci("get", "network.wan.dns")+" ", " ")[0]); err == nil && a.Is4() && !chosen {
		if a.IsPrivate() {
			v.own = true // a Pi-hole in the home: it is asked as before, and asks through the tunnel itself
		}
		dns = a // the owner's choice, through the tunnel
	}
	if v.own {
		v.keep = nil
		return v, nil
	}
	// a resolver of one site that is the provider's for everything would let every name past the tunnel
	v.keep = slices.DeleteFunc(union(v.keep, nil), func(k string) bool { return slices.Contains(v4, k) })
	if len(v4) > 0 { // dnsmasq's questions to an IPv6 address cannot be turned to the tunnel's
		v.dns = dns
	}
	return v, nil
}

// ownersDNS: one dnsmasq of the owner's. Another program on port 53, or resolvers for everything: his; resolvers for some sites alone
// (/site/address) stay for those sites. The addresses are given either way: another dnsmasq may still be asked through the tunnel.
func ownersDNS(port, noresolv, resolv, servers string) (keep []string, own bool) {
	own = port != "" && port != "53" || noresolv == "1" || resolv != "" && !strings.HasPrefix(resolv, "/tmp/resolv.conf")
	for _, s := range strings.Fields(servers) {
		if !strings.HasPrefix(s, "/") {
			own = true
		}
		a := s[strings.LastIndex(s, "/")+1:]
		if i := strings.IndexAny(a, "#@"); i >= 0 {
			a = a[:i]
		}
		if ip, err := netip.ParseAddr(a); err == nil && !slices.Contains(keep, ip.WithZone("").String()) {
			keep = append(keep, ip.WithZone("").String())
		}
	}
	return keep, own
}

// the owner's configuration, by name: LuCI shows csqtt0 and its zone, Podkop and PBR find them; uninstall takes exactly these out
var sections = []struct{ file, name, kind, options string }{
	{"network", adapter, "interface", "proto=none force_link=1 device=" + adapter}, // force_link: its routes stay while no process holds it
	{"firewall", "csqtt", "zone", "name=csqtt network=" + adapter + " input=REJECT output=ACCEPT forward=REJECT masq=1 mtu_fix=1"},
	{"firewall", "csqtt_lan", "forwarding", "src=lan dest=csqtt"},
}

// typed: what the owner has changed with uci and not committed yet
var (
	typed = "/tmp/.uci"
	initd = "/etc/init.d/"
)

var fwState = "/var/run/fw4.state" // while the firewall runs

// alone: f sees the router's configuration as it is committed, and commits nothing of the owner's: uci would, wherever our own changes
// wait (-t). What they typed waits beside it and is there again afterwards; after a kill, by the next one's first step.
func alone(f func() error) error {
	os.MkdirAll(run, 0o700)
	lock, err := os.OpenFile(filepath.Join(run, "uci.lock"), os.O_CREATE|os.O_RDWR, 0o600)
	if err != nil {
		return err
	}
	defer lock.Close()
	if err := syscall.Flock(int(lock.Fd()), syscall.LOCK_EX); err != nil {
		return err
	}
	putBack()
	defer putBack()
	for _, n := range []string{"network", "firewall"} {
		os.Rename(filepath.Join(typed, n), filepath.Join(run, "typed-"+n))
	}
	return f()
}

func putBack() {
	for _, n := range []string{"network", "firewall"} {
		aside, there := filepath.Join(run, "typed-"+n), filepath.Join(typed, n)
		was, err := os.ReadFile(aside)
		if err != nil {
			continue
		}
		if since, _ := os.ReadFile(there); len(since) > 0 {
			os.WriteFile(aside, append(was, since...), 0o600)
		}
		os.MkdirAll(typed, 0o700)
		say(os.Rename(aside, there))
	}
}

func ownUCI(batch string) error {
	cmd := exec.Command("uci", "-t", run+"/uci", "batch")
	cmd.Stdin = strings.NewReader(batch)
	if out, err := cmd.CombinedOutput(); err != nil || len(out) > 0 {
		return fmt.Errorf("uci: %v %s", err, strings.TrimSpace(string(out)))
	}
	return nil
}

func configure() error { return alone(addSections) }

func addSections() error {
	batch, files := "", map[string]bool{}
	for _, s := range sections {
		if uci("get", s.file+"."+s.name) == s.kind {
			continue
		}
		files[s.file] = true
		batch += fmt.Sprintf("set %s.%s=%s\n", s.file, s.name, s.kind)
		for _, o := range strings.Fields(s.options) {
			batch += fmt.Sprintf("set %s.%s.%s\n", s.file, s.name, o)
		}
	}
	return commit(batch, files)
}

func unconfigure() error { return alone(dropSections) }

func dropSections() error {
	batch, files := "", map[string]bool{}
	for _, s := range sections {
		if uci("get", s.file+"."+s.name) == s.kind {
			files[s.file] = true
			batch += fmt.Sprintf("delete %s.%s\n", s.file, s.name)
		}
	}
	return commit(batch, files)
}

// commit: alone
func commit(batch string, files map[string]bool) error {
	if batch == "" {
		return nil
	}
	for f := range files {
		batch += "commit " + f + "\n"
	}
	if err := ownUCI(batch); err != nil {
		return err
	}
	for _, f := range []string{"network", "firewall"} {
		if files[f] || f == "firewall" {
			if _, err := command(initd+f, "reload"); err != nil && !(f == "firewall" && !strings.Contains(batch, "set ") && stopped()) {
				return err
			}
		}
	}
	return nil
}

// stopped: the owner's firewall is off: it has nothing of ours to take away, and refuses to read its file again
func stopped() bool {
	_, err := os.Stat(fwState)
	return os.IsNotExist(err)
}

// endOffloaded: with software offload on, a connection offloaded before the way changed goes on past it until the firewall is read again
func endOffloaded() {
	if uci("get", "firewall.@defaults[0].flow_offloading") == "1" {
		command("/etc/init.d/firewall", "reload")
	}
}
