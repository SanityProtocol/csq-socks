package main

// The home's own networks for the server's users («Сети» of swg-panel), once the router's owner has allowed it (csq-socks set -networks on).
// The server says which, and again every minute (the core's event NETWORKS): one firewall rule of ours lets its tunnel addresses into them,
// and a route brings the answers back into csqtt0. All of it is looked at when the server speaks; a server that stops saying it (another
// link, an older program) has the home shut again.

import (
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os"
	"slices"
	"strings"
	"sync/atomic"
	"time"
)

const (
	netsRule  = "firewall.csqtt_networks"
	netsQuiet = 5 * time.Minute  // the server has said nothing for so long, and streams carry: it has nothing any more
	netsLate  = 75 * time.Second // its word is a minute old at most
	maxNets   = 8                // the server's
)

var (
	netsSaid  atomic.Pointer[string]   // its last word, not looked at yet
	netsCame  = make(chan struct{}, 1) // there is one
	netsAsked atomic.Bool              // the core that runs tells the server that this router carries networks
)

// netsHost: the server this process runs to
var netsHost string

// letsIn: the owner's permission is for the server of the saved link. While a run goes on to the one before, it is not that one's.
func letsIn() bool {
	c, _ := loadConn()
	return loadOpts().Networks && strings.EqualFold(c.Host, netsHost)
}

// coreEnv: a router's own part of the core's environment, for a run to this server
func coreEnv(host string) []string {
	netsHost = host
	on := letsIn()
	if netsAsked.Store(on); on {
		return []string{"CSQTT_NETWORKS=1"}
	}
	return nil
}

func hearNets(payload string) {
	netsSaid.Store(&payload)
	select {
	case netsCame <- struct{}{}:
	default:
	}
}

// parseNets: from: the addresses of the server's users, tip among them; to: the home's networks they may open. home: what this router's
// other interfaces hold. A server decides neither what else goes into the tunnel nor how wide the door is, so all of it is checked.
func parseNets(payload string, tip netip.Addr, home []netip.Prefix) (from netip.Prefix, to []netip.Prefix, err error) {
	var e struct{ Networks string }
	var m struct {
		Version int
		From    string
		To      []string
	}
	unread := errors.New("сообщение сервера не прочитано")
	if json.Unmarshal([]byte(payload), &e) != nil || json.Unmarshal([]byte(e.Networks), &m) != nil || m.Version != 1 || len(m.To) > maxNets {
		return from, nil, unread
	}
	if len(m.To) == 0 {
		return from, nil, nil
	}
	if from, err = netip.ParsePrefix(m.From); err != nil || !from.Addr().Is4() {
		return from, nil, unread
	}
	from = from.Masked()
	private := from.Addr().IsPrivate() || netip.MustParsePrefix("100.64.0.0/10").Contains(from.Addr())
	if !private || from.Bits() < 24 || !from.Contains(tip) {
		return from, nil, fmt.Errorf("сервер назвал своими адресами %s, такого быть не должно", from)
	}
	for _, h := range home {
		if h.Overlaps(from) {
			return from, nil, fmt.Errorf("адреса пользователей сервера (%s) совпадают с сетью этого роутера %s", from, h)
		}
	}
	for _, t := range m.To {
		n, err := netip.ParsePrefix(t)
		if err != nil || !n.Addr().Is4() || n.Bits() < 8 || n.Addr().IsLoopback() || n.Addr().IsMulticast() || n.Overlaps(from) || slices.ContainsFunc(to, n.Overlaps) {
			return from, nil, unread
		}
		to = append(to, n.Masked())
	}
	return from, to, nil
}

func homeNets() (out []netip.Prefix) {
	l, _ := net.Interfaces()
	for _, i := range l {
		as, _ := i.Addrs()
		for _, a := range as {
			if p, err := netip.ParsePrefix(a.String()); err == nil && p.Addr().Is4() && i.Name != adapter {
				out = append(out, p.Masked())
			}
		}
	}
	return out
}

// door: how the home stands towards the server's users, in one run
type door struct {
	heard time.Time
	asks  int  // questions sent into its silence
	known bool // it has been opened or shut in this run
	open  bool
	text  string // for status
}

// look: after everything that happens in a run, and every few seconds
func (d *door) look(dev uint32, tip netip.Addr, now time.Time) string {
	said := netsSaid.Swap(nil)
	switch {
	case !letsIn():
		if d.text = ""; loadOpts().Networks {
			d.text = "Домашние сети: закрыты: csq-socks ещё подключён по прежней ссылке. Новая действует после csq-socks down и csq-socks tun (или up)."
		}
		d.shut()
	case said != nil:
		d.heard, d.asks = now, 0
		d.take(*said, dev, tip)
	case streams.Load() == 0: // nothing comes in, and nobody could say anything
		d.heard, d.asks = now, min(d.asks, 3) // after hours of silence the next question would be hours away
	case now.Sub(d.heard) > netsQuiet:
		d.text = ""
		d.shut()
	}
	return d.text
}

// late: the server's word has not come, and it is time to send something. A server started again has none of the old streams, and the core
// notices when what it sends stays unanswered; in a home where nobody sends anything it would never know, and the home stay shut. Three times
// soon, then every [netsQuiet]: an older server never speaks, until it is updated.
func (d *door) late(now time.Time) bool {
	wait := netsLate * time.Duration(d.asks+1)
	if d.asks >= 3 {
		wait = 3*netsLate + netsQuiet*time.Duration(d.asks-2)
	}
	if !letsIn() || streams.Load() == 0 || now.Sub(d.heard) < wait {
		return false
	}
	d.asks++
	return true
}

func (d *door) take(said string, dev uint32, tip netip.Addr) {
	from, to, err := parseNets(said, tip, homeNets())
	d.text = ""
	if err == nil && len(to) > 0 {
		var lan []netip.Prefix
		if lan, err = lanNets(); err == nil {
			d.known = false // from here on something may be there, whatever comes of it
			if err = routeInto(from, dev); err == nil {
				err = openNets(from, to)
			}
		}
		if err == nil {
			d.known, d.open = true, true
			d.text = openText(from, to, lan)
			return
		}
	}
	if err != nil {
		d.text = "Домашние сети: закрыты: " + err.Error() + "."
	}
	d.shut()
}

func openText(from netip.Prefix, to, lan []netip.Prefix) (s string) {
	var open, none []netip.Prefix
	for _, n := range to {
		if slices.ContainsFunc(lan, n.Overlaps) {
			open = append(open, n)
		} else {
			none = append(none, n)
		}
	}
	s = "Домашние сети:"
	if len(open) > 0 {
		s += " пользователям сервера, которым разрешил его владелец, открыто: " + names(open) + ". Они приходят с адресов " + from.String() + "."
	}
	if len(none) > 0 {
		s += " Среди сетей lan этого роутера нет " + names(none) + ": проверьте, тот ли адрес указал владелец сервера."
	}
	return s
}

// lanNets: where the firewall's zone lan leads
func lanNets() (l []netip.Prefix, err error) {
	out, _ := command("fw4", "-q", "zone", "lan")
	var devs []uint32
	for _, n := range strings.Fields(out) {
		if i, err := net.InterfaceByName(n); err == nil {
			devs = append(devs, uint32(i.Index))
		}
	}
	if len(devs) == 0 { // written now, it would be written again every minute
		return nil, errors.New("межсетевой экран роутера выключен, или в нём нет зоны lan")
	}
	routes, err := mainRoutes()
	for _, r := range routes {
		if r.to.Bits() > 1 && slices.Contains(devs, r.dev) {
			l = append(l, r.to)
		}
	}
	return l, err
}

func (d *door) shut() {
	if d.known && !d.open {
		return
	}
	if err := shutNets(); err != nil {
		d.text = "Домашние сети: закрыть не удалось: " + err.Error()
		return // and again in a few seconds
	}
	d.known, d.open = true, false
}

func names(l []netip.Prefix) string {
	var out []string
	for _, n := range l {
		out = append(out, n.String())
	}
	return strings.Join(out, ", ")
}

// openNets: the firewall's own rule, since no table of ours can undo its refusal. The router itself stays closed to the tunnel.
func openNets(from netip.Prefix, to []netip.Prefix) error {
	return alone(func() error {
		there, dest := uci("get", netsRule) == "rule", strings.ReplaceAll(names(to), ",", "")
		if there && uci("get", netsRule+".src_ip") == from.String() && uci("get", netsRule+".dest_ip") == dest &&
			uci("get", netsRule+".src") == "csqtt" && uci("get", netsRule+".dest") == "lan" {
			return nil
		}
		batch := ""
		if there {
			batch = "delete " + netsRule + "\n"
		}
		batch += "set " + netsRule + "=rule\n"
		for _, o := range []string{"name=csqtt-networks", "src=csqtt", "dest=lan", "family=ipv4", "proto=all", "src_ip=" + from.String(), "target=ACCEPT"} {
			batch += "set " + netsRule + "." + o + "\n"
		}
		for _, n := range to {
			batch += "add_list " + netsRule + ".dest_ip=" + n.String() + "\n"
		}
		return commit(batch, map[string]bool{"firewall": true})
	})
}

func shutNets() error {
	routesOut()
	return alone(func() error {
		if uci("get", netsRule) != "rule" {
			return nil
		}
		return commit("delete "+netsRule+"\n", map[string]bool{"firewall": true})
	})
}

// routeInto: p goes into the interface by the router's own table. A route of the owner's to the same addresses, or to some of them, stays,
// and is refused; out of a wider one (a provider's 10.0.0.0/8) p is taken, but never with the router's names.
func routeInto(p netip.Prefix, dev uint32) error {
	routes, err := mainRoutes()
	if err != nil {
		return err
	}
	b, _ := os.ReadFile(resolvFile)
	for _, s := range nameservers(string(b)) {
		if p.Contains(netip.MustParseAddr(s)) {
			return fmt.Errorf("среди адресов пользователей сервера (%s) DNS-сервер этого роутера %s", p, s)
		}
	}
	there := false
	for _, r := range routes {
		switch {
		case r.dev == dev && r.proto == ourRoute && r.to != p: // the server had other addresses
			say(changeRoute(r.to, dev, false))
		case r.dev == dev:
			there = there || r.to == p
		case r.to.Bits() >= p.Bits() && r.to.Overlaps(p):
			return fmt.Errorf("на роутере уже есть маршрут к адресам пользователей сервера (%s)", r.to)
		}
	}
	if there {
		return nil
	}
	return changeRoute(p, dev, true)
}

func routesOut() {
	routes, err := mainRoutes()
	say(err)
	for _, r := range routes {
		if r.proto == ourRoute {
			say(changeRoute(r.to, r.dev, false))
		}
	}
}
