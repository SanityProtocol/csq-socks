package main

// tun on macOS. A utun interface carries every IPv4 address in four /2 routes, and behind them stands the kill switch, in two layers:
//   - routes: 0.0.0.0/1, 128.0.0.0/1 and IPv6's halves refuse (to lo0). The utun and its routes go when this process goes; these stay.
//     The client's sockets are bound to the physical interface (--bind-if) and get two routes that only such sockets see. The default
//     route is never touched, so it still says which network is the physical one.
//   - pf, in an anchor of our own that macOS' own pf.conf already calls: the client (known by its group), the tunnel, the local network
//     and DHCP pass; a program that binds itself to Wi-Fi, another DNS server and global IPv6 do not.
//
// Both stay until csq-socks down or a restart of the Mac. The system's DNS is a key of its dynamic store, which a restart empties too.

import (
	"encoding/binary"
	"fmt"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"sync/atomic"
	"syscall"

	"golang.org/x/net/route"
	"golang.org/x/sys/unix"
	"golang.zx2c4.com/wireguard/tun"
)

const (
	adapter = "utun"
	tunRoom = 4 // the room the interface wants in front of a packet

	followFailed = "Блокировка: "

	coreGroup = 30261 // no account has it: only what root starts in it passes pf
	anchor    = "com.apple/000.csq-socks"
	dnsKey    = "State:/Network/Service/csq-socks/DNS"
)

var (
	quarters = []string{"0.0.0.0/2", "64.0.0.0/2", "128.0.0.0/2", "192.0.0.0/2"}
	halfs    = []netip.Prefix{netip.MustParsePrefix("0.0.0.0/1"), netip.MustParsePrefix("128.0.0.0/1")}
	halfs6   = []netip.Prefix{netip.MustParsePrefix("::/1"), netip.MustParsePrefix("8000::/1")}
)

type physical struct {
	ip    netip.Addr
	alias string     // the interface
	gw    netip.Addr // none: the interface has no neighbours (another VPN's)
}

func (p physical) same(q physical) bool { return p == q }

// bindArgs: what binds the client's own sockets to this network, whose way past the kill switch is put in first
func (p physical) bindArgs() []string {
	if p.alias == "" {
		return nil
	}
	if killSwitchOn() {
		passBy(p, routes())
	}
	return []string{"--bind-if", p.alias}
}

// row: a route of the kernel's table
type row struct {
	to    netip.Prefix
	gw    netip.Addr
	iface string
	flags int
}

func (r row) refuses() bool { return r.flags&unix.RTF_REJECT != 0 }
func (r row) scoped() bool  { return r.flags&unix.RTF_IFSCOPE != 0 } // seen only by sockets bound to its interface

func routes() []row {
	names := map[int]string{}
	if ifs, err := net.Interfaces(); err == nil {
		for _, i := range ifs {
			names[i.Index] = i.Name
		}
	}
	addr := func(a route.Addr) netip.Addr {
		switch v := a.(type) {
		case *route.Inet4Addr:
			return netip.AddrFrom4(v.IP)
		case *route.Inet6Addr:
			return netip.AddrFrom16(v.IP)
		}
		return netip.Addr{}
	}
	var out []row
	for _, family := range []int{syscall.AF_INET, syscall.AF_INET6} {
		b, err := route.FetchRIB(family, route.RIBTypeRoute, 0)
		if err != nil {
			continue
		}
		msgs, err := route.ParseRIB(route.RIBTypeRoute, b)
		if err != nil {
			continue
		}
		for _, m := range msgs {
			r, ok := m.(*route.RouteMessage)
			if !ok || len(r.Addrs) <= syscall.RTAX_NETMASK {
				continue
			}
			to := addr(r.Addrs[syscall.RTAX_DST])
			if !to.IsValid() {
				continue
			}
			bits := to.BitLen()
			if r.Flags&unix.RTF_HOST == 0 {
				bits = 0 // no mask: the default route
				if m := addr(r.Addrs[syscall.RTAX_NETMASK]); m.IsValid() {
					bits, _ = net.IPMask(m.AsSlice()).Size()
				}
			}
			out = append(out, row{to: netip.PrefixFrom(to.WithZone(""), bits), gw: addr(r.Addrs[syscall.RTAX_GATEWAY]), iface: names[r.Index], flags: r.Flags})
		}
	}
	return out
}

const otherVPN = "Весь трафик уже ведёт через себя другой VPN (%s): отключите его и повторите."

// physicalNet: the interface of the default route and its IPv4 address
func physicalNet() (physical, error) { return physicalIn(routes()) }

// networkDNS: the DNS servers of that interface
func networkDNS() []string {
	p, err := physicalNet()
	if err != nil {
		return nil
	}
	out, _ := sys("", "/usr/sbin/scutil", "--dns")
	return scopedDNS(out, p.alias)
}

func physicalIn(rows []row) (physical, error) {
	for _, r := range rows {
		if !r.to.Addr().Is4() || r.to.Bits() != 0 || r.scoped() || r.refuses() || r.iface == "" {
			continue
		}
		if strings.HasPrefix(r.iface, "utun") || strings.HasPrefix(r.iface, "ipsec") {
			// what it sends itself would not pass our kill switch, and the client's packets go through it
			return physical{}, fmt.Errorf(otherVPN, r.iface)
		}
		i, err := net.InterfaceByName(r.iface)
		if err != nil {
			continue
		}
		addrs, _ := i.Addrs()
		for _, a := range addrs {
			if n, ok := a.(*net.IPNet); ok {
				if ip, ok := netip.AddrFromSlice(n.IP); ok && ip.Unmap().Is4() && !ip.Unmap().IsLinkLocalUnicast() {
					return physical{ip: ip.Unmap(), alias: r.iface, gw: r.gw}, nil
				}
			}
		}
		return physical{}, fmt.Errorf("У интерфейса маршрута по умолчанию, %s, нет адреса IPv4", r.iface)
	}
	return physical{}, fmt.Errorf("Нет маршрута по умолчанию: сеть подключена?")
}

// sys: a command of macOS', what it says when it fails
func sys(stdin, name string, args ...string) (string, error) {
	cmd := exec.Command(name, args...)
	cmd.Env = []string{"PATH=/usr/bin:/bin:/usr/sbin:/sbin", "LC_ALL=C"}
	cmd.Stdin = strings.NewReader(stdin)
	b, err := cmd.CombinedOutput()
	if err != nil {
		return string(b), fmt.Errorf("%s %s: %s (%v)", filepath.Base(name), strings.Join(args, " "), strings.TrimSpace(string(b)), err)
	}
	return string(b), nil
}

// setRoute: add or delete; one there already, or gone already, is no error
func setRoute(what string, args ...string) error {
	out, err := sys("", "/sbin/route", append([]string{"-n", what}, args...)...)
	// route ends with 0 on most of what the kernel refuses, and says it
	if strings.Contains(out, "File exists") || strings.Contains(out, "not in table") {
		return nil
	}
	if err == nil && regexp.MustCompile("(?m): (Network is unreachable|Can't assign|Operation not permitted|Invalid argument|No such process)|bad ").MatchString(out) {
		err = fmt.Errorf("route %s %s: %s", what, strings.Join(args, " "), strings.TrimSpace(out))
	}
	return err
}

func family(p netip.Prefix) string {
	if p.Addr().Is4() {
		return "-inet"
	}
	return "-inet6"
}

// linkMoved: the kernel said something of the physical interface since the routes past the kill switch were last made
var linkMoved atomic.Bool

// watchLinks reads the kernel's messages for as long as this process runs: a link or an address came or went
func watchLinks() {
	fd, err := unix.Socket(unix.AF_ROUTE, unix.SOCK_RAW, 0)
	if err != nil {
		return
	}
	go func() {
		b := make([]byte, 4096)
		for {
			n, err := unix.Read(fd, b)
			if err == unix.EINTR || err == unix.ENOBUFS {
				linkMoved.Store(true) // messages were lost
				continue
			}
			if err != nil {
				return
			}
			if n >= 14 && moved(b[:n]) {
				linkMoved.Store(true)
			}
		}
	}()
}

// moved: by the head of a message (net/if.h): its type, then the interface
func moved(b []byte) bool {
	switch b[3] {
	case unix.RTM_IFINFO, unix.RTM_NEWADDR, unix.RTM_DELADDR:
		return int32(binary.NativeEndian.Uint16(b[12:])) == passIndex.Load()
	}
	return false
}

var passIndex atomic.Int32 // the interface passBy last made them for

// passBy: the two routes only the client's bound sockets see, as the network is now; what an earlier network left goes. A route
// through a router holds the router's own entry in the table, marked as a router's. When a link goes down that entry goes, and the
// route stays and leads nowhere, for good: a connect works, the packet does not. Only making the route anew helps.
func passBy(p physical, rows []row) {
	i, err := net.InterfaceByName(p.alias)
	if err == nil {
		passIndex.Store(int32(i.Index))
	}
	anew := linkMoved.Swap(false)
	if p.gw.IsValid() && !slices.ContainsFunc(rows, func(r row) bool {
		return r.to == netip.PrefixFrom(p.gw, 32) && r.iface == p.alias && r.flags&unix.RTF_ROUTER != 0
	}) {
		anew = true
	}
	for i, h := range halfs {
		if !anew && p.leadsOut(netip.AddrFrom4([4]byte{byte(1 + i*191), 0, 2, 1})) {
			continue
		}
		for _, r := range rows {
			if r.to == h && r.scoped() && !r.refuses() {
				setRoute("delete", "-net", h.String(), "-ifscope", r.iface)
			}
		}
		if p.gw.IsValid() {
			setRoute("add", "-net", h.String(), p.gw.String(), "-ifscope", p.alias)
		} else if p.alias != "" {
			setRoute("add", "-net", h.String(), "-interface", p.alias, "-ifscope", p.alias)
		}
	}
}

// leadsOut: a socket bound to this network finds its way to a, from this network's address. A UDP socket's connect sends nothing.
func (p physical) leadsOut(a netip.Addr) bool {
	i, err := net.InterfaceByName(p.alias)
	if err != nil {
		return false
	}
	fd, err := unix.Socket(unix.AF_INET, unix.SOCK_DGRAM, 0)
	if err != nil {
		return false
	}
	defer unix.Close(fd)
	if unix.SetsockoptInt(fd, unix.IPPROTO_IP, unix.IP_BOUND_IF, i.Index) != nil || unix.Connect(fd, &unix.SockaddrInet4{Addr: a.As4(), Port: 9}) != nil {
		return false
	}
	s, err := unix.Getsockname(fd)
	v4, ok := s.(*unix.SockaddrInet4)
	return err == nil && ok && netip.AddrFrom4(v4.Addr) == p.ip
}

func refusing(rows []row, h netip.Prefix) bool {
	return slices.ContainsFunc(rows, func(r row) bool { return r.to == h && r.refuses() && r.iface == "lo0" })
}

// killSwitchOn: read from the routes themselves, so nothing else has to remember it
func killSwitchOn() bool {
	rows := routes()
	return slices.ContainsFunc(append(slices.Clone(halfs), halfs6...), func(h netip.Prefix) bool { return refusing(rows, h) })
}

func liftKillSwitch() {
	sys("remove "+dnsKey+"\n", "/usr/sbin/scutil")
	rows := routes()
	for _, h := range append(slices.Clone(halfs), halfs6...) {
		if refusing(rows, h) {
			setRoute("delete", family(h), "-net", h.String(), loopback(h), "-reject")
		}
	}
	passBy(physical{}, rows)
	sys("", "/sbin/pfctl", "-q", "-a", anchor, "-F", "all")
	if t, err := os.ReadFile(tokenPath()); err == nil {
		sys("", "/sbin/pfctl", "-q", "-X", strings.TrimSpace(string(t)))
		os.Remove(tokenPath())
	}
}

func loopback(p netip.Prefix) string {
	if p.Addr().Is4() {
		return "127.0.0.1"
	}
	return "::1"
}

// tokenPath: pf is held on by a reference of ours, given back by its number: pf that something else holds stays on
func tokenPath() string { return filepath.Join(tunDir, "pf.token") }

type tunnel struct {
	dev   tun.Device
	name  string
	open  bool // the local network is reached directly
	ip    netip.Addr
	links []string // not open: the interfaces that lead into it
	ticks int
	shut  bool // block is done: what it put in stays in
}

// openTunnel: the interface, nothing on it yet
func openTunnel(mtu int, lan bool) (*tunnel, error) {
	dev, err := tun.CreateTUN(adapter, mtu)
	if err != nil {
		return nil, fmt.Errorf("Интерфейс туннеля: %v", err)
	}
	name, err := dev.Name()
	if err != nil {
		dev.Close()
		return nil, fmt.Errorf("Интерфейс туннеля: %v", err)
	}
	watchLinks()
	return &tunnel{dev: dev, name: name, open: lan}, nil
}

func (t *tunnel) setIP(ip netip.Addr) error {
	if _, err := sys("", "/sbin/ifconfig", t.name, "inet", ip.String(), ip.String(), "netmask", "255.255.255.255", "up"); err != nil {
		return fmt.Errorf("Адрес туннеля: %v", err)
	}
	t.ip = ip
	// a route keeps the address it was made with, also once the interface has another: made anew, and so are localIn's
	for _, r := range routes() {
		if r.iface == t.name && r.to.Addr().Is4() && r.to.Bits() >= 2 && r.to.Bits() < 32 {
			setRoute("delete", "-net", r.to.String(), "-interface", t.name)
		}
	}
	for _, q := range quarters {
		if err := setRoute("add", "-net", q, "-interface", t.name); err != nil {
			return fmt.Errorf("Маршрут %s: %v", q, err)
		}
	}
	if !t.open {
		t.localIn(routes())
	}
	return nil
}

// setAddr: the interface's address, and every IPv4 route on it
func (t *tunnel) setAddr(ip netip.Addr) error {
	rows := routes()
	for _, r := range rows {
		if slices.Contains(halfs, r.to) && !r.refuses() && !r.scoped() {
			return fmt.Errorf(otherVPN, r.iface)
		}
	}
	if p, err := physicalIn(rows); err == nil {
		passBy(p, rows)
	}
	if err := t.setIP(ip); err != nil {
		return err
	}
	t.follow()
	return nil
}

// follow the network, every few seconds: a new lease or another Wi-Fi takes routes away, and they are put back here; true: what block
// put in is to be put in again
func (t *tunnel) follow() bool {
	rows := routes()
	if p, err := physicalIn(rows); err == nil {
		passBy(p, rows)
	}
	if t.shut || killSwitchOn() {
		refuse(rows)
	}
	if n := len(quarters); t.ip.IsValid() {
		for _, r := range rows {
			if r.iface == t.name && r.to.Bits() == 2 && r.to.Addr().Is4() {
				n--
			}
		}
		if n > 0 {
			t.setIP(t.ip)
		}
	}
	changed := false
	if !t.open {
		links := t.localIn(rows)
		changed, t.links = !slices.Equal(links, t.links), links
	}
	// pf is looked at every 15 s: it takes a command
	if t.ticks++; t.ticks%3 == 0 {
		out, err := sys("", "/sbin/pfctl", "-s", "info")
		in, _ := sys("", "/sbin/pfctl", "-a", anchor, "-s", "rules")
		if err == nil && (!strings.Contains(out, "Status: Enabled") || !strings.Contains(in, "block")) {
			os.Remove(tokenPath())
			changed = true
		}
	}
	return changed
}

// localIn: the owner's «локальная сеть: через туннель». Every interface with a default route keeps its routes, and each of its networks
// gets its two halves on the tunnel, ahead of it; the neighbours this Mac already spoke to have routes of their own, which go
func (t *tunnel) localIn(rows []row) []string {
	var links []string
	for _, r := range rows {
		if r.to.Addr().Is4() && r.to.Bits() == 0 && r.iface != "" && r.iface != t.name && !r.refuses() && !slices.Contains(links, r.iface) {
			links = append(links, r.iface)
		}
	}
	slices.Sort(links)
	want, have := map[netip.Prefix]bool{}, map[netip.Prefix]bool{}
	keep := map[netip.Addr]bool{}
	for _, r := range rows {
		if r.to.Bits() == 0 {
			keep[r.gw] = true
		}
		if r.iface == t.name && r.to.Bits() > 2 && r.to.Bits() < 32 {
			have[r.to] = true
		}
		if slices.Contains(links, r.iface) && !r.scoped() && r.to.Bits() > 2 && !r.gw.IsValid() {
			for _, h := range halves(r.to) {
				want[h] = true
			}
		}
	}
	for h := range want {
		if !have[h] {
			setRoute("add", "-net", h.String(), "-interface", t.name)
		}
	}
	for h := range have {
		if !want[h] {
			setRoute("delete", "-net", h.String(), "-interface", t.name)
		}
	}
	for _, r := range rows {
		if slices.Contains(links, r.iface) && r.flags&unix.RTF_LLINFO != 0 && r.to.Addr().Is4() && r.to.Bits() == 32 && r.to.Addr().IsPrivate() && !keep[r.to.Addr()] {
			setRoute("delete", "-host", r.to.Addr().String(), "-ifscope", r.iface)
		}
	}
	return links
}

func refuse(rows []row) error {
	for _, h := range append(slices.Clone(halfs), halfs6...) {
		if !refusing(rows, h) {
			if err := setRoute("add", family(h), "-net", h.String(), loopback(h), "-reject"); err != nil {
				return err
			}
		}
	}
	return nil
}

// block: the kill switch, with these the only DNS servers it lets through
func (t *tunnel) block(dns []netip.Addr) error {
	main, err := sys("", "/sbin/pfctl", "-s", "rules")
	if err != nil {
		return err
	}
	if !strings.Contains(main, "anchor \"com.apple/*\"") {
		return fmt.Errorf("в /etc/pf.conf этого Mac нет правила anchor \"com.apple/*\", без него блокировка не работает")
	}
	if _, err := sys(t.rules(dns), "/sbin/pfctl", "-q", "-a", anchor, "-f", "-"); err != nil {
		return err
	}
	if _, err := os.Stat(tokenPath()); err != nil {
		out, err := sys("", "/sbin/pfctl", "-E")
		if err != nil {
			return err
		}
		// pf ran before us: what it remembers of this network's connections would pass over the rules above. The client's is made anew.
		if p, err := physicalNet(); err == nil {
			sys("", "/sbin/pfctl", "-q", "-k", p.ip.String())
		}
		if m := regexp.MustCompile("Token : ([0-9]+)").FindStringSubmatch(out); m != nil {
			if err := os.WriteFile(tokenPath(), []byte(m[1]+"\n"), 0o600); err != nil {
				return err
			}
		}
	}
	if err := refuse(routes()); err != nil {
		return err
	}
	t.shut = true
	return nil
}

const private = "{ 10.0.0.0/8 172.16.0.0/12 192.168.0.0/16 169.254.0.0/16 }"

func (t *tunnel) rules(dns []netip.Addr) string {
	var b strings.Builder
	say := func(f string, a ...any) { fmt.Fprintf(&b, f+"\n", a...) }
	// the client, also in the middle of a connection it already has
	say("pass out quick proto tcp from any to any group %d flags any keep state", coreGroup)
	say("pass out quick proto udp from any to any group %d keep state", coreGroup)
	if len(dns) > 0 {
		for _, d := range dns {
			on := "on " + t.name
			if d.IsLoopback() {
				on = "on lo0"
			} else if t.open && dnsTyped && d.IsPrivate() {
				on = "" // one of the local network, its own choice; the server's never leaves by it
			}
			say("pass out quick %s proto { tcp udp } from any to %s port 53 no state", on, d)
		}
		say("pass quick on lo0 all no state")
		say("block return out quick proto { tcp udp } from any to any port 53")
	}
	// no state: one would let a connection older than the tunnel out by Wi-Fi once the tunnel is gone
	say("pass quick on lo0 all no state")
	say("pass quick on %s all no state", t.name)
	say("pass out quick inet proto udp from any port 68 to any port 67 keep state")
	say("pass in quick inet proto udp from any port 67 to any port 68")
	say("pass out quick inet6 proto udp from fe80::/10 port 546 to any port 547 keep state")
	say("pass quick inet6 proto icmp6 all icmp6-type { neighbrsol neighbradv routersol routeradv redir }")
	for _, l := range t.links {
		say("block return out quick on %s inet from any to %s", l, private)
	}
	// by direction: what comes in from the internet is addressed to the local network too, to this Mac, and its answer would go out
	say("pass out quick inet from any to { %s 224.0.0.0/4 255.255.255.255 } flags any keep state", strings.Trim(private, "{} "))
	say("pass in quick inet from %s to any flags any keep state", private)
	say("pass out quick inet6 from any to { fe80::/10 ff00::/8 } flags any keep state")
	say("pass in quick inet6 from fe80::/10 to any flags any keep state")
	say("block return out quick all")
	say("block drop in quick all")
	return b.String()
}

func (t *tunnel) setDNS(dns []netip.Addr) error {
	var list []string
	for _, d := range dns {
		list = append(list, d.String())
	}
	// for every name ("" matches all), ahead of the network's own
	_, err := sys("d.init\nd.add ServerAddresses * "+strings.Join(list, " ")+"\nd.add SupplementalMatchDomains * \"\"\nset "+dnsKey+"\n", "/usr/sbin/scutil")
	if err != nil {
		return fmt.Errorf("DNS: %v", err)
	}
	return nil
}
