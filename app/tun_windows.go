package main

// tun on Windows. A Wintun adapter "csq-socks" carries 0.0.0.0/1 + 128.0.0.0/1 (ahead of
// any default route), and its packets go to and from the client's UDP port. The client itself binds every socket to
// the physical network's address (--bind-ip): Windows sends a bound socket out of the interface that owns the address,
// past the tunnel's routes — the uid rule of tun on Linux. The kill switch is Windows Filtering Platform filters
// (firewall/): everything but the tunnel, the client's exe (from the csq-socks folder, and only run elevated), loopback,
// DHCP and the LAN is blocked, and the filters
// stay until csq-socks down or a reboot, whatever happens to this process. -dns: an IP, or by default the server's DNS,
// goes on the adapter; DoT/DoH go through a forwarder on 127.0.0.1:53 here; nothing else reaches a DNS server.

import (
	"errors"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"time"

	"golang.org/x/sys/windows"
	"golang.zx2c4.com/wireguard/tun"
	"golang.zx2c4.com/wireguard/windows/tunnel/winipcfg"

	"csq-socks/firewall"
)

const (
	adapter = "csq-socks"
	tunRoom = 0 // the room the interface wants in front of a packet

	followFailed = "Блокировка локальной сети: " // tunnel.follow's block
)

type physical struct {
	ip    netip.Addr
	alias string
}

// bindArgs: what binds the client's own sockets to this network
func (p physical) bindArgs() []string {
	if !p.ip.IsValid() {
		return nil
	}
	return []string{"--bind-ip", p.ip.String()}
}

func (p physical) same(q physical) bool { return p.ip == q.ip }

// netFound: physicalNet has found a network once in this run. Only the one goroutine that starts the client asks it
var netFound bool

// physicalNet: the network the client is started on. A run's first look waits a few seconds for an address that is not
// ready; a later one does not, the next look is 5 s away
func physicalNet() (physical, error) {
	p, checking, err := readyNet()
	for i := 0; checking && !netFound && i < 10; i++ {
		time.Sleep(time.Second)
		p, checking, err = readyNet()
	}
	netFound = netFound || err == nil
	return p, err
}

// readyNet: the interface of the default route with the lowest metric (ours excluded) and its IPv4 address. A new address
// is Tentative for a few seconds, while Windows checks that no other device has it (checking): nothing can bind to it
// yet, and the core takes that for a server out of reach
func readyNet() (_ physical, checking bool, _ error) {
	best, err := defaultRoute()
	if err != nil {
		return physical{}, false, err
	}
	addrs, err := winipcfg.GetUnicastIPAddressTable(windows.AF_INET)
	if err != nil {
		return physical{}, false, err
	}
	iface, _ := best.InterfaceLUID.Interface()
	for _, a := range addrs {
		if a.InterfaceLUID == best.InterfaceLUID && !a.Address.Addr().IsLinkLocalUnicast() {
			if a.DadState >= winipcfg.DadStateDeprecated { // that, or Preferred
				return physical{ip: a.Address.Addr(), alias: iface.Alias()}, false, nil
			}
			checking = checking || a.DadState == winipcfg.DadStateTentative
		}
	}
	return physical{}, checking, fmt.Errorf("У интерфейса маршрута по умолчанию, %s, нет адреса IPv4", iface.Alias())
}

// networkDNS: the DNS servers of the default route's interface
func networkDNS() (of []string) {
	best, err := defaultRoute()
	if err != nil {
		return nil
	}
	list, _ := best.InterfaceLUID.DNS()
	for _, a := range list {
		of = append(of, a.String())
	}
	return of
}

// defaultRoute: the one with the lowest metric, ours excluded
func defaultRoute() (*winipcfg.MibIPforwardRow2, error) {
	rows, err := winipcfg.GetIPForwardTable2(windows.AF_INET)
	if err != nil {
		return nil, err
	}
	var best *winipcfg.MibIPforwardRow2
	bestMetric := ^uint32(0)
	for i := range rows {
		r := &rows[i]
		if r.DestinationPrefix.Prefix().Bits() != 0 {
			continue
		}
		iface, err := r.InterfaceLUID.Interface()
		if err != nil || iface.Alias() == adapter {
			continue
		}
		ipif, err := r.InterfaceLUID.IPInterface(windows.AF_INET)
		if err != nil || !ipif.Connected {
			continue
		}
		if m := r.Metric + ipif.Metric; m < bestMetric {
			best, bestMetric = r, m
		}
	}
	if best == nil {
		return nil, errors.New("Нет маршрута по умолчанию: сеть подключена?")
	}
	return best, nil
}

// the kill switch is on while this file exists: written once the filters are in, removed with them (1.0.1's marker
// in Program Files counts too until an elevated run carries it over)
func killSwitchMarker() string { return filepath.Join(dataDir, "killswitch.on") }

func killSwitchOn() bool {
	if _, err := os.Stat(killSwitchMarker()); err == nil {
		return true
	}
	if old := legacyProgramDir(); old != "" {
		if _, err := os.Stat(filepath.Join(old, "killswitch.on")); err == nil {
			return true
		}
	}
	return false
}

func liftKillSwitch() {
	firewall.Disable()
	os.Remove(killSwitchMarker())
}

// lanRoutes: the owner's «локальная сеть: через туннель». Every link with a default route keeps its routes, and each of them gets its
// two halves on the adapter, ahead of it: what this computer opens goes into the tunnel. The client's bound sockets, and the answers to
// a connection that came in from the network, leave by the link that has their address, past these routes.
type lanRoutes struct {
	tun    winipcfg.LUID
	links  []uint64
	halves map[netip.Prefix]bool
}

// follow puts the routes as the network is now; true when the links changed (the filters name them)
func (l *lanRoutes) follow() bool {
	rows, err := winipcfg.GetIPForwardTable2(windows.AF_INET)
	if err != nil {
		return false
	}
	var links []uint64
	for i := range rows {
		id := uint64(rows[i].InterfaceLUID)
		if rows[i].DestinationPrefix.Prefix().Bits() == 0 && rows[i].InterfaceLUID != l.tun && !slices.Contains(links, id) {
			links = append(links, id)
		}
	}
	slices.Sort(links)
	want := map[netip.Prefix]bool{}
	for i := range rows {
		p := rows[i].DestinationPrefix.Prefix()
		if slices.Contains(links, uint64(rows[i].InterfaceLUID)) {
			for _, h := range halves(p) {
				want[h] = true
			}
		}
	}
	for h := range want {
		if !l.halves[h] && l.tun.AddRoute(h, netip.IPv4Unspecified(), 0) != nil {
			delete(want, h) // tried again at the next look
		}
	}
	for h := range l.halves {
		if !want[h] {
			l.tun.DeleteRoute(h, netip.IPv4Unspecified())
		}
	}
	changed := !slices.Equal(links, l.links)
	l.links, l.halves = links, want
	return changed
}

type tunnel struct {
	dev  tun.Device
	luid winipcfg.LUID
	mtu  int
	open bool // the local network is reached directly
	lan  lanRoutes
}

// openTunnel: the adapter, nothing on it yet
func openTunnel(mtu int, lan bool) (*tunnel, error) {
	dev, err := tun.CreateTUN(adapter, mtu)
	if err != nil {
		return nil, fmt.Errorf("Адаптер туннеля (wintun.dll лежит рядом с csq-socks.exe?): %v", err)
	}
	luid := winipcfg.LUID(dev.(*tun.NativeTun).LUID())
	return &tunnel{dev: dev, luid: luid, mtu: mtu, open: lan, lan: lanRoutes{tun: luid}}, nil
}

func (t *tunnel) setIP(ip netip.Addr) error {
	return t.luid.SetIPAddresses([]netip.Prefix{netip.PrefixFrom(ip, 32)})
}

// setAddr: the adapter's address, and every IPv4 route on it
func (t *tunnel) setAddr(ip netip.Addr) error {
	if err := t.setIP(ip); err != nil {
		return fmt.Errorf("Адрес туннеля: %v", err)
	}
	if ipif, err := t.luid.IPInterface(windows.AF_INET); err == nil {
		ipif.NLMTU, ipif.UseAutomaticMetric, ipif.Metric = uint32(t.mtu), false, 1 // metric 1: its DNS is asked first
		ipif.Set()
	}
	for _, r := range []string{"0.0.0.0/1", "128.0.0.0/1"} {
		if err := t.luid.AddRoute(netip.MustParsePrefix(r), netip.IPv4Unspecified(), 0); err != nil {
			return fmt.Errorf("Маршрут %s: %v", r, err)
		}
	}
	t.follow()
	return nil
}

// follow the network, every few seconds; true: what block put in is to be put in again
func (t *tunnel) follow() bool { return !t.open && t.lan.follow() }

// block: the kill switch, with these the only DNS servers it lets through
func (t *tunnel) block(dns []netip.Addr) error {
	if err := firewall.Enable(uint64(t.luid), clientExes(), dns, t.lan.links); err != nil {
		return err
	}
	if _, err := os.Stat(killSwitchMarker()); err != nil {
		os.WriteFile(killSwitchMarker(), []byte(time.Now().Format(time.RFC3339)+"\n"), 0o600)
	}
	return nil
}

func (t *tunnel) setDNS(dns []netip.Addr) error {
	if err := t.luid.SetDNS(windows.AF_INET, dns, nil); err != nil {
		return fmt.Errorf("DNS адаптера: %v", err)
	}
	return nil
}

// clientExes: every client this folder holds, for the kill switch
func clientExes() []string {
	var out []string
	for _, n := range []string{"client-2.6.1.exe", "client-2.1.9.exe", "client-2.0.0.exe"} {
		if p := filepath.Join(exeDir, n); fileExists(p) {
			out = append(out, p)
		}
	}
	return out
}
