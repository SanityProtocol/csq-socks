//go:build windows || darwin

package main

// csq-socks tun: ALL traffic through csqtt. A tunnel interface carries every IPv4 address (IPv6 is refused), and its packets go to and
// from the client's UDP port. The client's own sockets leave by the physical network, past the tunnel's routes (physical.bindArgs),
// and the kill switch lets nothing else out: it stays until csq-socks down or a reboot, whatever happens to this process.
// -dns: an IP, or by default the server's DNS, goes on the interface; DoT/DoH go through a forwarder on 127.0.0.1:53 here; nothing
// else reaches a DNS server.
//
// How each part is done is the system's (tun_windows.go): physicalNet, openTunnel and the tunnel's setAddr, setIP, follow, block and
// setDNS, killSwitchOn and liftKillSwitch.

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"strconv"
	"strings"
	"sync/atomic"
	"time"
)

// dnsTyped: the DNS servers are named by the user or the server's owner (-dns), not the server's own
var dnsTyped bool

// tunRun: from the first tunnel IP on. restart starts the client again bound to another physical network.
func tunRun(st *state, fail func(string) error, cl *clientRun, cport int, tip netip.Addr,
	serverDNS []string, o settings, pl plan, ph physical, restart func(physical) (*clientRun, error), placeless <-chan struct{}) error {
	keep := killSwitchOn() // an earlier tun's: a tun that fails leaves it on, as it found it
	mtu := envInt("MTU", o.MTU)
	t, err := openTunnel(mtu, pl.LAN)
	if err != nil {
		return fail(err.Error())
	}
	cleanup := func(why string) error {
		if !keep {
			liftKillSwitch()
		}
		t.dev.Close()
		return fail(why)
	}
	if err := t.setAddr(tip); err != nil {
		return cleanup(err.Error())
	}

	// the pump: one socket; the client's port can change when the client restarts on another network
	uc, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		return cleanup("Сокет обмена: " + err.Error())
	}
	uc.SetReadBuffer(4 << 20)
	uc.SetWriteBuffer(4 << 20)
	var dst atomic.Pointer[net.UDPAddr]
	dst.Store(&net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: cport})
	go func() { // adapter → client
		bufs, sizes := [][]byte{make([]byte, tunRoom+65535)}, []int{0}
		for {
			n, err := t.dev.Read(bufs, sizes, tunRoom)
			if err != nil {
				if errors.Is(err, os.ErrClosed) {
					return
				}
				continue
			}
			for i := 0; i < n; i++ {
				uc.WriteToUDP(bufs[i][tunRoom:tunRoom+sizes[i]], dst.Load())
			}
		}
	}()
	go func() { // client → adapter
		buf := make([]byte, tunRoom+65535)
		for {
			n, _, err := uc.ReadFromUDP(buf[tunRoom:])
			if err != nil {
				time.Sleep(50 * time.Millisecond) // ICMP port unreachable before the client listens
				continue
			}
			t.dev.Write([][]byte{buf[:tunRoom+n]}, tunRoom)
		}
	}()

	// the kill switch next, before any of our own traffic: an earlier tun's filters still in place only let its
	// adapter through, not this one. A DoH URL's host is looked up at the server's DNS: that server is allowed
	// until it is, then the filters are put in again without it.
	spec := pl.DNS
	if v, err := checkDNS(spec); err == nil {
		spec = v
	}
	loop := netip.MustParseAddr("127.0.0.1")
	var allowDNS, adapterDNS []netip.Addr
	var dohHost string
	switch {
	case spec == "default": // the server's DNS, as in up, and the only one the filters let through: the system's is
		// often the router's, which the LAN exemption reaches past the tunnel
		for _, d := range serverDNS {
			if a, err := netip.ParseAddr(strings.TrimSpace(d)); err == nil && a.Is4() {
				allowDNS = append(allowDNS, a)
			}
		}
		adapterDNS = allowDNS
	case strings.HasPrefix(spec, "tls://") || strings.HasPrefix(spec, "https://"):
		allowDNS, adapterDNS = []netip.Addr{loop}, []netip.Addr{loop}
		if u, err := url.Parse(spec); err == nil && strings.HasPrefix(spec, "https://") {
			if _, err := netip.ParseAddr(u.Hostname()); err != nil {
				dohHost = u.Hostname()
			}
		}
	default:
		dnsTyped = true
		for _, d := range strings.Split(spec, ",") {
			if a, err := netip.ParseAddr(strings.TrimSpace(d)); err == nil {
				allowDNS = append(allowDNS, a)
			}
		}
		adapterDNS = allowDNS
	}
	bootstrap, _ := netip.ParseAddr(strings.TrimSpace(serverDNS[0]))
	setup := allowDNS
	if dohHost != "" && bootstrap.IsValid() {
		setup = append(append([]netip.Addr{}, allowDNS...), bootstrap)
	}
	if err := t.block(setup); err != nil {
		return cleanup("Блокировка: " + err.Error())
	}

	if allowDNS != nil && adapterDNS[0] == loop {
		// the forwarder's own connection goes out like any program's: through the tunnel
		dialTCP := (&net.Dialer{Timeout: 10 * time.Second}).DialContext
		if dohHost != "" {
			res := &net.Resolver{PreferGo: true, Dial: func(ctx context.Context, network, _ string) (net.Conn, error) {
				return (&net.Dialer{}).DialContext(ctx, network, netip.AddrPortFrom(bootstrap, 53).String())
			}}
			ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
			ips, err := res.LookupNetIP(ctx, "ip4", dohHost)
			cancel()
			if err != nil || len(ips) == 0 {
				return cleanup(fmt.Sprintf("Не удалось найти адрес %s через %s: %v", dohHost, bootstrap, err))
			}
			pin, dial := ips[0].String(), dialTCP
			dialTCP = func(ctx context.Context, network, addr string) (net.Conn, error) {
				_, port, _ := net.SplitHostPort(addr)
				return dial(ctx, network, net.JoinHostPort(pin, port))
			}
			if err := t.block(allowDNS); err != nil { // the server's DNS out again
				return cleanup("Блокировка: " + err.Error())
			}
		}
		pc, err := net.ListenPacket("udp", "127.0.0.1:53")
		if err != nil {
			return cleanup("Пересылке DNS нужен 127.0.0.1:53, а он занят: " + err.Error())
		}
		r := newResolver(spec, dialTCP)
		go r.serveDNS(pc)
		go r.warm()
	}
	if adapterDNS != nil {
		if err := t.setDNS(adapterDNS); err != nil {
			return cleanup(err.Error())
		}
	}

	shown := []string{spec}
	if spec == "default" && adapterDNS != nil {
		shown = nil
		for _, a := range adapterDNS {
			shown = append(shown, a.String())
		}
	}
	st.Phase, st.TIP, st.DNS, st.Detail = "up", tip.String(), shown, ""
	st.Phys = ph.alias + " " + ph.ip.String()
	writeState(*st)

	// the client's sockets are bound to the physical network: when that changes (another Wi-Fi, a new lease, a
	// cable) the client is started again on the new one. The filters stay all along: blocked meanwhile, not leaked.
	blocked := func(why string) {
		st.Phase, st.Detail = "blocked", why+" — "+blockedTill
		writeState(*st)
	}
	// the running client's exit, held here: stop() reads cl.exited, so it is never set to nil on the client itself
	exited := cl.exited
	over := false       // the server has no place for this computer: the client is not started again
	var again time.Time // a client that ended because the key's places are taken: started again then, until one is free
	var why string      // what status says of that start
	pause := 30 * time.Second
	for tick := time.NewTicker(5 * time.Second); ; {
		select {
		case f := <-cl.found: // a client started again is through
			port, _ := strconv.Atoi(f[0])
			dst.Store(&net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: port})
			if a, err := netip.ParseAddr(f[1]); err == nil && a != tip {
				tip = a
				t.setIP(tip)
			}
			st.Phase, st.TIP, st.Detail = "up", tip.String(), ""
			pause = 30 * time.Second
			writeState(*st)
		case <-cl.serverGone: // started again on another network, «С сервера» got no calls there: restart goes on as its own call
			cl.stop()
			if cl, err = restart(ph); err != nil {
				blocked("Не удалось снова запустить клиент: " + err.Error())
				cl = &clientRun{}
			}
			exited = cl.exited
		case <-placeless:
			over = true
			cl.stop()
			blocked("Сервер не принял этот компьютер")
			cl, exited = &clientRun{}, nil
		case <-exited:
			blocked("Клиент завершился")
			exited = nil // a nil channel: from here on, only a network change starts it again, or a full key's next try
			if readFacts().Full {
				again, why = time.Now().Add(time.Minute), "Свободного места для этого компьютера ещё нет"
			} else if clientAgain && !cl.turnedAway() {
				// a network that is not ready yet, after a sleep or on another Wi-Fi
				again, why = time.Now().Add(pause), "Клиент завершился"
				pause = min(2*pause, 5*time.Minute)
				st.Detail = fmt.Sprintf("Клиент завершился, csq-socks запустит его снова в %s — %s", again.Format("15:04:05"), blockedTill)
				writeState(*st)
			}
		case <-tick.C:
			if t.follow() {
				if err := t.block(allowDNS); err != nil {
					st.Detail = followFailed + err.Error()
					writeState(*st)
				}
			}
			p, err := physicalNet()
			retry := !again.IsZero() && time.Now().After(again)
			if err != nil && retry && clientAgain && !strings.HasPrefix(st.Detail, err.Error()) {
				blocked(err.Error()) // why it is not started yet
			}
			if err != nil || over || p.same(ph) && !retry {
				continue
			}
			ph, again = p, time.Time{}
			st.Phase, st.Phys, st.Detail = "reconnecting", p.alias+" "+p.ip.String(), "Сеть сменилась"
			if retry {
				st.Detail = why
			}
			writeState(*st)
			cl.stop() // as the app stops it: it leaves its VK call and releases its relays
			if cl, err = restart(p); err != nil {
				blocked("Не удалось снова запустить клиент: " + err.Error())
				cl = &clientRun{}
			}
			exited = cl.exited
		}
	}
}

// exitIPDirect: the exit as any program sees it (tun routes everything)
func exitIPDirect() string {
	req, _ := http.NewRequest("GET", exitURL, nil)
	req.Header.Set("User-Agent", "curl/8")
	r, err := (&http.Client{Timeout: 15 * time.Second}).Do(req)
	if err != nil {
		return "пока нет ответа"
	}
	defer r.Body.Close()
	b, _ := io.ReadAll(io.LimitReader(r.Body, 256))
	return string(bytes.TrimSpace(b))
}
