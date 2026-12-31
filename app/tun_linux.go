package main

// A run on a router, from the first tunnel address on. The core moves the packets itself: it is handed csqtt0 as an open file
// (--tun-uds), and this program keeps the same file, so the interface outlives a core that is started again.

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"os"
	"strings"
	"sync/atomic"
	"syscall"
	"time"
)

var (
	noAddr    netip.Addr
	connected atomic.Bool // this run has had its tunnel
	streams   atomic.Int64
	sent      atomic.Int64 // bytes, by the core that runs
	received  atomic.Int64
	coreSock  atomic.Pointer[string]
)

const (
	lostAfter = 60 * time.Second // no stream for so long: the tunnel is down
	backAfter = 30 * time.Second // and up again once one has held so long
	askSoon   = 20 * time.Second // pulse: the first question, and the second after one without an answer
	giveUpOn  = 10 * time.Minute // a core without a stream: another one begins, and asks for the server's address anew
	logTop    = 256 << 10
)

type physical struct {
	ip    netip.Addr
	alias string
}

// bindArgs: where the core takes the interface from; a name of its own each start
func (p physical) bindArgs() []string {
	name := fmt.Sprintf("csq-socks-%d-%d", os.Getpid(), time.Now().UnixNano())
	coreSock.Store(&name)
	streams.Store(0)
	sent.Store(0)
	received.Store(0)
	return []string{"--tun-uds", name}
}

func (p physical) same(q physical) bool { return p.ip == q.ip }

// physicalNet: the address the router's own traffic leaves with; no packet is sent
func physicalNet() (physical, error) {
	c, err := net.Dial("udp4", "192.0.2.1:53") // an address nobody routes anywhere
	if err != nil {
		return physical{}, errors.New("Нет маршрута в интернет: провайдер подключён?")
	}
	defer c.Close()
	a := c.LocalAddr().(*net.UDPAddr).AddrPort().Addr()
	p := physical{ip: a}
	if l, err := net.Interfaces(); err == nil {
		for _, i := range l {
			as, _ := i.Addrs()
			for _, x := range as {
				if n, ok := x.(*net.IPNet); ok && n.IP.Equal(a.AsSlice()) {
					p.alias = i.Name
				}
			}
		}
	}
	return p, nil
}

// networkDNS: the provider's, which the router itself was given
func networkDNS() []string {
	b, _ := os.ReadFile(resolvFile)
	return nameservers(string(b))
}

// onLine: every line of the core; its STATS event says at least every 3 s how many streams carry
func onLine(l string) {
	if _, nets, ok := strings.Cut(l, eventPrefix+"NETWORKS|"); ok {
		hearNets(nets)
		return
	}
	_, payload, ok := strings.Cut(l, eventPrefix+"STATS|")
	if !ok {
		return
	}
	var s struct {
		Active  int64
		Waiting bool  // the server does not answer
		Up      int64 `json:"bytes_up"`
		Down    int64 `json:"bytes_down"`
	}
	if json.Unmarshal([]byte(payload), &s) == nil {
		if s.Waiting {
			s.Active = 0
		}
		streams.Store(s.Active)
		sent.Store(s.Up)
		received.Store(s.Down)
	}
}

var theHome atomic.Pointer[home]

// lift: the home back on the owner's own routes
func lift() {
	h := theHome.Load()
	if h == nil {
		h = &home{resets: endOffloaded}
	}
	h.mu.Lock()
	h.over = true
	say(h.set(wayNone))
	h.mu.Unlock()
}

// leave: this process was asked to stop. With -fallback block the home stays shut: a restart, an update and the router going down are
// no word of the owner's to open it; csq-socks down is, and lifts after us.
func leave() {
	if mode, worked := readMode(); mode != "tun" || !worked || loadOpts().Fallback != "block" {
		lift()
		return
	}
	if h := theHome.Load(); h != nil {
		h.mu.Lock()
		h.over, h.guard = true, true // nobody is left to put a rule back
		say(h.set(wayBlocked))
		h.mu.Unlock()
	}
}

// tunRun: from the first tunnel address on; restart starts the core again
func tunRun(st *state, fail func(string) error, cl *clientRun, _ int, tip netip.Addr,
	serverDNS []string, o settings, pl plan, ph physical, restart func(physical) (*clientRun, error), placeless <-chan struct{}) error {
	whole := st.Mode == "tun"
	h := theHome.Load() // serve's: it knows how the home stands
	end := func(why string) error {
		cl.stop()
		return fail(why)
	}
	var file *os.File
	var err error
	for i := 0; ; i++ { // a core whose parent was killed holds the interface 2 s more
		if file, h.index, err = makeTun(adapter); err == nil || !errors.Is(err, syscall.EBUSY) || i == 20 {
			break
		}
		time.Sleep(500 * time.Millisecond)
	}
	if errors.Is(err, os.ErrNotExist) {
		return end("Нет /dev/net/tun: установите пакет kmod-tun")
	}
	if err != nil {
		return end("Интерфейс " + adapter + ": " + err.Error())
	}
	defer file.Close()
	mtu := envInt("MTU", o.MTU)
	if err := setAddress(h.index, tip, mtu); err != nil {
		return end(err.Error())
	}
	if err := handOver(*coreSock.Load(), file); err != nil {
		return end("Интерфейс " + adapter + ": " + err.Error())
	}
	if err := configure(); err != nil {
		return end(err.Error())
	}

	first := func(l []string) netip.Addr {
		for _, d := range l {
			if a, err := netip.ParseAddr(strings.TrimSpace(d)); err == nil && a.Is4() {
				return a
			}
		}
		return noAddr
	}
	c, _ := loadConn()
	fixed := ownerNow(c).DNS
	see := func() error {
		names, chosen := serverDNS, fixed
		if v, err := checkDNS(pl.DNS); err == nil && v != "default" {
			names, chosen = []string{v}, true
		}
		v, err := look(first(names), chosen)
		if err != nil {
			return err
		}
		h.see(v)
		st.DNS = nil
		if v.dns.IsValid() {
			st.DNS = []string{v.dns.String()}
		} else if v.own {
			st.DNS = []string{"own"}
		}
		saveLan(v.names)
		return nil
	}
	show := func(phase, detail string) {
		if st.Phase != phase || st.Detail != detail {
			fmt.Println(strings.TrimSpace(phaseRU(phase) + " " + detail))
		}
		st.Phase, st.Detail, st.TIP = phase, detail, tip.String()
		st.Phys = strings.TrimSpace(ph.alias + " " + ph.ip.String())
		writeState(*st)
	}
	turn := func(w way, phase string) error {
		var err error
		if whole {
			if err = h.put(w); err != nil { // refused: say where the home really is
				phase = map[way]string{wayNone: "direct", wayBlocked: "blocked", wayTunnel: "up"}[h.now]
			}
		}
		why := ""
		if err != nil {
			why = err.Error()
		} else if mode, worked := readMode(); w == wayTunnel && mode != "" && !worked {
			saveMode(mode) // before it is said: with -fallback block a stop right after «Подключено» leaves the home shut
		}
		show(phase, why)
		return err
	}
	h.take()
	defer h.hold()
	if whole {
		if err := see(); err != nil {
			return end(err.Error())
		}
	}
	if err := turn(wayTunnel, "up"); err != nil {
		return end(err.Error())
	}
	if os.Getenv("CSQ_TRY") == "" {
		syscall.Sync() // the link too: a power cut a minute later takes nothing back
	}
	connected.Store(true)
	seldom.Store(false)
	st.Need = ""

	d := &door{heard: time.Now()}
	exited, holder := cl.exited, cl // holder: the core that has the interface
	ran := true                     // the core that runs has had a stream
	var again time.Time             // it ended: another one is started then
	var settled <-chan time.Time
	carried := time.Now() // when a stream was last there
	tried := carried      // when the core that runs began
	var since time.Time   // and since when, without a break
	life := pulse{heard: time.Now()}
	start := func(p physical) error {
		again, ran, tried, life = time.Time{}, false, time.Now(), pulse{heard: time.Now()}
		n, err := restart(p)
		if err != nil {
			return end(err.Error())
		}
		cl, exited = n, n.exited
		return nil
	}
	// a core that ends after it ran is started again at once, with what is known; one that never came through ends this run, and the
	// next begins with everything read anew (serve)
	for tick := time.NewTicker(5 * time.Second); ; {
		var err error
		select {
		case f := <-cl.found: // a core started again is through, or the server gave the one that runs another address
			if a, err := netip.ParseAddr(f[1]); err == nil {
				tip = a
			}
			if f[2] != "" {
				serverDNS = strings.Split(f[2], ",")
			}
			if whole {
				say(see())
			}
			if err := setAddress(h.index, tip, mtu); err != nil {
				fmt.Println(err)
			}
			if cl != holder {
				if err := handOver(*coreSock.Load(), file); err != nil {
					return end("Интерфейс " + adapter + ": " + err.Error())
				}
				holder = cl
			}
		case <-cl.serverGone: // «С сервера» got no calls: restart goes on as its own call
			cl.stop()
			err = start(ph)
		case <-cl.tokenNeeded:
			if cl == holder { // one of its streams asks again by itself; the others carry
				break
			}
			seldom.Store(cl.turnedAway())
			cl.proc.Kill()
			<-cl.exited
			st.Need = "token"
			return fail("Нужен вход в VK")
		case <-placeless: // the owner of the server can make room, so it is asked again, seldom
			seldom.Store(true)
			st.Need = "device"
			return end("Сервер не принял " + thisDevice)
		case <-exited:
			if !ran {
				seldom.Store(cl.turnedAway())
				return fail("Клиент завершился")
			}
			cl, exited = &clientRun{}, nil
			streams.Store(0)
			again = time.Now().Add(tries[0])
			fmt.Printf("Клиент завершился; клиент запустится снова через %v\n", tries[0])
		case <-reread:
			settled = time.After(3 * time.Second) // and once more when the network's own reload is over
			if whole {
				h.tell(see()) // refused: the ways stay on the interfaces known until there are some again
			}
		case <-settled:
			if whole {
				h.tell(see())
			}
		case <-netsCame: // below
		case <-tick.C:
			if h.edited() && whole {
				h.tell(see())
			}
			if p, e := physicalNet(); e == nil && !p.same(ph) {
				ph = p // another provider's address: the core's sockets have the old one
				cl.stop()
				err = start(ph)
			} else if e == nil && !again.IsZero() && time.Now().After(again) {
				err = start(ph)
			} else if again.IsZero() && letsIn() != netsAsked.Load() { // the server learns it from a new core alone
				cl.stop()
				err = start(ph)
			}
		}
		if err != nil {
			return err
		}
		now := time.Now()
		// a 2.5 server that was started again drops what the old streams bring, and its core does not notice
		if n := received.Load(); life.due(now, n, sent.Load(), routed.Load()) && streams.Load() > 0 && life.gone(now, n, answers(first(serverDNS))) {
			fmt.Println("Сервер молчит; клиент запускается снова")
			cl.stop()
			if err := start(ph); err != nil {
				return err
			}
		}
		if streams.Load() > 0 {
			ran, carried = true, now
			if since.IsZero() {
				since = now
			}
		} else {
			since = time.Time{}
			if again.IsZero() && now.Sub(carried) > giveUpOn && now.Sub(tried) > giveUpOn {
				return end("Сервер не отвечает")
			}
		}
		h.tell(setAddress(h.index, tip, mtu)) // network restart takes it
		if text := d.look(h.index, tip, now); text != st.Nets {
			st.Nets = text
			writeState(*st)
			if text != "" {
				fmt.Println(text)
			}
		}
		if d.late(now) {
			answers(first(serverDNS))
		}
		switch {
		case st.Phase == "up" && now.Sub(carried) < lostAfter, st.Phase != "up" && !since.IsZero() && now.Sub(since) >= backAfter:
			err = turn(wayTunnel, "up")
		case !whole:
			show("lost", "")
		case loadOpts().Fallback == "block":
			err = turn(wayBlocked, "blocked")
		default:
			err = turn(wayNone, "direct")
		}
	}
}

// pulse: whether the tunnel of the core that runs still brings anything. The core counts what the server's routes bring past the
// tunnel as received too, so under them (routed) the tunnel is asked a question each minute, whatever came.
type pulse struct {
	heard      time.Time // when bytes last came, or the last question
	had, asked int64     // how many bytes there were then, and how many had gone; asked -1: a question was answered just now
	begun      bool      // a question was asked
	proven     bool      // and one was answered: this server lets them through
	failed     bool      // the last one was not
}

// due: it is time for a question; n, up: the bytes received and sent
func (p *pulse) due(now time.Time, n, up int64, routed bool) bool {
	if p.asked < 0 || up == p.asked || n != p.had && !routed {
		p.had, p.asked, p.heard, p.failed = n, up, now, false
		return false
	}
	wait := lostAfter
	if routed && (!p.begun || p.proven && p.failed) {
		wait = askSoon
	}
	return now.Sub(p.heard) > wait
}

// gone: after a question, answered or not: the tunnel is dead. Two in a row without an answer say so, or one when nothing at all has
// come for a minute; a server that never let a question through is not started again for that.
func (p *pulse) gone(now time.Time, n int64, answered bool) bool {
	quiet := n == p.had && now.Sub(p.heard) > lostAfter
	if p.begun = true; answered {
		p.heard, p.asked, p.proven, p.failed = now, -1, true, false // the question itself is no traffic of the home's
		return false
	}
	if quiet || p.proven && p.failed {
		return true
	}
	if n != p.had { // else the minute of nothing goes on
		if p.heard = now; !p.proven {
			p.asked = -1 // begins anew: a home that goes quiet now says nothing about the tunnel
		}
	}
	p.had, p.failed = n, true
	return false
}

// tunnelSocket: out of csqtt0, since the router's own traffic goes past it
func tunnelSocket(_, _ string, c syscall.RawConn) error {
	var err error
	c.Control(func(fd uintptr) {
		err = syscall.SetsockoptString(int(fd), syscall.SOL_SOCKET, syscall.SO_BINDTODEVICE, adapter)
	})
	return err
}

// answers: anything at all comes back through the tunnel
func answers(dns netip.Addr) bool {
	if !dns.IsValid() {
		dns = netip.AddrFrom4([4]byte{1, 1, 1, 1})
	}
	d := &net.Dialer{Control: tunnelSocket}
	for i := 0; i < 3; i++ {
		c, err := d.Dial("udp4", netip.AddrPortFrom(dns, 53).String())
		if err != nil {
			return false
		}
		c.SetDeadline(time.Now().Add(2 * time.Second))
		// The name servers of com. The core keeps a question about a name in the tunnel under every rule, and one about the root it does
		// not. It learns whose an address is from the answers, so none is asked for.
		c.Write([]byte("\x42\x42\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00\x03com\x00\x00\x02\x00\x01"))
		_, err = c.Read(make([]byte, 1500))
		c.Close()
		if err == nil {
			return true
		}
	}
	return false
}

// cutLog: the log is in memory: past logTop its last part alone stays (the core's lines are appended wherever its end is)
func cutLog() {
	i, err := os.Stat(logPath)
	if err != nil || i.Size() < logTop {
		return
	}
	f, err := os.OpenFile(logPath, os.O_RDWR|os.O_APPEND, 0o600)
	if err != nil {
		return
	}
	defer f.Close()
	b := make([]byte, logTop/4)
	all, _ := readFile(logPath)
	n, _ := f.ReadAt(b, i.Size()-int64(len(b)))
	if f.Truncate(0) == nil {
		if m := reIdentity.FindAll(all, -1); m != nil { // status says who made the call
			f.Write(append(m[len(m)-1], '\n'))
		}
		f.Write(b[bytes.IndexByte(b[:n], '\n')+1 : n]) // from a whole line on
	}
}

// openStack: a router has no proxy
func openStack(netip.Addr, []netip.Addr, int, int) (func(context.Context, string, string) (net.Conn, error), error) {
	return nil, errors.New("SOCKS")
}

// exitIPDirect: the address the internet sees behind the tunnel
func exitIPDirect() string {
	d := &net.Dialer{Timeout: 10 * time.Second, Control: tunnelSocket}
	hc := &http.Client{Timeout: 15 * time.Second, Transport: &http.Transport{DialContext: func(ctx context.Context, _, addr string) (net.Conn, error) {
		return d.DialContext(ctx, "tcp4", addr)
	}}}
	req, _ := http.NewRequest("GET", exitURL, nil)
	req.Header.Set("User-Agent", "curl/8")
	r, err := hc.Do(req)
	if err != nil {
		return "пока нет ответа"
	}
	defer r.Body.Close()
	b, _ := io.ReadAll(io.LimitReader(r.Body, 256))
	return strings.TrimSpace(string(b))
}

// mwan3Warning: its rules come before ours, so it decides where the home goes. The owner is told, and nothing else is done about it.
func mwan3Warning(mode string) string {
	if mode != "tun" || !mwan3Runs() {
		return ""
	}
	w := "Внимание: на роутере работает mwan3, и его правила действуют раньше правил csq-socks. Трафик дома может идти мимо туннеля, или сайты могут не открываться."
	if loadOpts().Fallback == "block" {
		w += " Настройка -fallback block здесь дом не закрывает: без туннеля он может выйти в обычный интернет."
	}
	return w + "\n"
}

func startNote(mode string) { fmt.Print(mwan3Warning(mode)) }

// connectedLines: after up or tun
func connectedLines(mode string, s state) {
	if mode == "tun" {
		fmt.Printf("Подключено: весь дом идёт через туннель (%s %s).\n", adapter, s.TIP)
		fmt.Println(namesLine(s))
	} else {
		fmt.Printf("Подключено: интерфейс %s, адрес %s. Сам он ничего не забирает: выберите %s в Podkop, PBR или sing-box.\n", adapter, s.TIP, adapter)
	}
}

func namesLine(s state) string {
	switch {
	case len(s.DNS) == 0:
		return "DNS: имена сайтов спрашиваются мимо туннеля: провайдер дал роутеру только DNS с адресами IPv6. Чтобы они шли через туннель, впишите в LuCI на странице интерфейса wan свой сервер DNS, например 1.1.1.1."
	case s.DNS[0] == "own":
		return "DNS: настроен вами на роутере, csq-socks его не меняет: имена сайтов идут туда, куда вы их направили."
	}
	return "DNS: имена сайтов спрашиваются через туннель, у " + s.DNS[0] + "."
}

// statusHead: the first lines of status
func statusHead(s state, on bool) {
	mode, worked := readMode()
	block := loadOpts().Fallback == "block"
	shut := mode == "tun" && nftThere() && s.Phase != "up"
	switch {
	case !on && mode == "tun" && nftThere():
		why := ""
		if block {
			why = " (-fallback block)"
		}
		fmt.Println("csq-socks: остановлен. Интернет дома закрыт" + why + ": csq-socks tun — подключиться снова, csq-socks down — вернуть обычный интернет.")
		fmt.Print(mwan3Warning(mode))
		return
	case !on || mode == "":
		fmt.Println("csq-socks: выключен")
		return
	case s.Phase == "up":
		fmt.Printf("Туннель: работает, %s %s\n", adapter, s.TIP)
	case !clockSet():
		fmt.Println("Туннель: жду точное время (роутер только что включён)" + homeNow(mode, shut))
	case !worked:
		fmt.Println("Туннель: подключается")
	case mode == "tun":
		fmt.Println("Туннель: НЕ РАБОТАЕТ, csq-socks вернёт его сам" + homeNow(mode, shut))
	default:
		fmt.Println("Туннель: НЕ РАБОТАЕТ, csq-socks вернёт его сам. То, что вы направили в csqtt0, ждёт его.")
	}
	if s.Phase != "up" && s.Detail != "" {
		fmt.Println("Прошлая попытка: " + sentence(s.Detail))
	}
	if s.Need == "token" {
		fmt.Println("Звонок в VK не получился: VK не ответил или просит войти. Если это повторяется, войдите: csq-socks set -token. Отключаться не нужно.")
	}
	if mode == "tun" {
		w := "обычный интернет"
		if block {
			w = "интернет закрыт"
		}
		fmt.Printf("Режим: весь дом через туннель; когда туннель не работает — %s\n", w)
		fmt.Print(mwan3Warning(mode))
		if s.Phase == "up" {
			fmt.Println(namesLine(s))
		}
	} else {
		fmt.Printf("Режим: только интерфейс %s\n", adapter)
	}
	switch {
	case s.Nets != "":
		fmt.Println(s.Nets)
	case s.Phase == "up" && loadOpts().Networks:
		fmt.Println("Домашние сети: разрешены, но сервер сейчас не передаёт этому роутеру ни одной. Их указывает владелец сервера 2.6.1 или новее. Если та же ссылка ещё на одном роутере, сети работают только у одного из них.")
	}
	if r := readFacts().inForce(); r != nil && r.names() && (mode != "tun" || len(s.DNS) > 0 && s.DNS[0] == "own") {
		fmt.Println("Маршруты сервера для сайтов действуют не полностью: имена сайтов спрашиваются мимо туннеля, и часть сайтов пойдёт не так, как решил владелец сервера.")
	}
	fmt.Println("После перезагрузки роутера подключится сам")
	if s.Phase == "up" {
		sayExit("Внешний IP туннеля", exitIPDirect)
	}
}

// homeNow: without a tunnel
func homeNow(mode string, shut bool) string {
	switch {
	case mode != "tun":
		return ""
	case shut:
		return ". Интернет дома закрыт до его возвращения (-fallback block)."
	}
	return ". Дом сейчас в обычном интернете провайдера, мимо туннеля."
}
