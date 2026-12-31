package main

// DoT / DoH (csq-socks set -dns tls://… or https://…), inside the tunnel like everything else: lookups for the proxy in
// up (on Linux too: ../linux/main.go builds this file into csqs-socks), and on Windows in tun a forwarder on
// 127.0.0.1:53 that the tunnel adapter's DNS points at.
// One connection to the server, kept open and reused: a fresh TCP+TLS handshake through the tunnel per lookup took
// 1–7 s and a quarter of them stalled. Queries take turns on it; one the server closed meanwhile is retried once.

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"strconv"
	"strings"
	"sync"
	"time"
)

type resolver struct {
	spec    string
	dialTCP func(ctx context.Context, network, addr string) (net.Conn, error) // up: the userspace stack; tun: the OS
	hc      *http.Client                                                      // DoH; its transport keeps the connection

	mu  sync.Mutex
	dot *tls.Conn

	cmu   sync.Mutex
	cache map[string]cached
}

type cached struct {
	ips []netip.Addr
	exp time.Time
}

func newResolver(spec string, dialTCP func(ctx context.Context, network, addr string) (net.Conn, error)) *resolver {
	r := &resolver{spec: spec, dialTCP: dialTCP, cache: map[string]cached{}}
	if strings.HasPrefix(spec, "https://") {
		r.hc = &http.Client{Timeout: 10 * time.Second, Transport: &http.Transport{
			DialContext: dialTCP, ForceAttemptHTTP2: true, IdleConnTimeout: 5 * time.Minute}}
	}
	return r
}

func dnsQuery(name string) []byte {
	q := []byte{0, 0, 1, 0, 0, 1, 0, 0, 0, 0, 0, 0}
	for _, l := range strings.Split(strings.TrimSuffix(name, "."), ".") {
		q = append(q, byte(len(l)))
		q = append(q, l...)
	}
	return append(q, 0, 0, 1, 0, 1) // A, IN
}

func skipName(m []byte, i int) int {
	for i < len(m) && m[i] != 0 {
		if m[i]&0xC0 == 0xC0 {
			return i + 2
		}
		i += int(m[i]) + 1
	}
	return i + 1
}

func dnsAnswers(m []byte) (ips []netip.Addr, ttl uint32) {
	if len(m) < 12 || m[3]&0x0F != 0 {
		return nil, 0
	}
	qd, an := binary.BigEndian.Uint16(m[4:]), binary.BigEndian.Uint16(m[6:])
	i := 12
	for ; qd > 0; qd-- {
		i = skipName(m, i) + 4
	}
	ttl = 300
	for ; an > 0; an-- {
		i = skipName(m, i)
		if i+10 > len(m) {
			break
		}
		t, tt, n := binary.BigEndian.Uint16(m[i:]), binary.BigEndian.Uint32(m[i+4:]), int(binary.BigEndian.Uint16(m[i+8:]))
		if i+10+n > len(m) {
			break
		}
		if t == 1 && n == 4 {
			ips = append(ips, netip.AddrFrom4([4]byte(m[i+10:i+14])))
			ttl = min(ttl, tt)
		}
		i += 10 + n
	}
	return ips, ttl
}

func (r *resolver) dotOpen() (*tls.Conn, error) {
	addr, name, _ := dotAddr(r.spec)
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	raw, err := r.dialTCP(ctx, "tcp", addr)
	if err != nil {
		return nil, err
	}
	c := tls.Client(raw, &tls.Config{ServerName: name})
	if err := c.HandshakeContext(ctx); err != nil {
		raw.Close()
		return nil, err
	}
	return c, nil
}

func (r *resolver) ask(q []byte) ([]byte, error) {
	if r.hc != nil {
		var err error
		for attempt := 0; attempt < 2; attempt++ {
			var resp *http.Response
			req, _ := http.NewRequest("POST", r.spec, bytes.NewReader(q))
			req.Header.Set("Content-Type", "application/dns-message")
			req.Header.Set("Accept", "application/dns-message")
			if resp, err = r.hc.Do(req); err == nil {
				m, rerr := io.ReadAll(io.LimitReader(resp.Body, 65535))
				resp.Body.Close()
				if resp.StatusCode == 200 && rerr == nil {
					return m, nil
				}
				err = fmt.Errorf("DoH answered HTTP %d", resp.StatusCode)
			}
		}
		return nil, err
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	var err error
	for attempt := 0; attempt < 2; attempt++ {
		if r.dot == nil {
			if r.dot, err = r.dotOpen(); err != nil {
				continue
			}
		}
		r.dot.SetDeadline(time.Now().Add(10 * time.Second))
		var m []byte
		if _, err = r.dot.Write(append(binary.BigEndian.AppendUint16(nil, uint16(len(q))), q...)); err == nil {
			var l [2]byte
			if _, err = io.ReadFull(r.dot, l[:]); err == nil {
				m = make([]byte, binary.BigEndian.Uint16(l[:]))
				_, err = io.ReadFull(r.dot, m)
			}
		}
		if err == nil {
			return m, nil
		}
		r.dot.Close()
		r.dot = nil
	}
	return nil, err
}

// warm: the first handshake through the tunnel is the slow one: have it done before the first lookup
func (r *resolver) warm() {
	if r.hc != nil {
		if u, err := http.NewRequest("HEAD", r.spec, nil); err == nil {
			if resp, err := r.hc.Do(u); err == nil {
				resp.Body.Close()
			}
		}
		return
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.dot == nil {
		r.dot, _ = r.dotOpen()
	}
}

func (r *resolver) lookup(name string) ([]netip.Addr, error) {
	r.cmu.Lock()
	c, hit := r.cache[name]
	r.cmu.Unlock()
	if hit && time.Now().Before(c.exp) {
		return c.ips, nil
	}
	m, err := r.ask(dnsQuery(name))
	if err != nil {
		return nil, &net.DNSError{Err: err.Error(), Name: name}
	}
	ips, ttl := dnsAnswers(m)
	if len(ips) == 0 {
		return nil, &net.DNSError{Err: "no A record", Name: name, IsNotFound: true}
	}
	r.cmu.Lock()
	r.cache[name] = cached{ips, time.Now().Add(time.Duration(max(30, min(ttl, 300))) * time.Second)}
	r.cmu.Unlock()
	return ips, nil
}

// dial: names through the resolver, each address in turn
func (r *resolver) dial(ctx context.Context, host string, port uint16) (net.Conn, error) {
	ips := []netip.Addr{}
	if ip, err := netip.ParseAddr(host); err == nil {
		ips = append(ips, ip)
	} else if ips, err = r.lookup(host); err != nil {
		return nil, err
	}
	err := errors.New("no address")
	for _, ip := range ips {
		var c net.Conn
		if c, err = r.dialTCP(ctx, "tcp", netip.AddrPortFrom(ip, port).String()); err == nil {
			return c, nil
		}
	}
	return nil, err
}

// serveDNS: tun's forwarder — each query as it came (any type), over the kept DoT/DoH connection, the answer back
func (r *resolver) serveDNS(pc net.PacketConn) {
	buf := make([]byte, 4096)
	for {
		n, from, err := pc.ReadFrom(buf)
		if err != nil {
			return
		}
		q := append([]byte(nil), buf[:n]...)
		go func() {
			if m, err := r.ask(q); err == nil && len(m) >= 2 && len(q) >= 2 {
				m[0], m[1] = q[0], q[1] // the asker's ID
				pc.WriteTo(m, from)
			}
		}()
	}
}

// dotAddr: tls://IP[:PORT][#NAME] → "IP:PORT", the name to verify (the IP when none)
func dotAddr(v string) (addr, name string, ok bool) {
	a, name, _ := strings.Cut(strings.TrimPrefix(v, "tls://"), "#")
	host, port := a, "853"
	if strings.HasPrefix(a, "[") {
		h, rest, _ := strings.Cut(a[1:], "]")
		host = h
		if p, found := strings.CutPrefix(rest, ":"); found {
			port = p
		}
	} else if strings.Count(a, ":") == 1 {
		host, port, _ = strings.Cut(a, ":")
	}
	ip, err := netip.ParseAddr(host)
	n, perr := strconv.Atoi(port)
	if err != nil || !ip.Is4() || perr != nil || n < 1 || n > 65535 {
		return "", "", false
	}
	if name == "" {
		name = ip.String()
	}
	return netip.AddrPortFrom(ip, uint16(n)).String(), name, true
}

// nameservers: a resolv.conf's, IPv4 alone
func nameservers(file string) (v4 []string) {
	for _, l := range strings.Split(file, "\n") {
		if f := strings.Fields(l); len(f) > 1 && f[0] == "nameserver" {
			if a, err := netip.ParseAddr(f[1]); err == nil && a.Is4() {
				v4 = append(v4, f[1])
			}
		}
	}
	return v4
}

// scopedDNS: from what macOS' scutil --dns prints, the DNS servers of one interface. They stand under «for scoped queries», a
// resolver of its own for each; the system's own list above it is csq-socks' while tun runs.
func scopedDNS(out, iface string) (of []string) {
	_, scoped, _ := strings.Cut(out, "(for scoped queries)")
	for _, r := range strings.Split(scoped, "resolver #") {
		var list []string
		mine := false
		for _, l := range strings.Split(r, "\n") {
			name, value, _ := strings.Cut(l, " : ")
			switch name = strings.TrimSpace(name); {
			case strings.HasPrefix(name, "nameserver["):
				list = append(list, strings.TrimSpace(value))
			case name == "if_index":
				mine = strings.HasSuffix(strings.TrimSpace(value), "("+iface+")")
			}
		}
		if mine {
			of = append(of, list...)
		}
	}
	return of
}

// linkDNS: from what resolvectl dns IFACE prints, "Link 2 (eth0): 192.168.1.1 fe80::1"
func linkDNS(out string) []string {
	_, list, _ := strings.Cut(out, "): ")
	return strings.Fields(list)
}
