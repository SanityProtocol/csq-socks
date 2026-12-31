package main

// The routing rules, the routes of our table and csqtt0's address, asked of the kernel itself: looked at every few seconds, so no command
// is started for it, and a router's busybox ip knows no suppress_prefixlength.

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os"
	"slices"
	"unsafe"

	"golang.org/x/sys/unix"
)

type attr struct {
	kind uint16
	data []byte
}

func u32(v uint32) []byte { return binary.NativeEndian.AppendUint32(nil, v) }
func str(s string) []byte { return append([]byte(s), 0) }

func pack(head []byte, attrs ...attr) []byte {
	b := append([]byte{}, head...)
	for _, a := range attrs {
		b = binary.NativeEndian.AppendUint16(b, uint16(4+len(a.data)))
		b = binary.NativeEndian.AppendUint16(b, a.kind)
		b = append(b, a.data...)
		for len(b)%4 != 0 {
			b = append(b, 0)
		}
	}
	return b
}

func unpack(b []byte) map[uint16][]byte {
	m := map[uint16][]byte{}
	for len(b) >= 4 {
		n := int(binary.NativeEndian.Uint16(b))
		if n < 4 || n > len(b) {
			break
		}
		m[binary.NativeEndian.Uint16(b[2:])&0x3fff] = b[4:n]
		b = b[min((n+3)&^3, len(b)):]
	}
	return m
}

// netlink: one request, and the answers' bodies
func netlink(proto int, kind, flags uint16, body []byte) ([][]byte, error) {
	fd, err := unix.Socket(unix.AF_NETLINK, unix.SOCK_RAW|unix.SOCK_CLOEXEC, proto)
	if err != nil {
		return nil, err
	}
	defer unix.Close(fd)
	unix.SetsockoptTimeval(fd, unix.SOL_SOCKET, unix.SO_RCVTIMEO, &unix.Timeval{Sec: 5})
	unix.SetsockoptInt(fd, unix.SOL_NETLINK, unix.NETLINK_GET_STRICT_CHK, 1) // a dump of one table is one table's
	if flags&unix.NLM_F_DUMP != unix.NLM_F_DUMP {                            // REPLACE and EXCL are each a half of it
		flags |= unix.NLM_F_ACK
	}
	b := binary.NativeEndian.AppendUint32(nil, uint32(16+len(body)))
	b = binary.NativeEndian.AppendUint16(b, kind)
	b = binary.NativeEndian.AppendUint16(b, flags|unix.NLM_F_REQUEST)
	b = append(append(b, u32(1)...), 0, 0, 0, 0)
	if err := unix.Sendto(fd, append(b, body...), 0, &unix.SockaddrNetlink{Family: unix.AF_NETLINK}); err != nil {
		return nil, err
	}
	var out [][]byte
	buf := make([]byte, 1<<16)
	for {
		n, _, err := unix.Recvfrom(fd, buf, 0)
		if err != nil {
			if errors.Is(err, unix.EINTR) {
				continue
			}
			return nil, err
		}
		for m := buf[:n]; len(m) >= 16; {
			l := int(binary.NativeEndian.Uint32(m))
			if l < 16 || l > len(m) {
				return nil, errors.New("netlink")
			}
			switch k := binary.NativeEndian.Uint16(m[4:]); k {
			case unix.NLMSG_DONE:
				return out, nil
			case unix.NLMSG_ERROR:
				if l < 20 {
					return nil, errors.New("netlink")
				}
				if e := int32(binary.NativeEndian.Uint32(m[16:])); e != 0 {
					return nil, unix.Errno(-e)
				}
				return out, nil
			default:
				out = append(out, bytes.Clone(m[16:l]))
			}
			m = m[min((l+3)&^3, len(m)):]
		}
	}
}

// A rule of ours. Every one stands at a place (pref) nothing else uses, so what is there and is not wanted is an old one of ours.
type ipRule struct {
	v6       bool
	pref     uint32
	iif      string
	mark     uint32 // and its mask
	table    uint32
	suppress bool // the table without its default route, or the two or eight parts of one that other VPNs put there
}

// suppressed: 0.0.0.0/1 and 128.0.0.0/1; 2000::/3
func suppressed(v6 bool) uint32 {
	if v6 {
		return 3
	}
	return 1
}

func (r ipRule) body() []byte {
	fam := byte(unix.AF_INET)
	if r.v6 {
		fam = unix.AF_INET6
	}
	at := []attr{{unix.FRA_PRIORITY, u32(r.pref)}, {unix.FRA_TABLE, u32(r.table)}}
	if r.iif != "" {
		at = append(at, attr{unix.FRA_IIFNAME, str(r.iif)})
	}
	if r.mark != 0 {
		at = append(at, attr{unix.FRA_FWMARK, u32(r.mark)}, attr{unix.FRA_FWMASK, u32(r.mark)})
	}
	if r.suppress {
		at = append(at, attr{unix.FRA_SUPPRESS_PREFIXLEN, u32(suppressed(r.v6))})
	}
	return pack([]byte{fam, 0, 0, 0, 0, 0, 0, unix.FR_ACT_TO_TBL, 0, 0, 0, 0}, at...)
}

func rulesThere() (map[ipRule]bool, error) {
	there := map[ipRule]bool{}
	for _, fam := range []byte{unix.AF_INET, unix.AF_INET6} {
		msgs, err := netlink(unix.NETLINK_ROUTE, unix.RTM_GETRULE, unix.NLM_F_DUMP, []byte{fam, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0})
		if err != nil {
			if fam == unix.AF_INET6 && errors.Is(err, unix.EAFNOSUPPORT) {
				continue
			}
			return nil, fmt.Errorf("ip rule: %w", err)
		}
		for _, m := range msgs {
			if len(m) < 12 {
				continue
			}
			a := unpack(m[12:])
			num := func(k uint16) uint32 {
				if len(a[k]) == 4 {
					return binary.NativeEndian.Uint32(a[k])
				}
				return 0
			}
			r := ipRule{v6: fam == unix.AF_INET6, pref: num(unix.FRA_PRIORITY), iif: string(bytes.TrimRight(a[unix.FRA_IIFNAME], "\x00")),
				mark: num(unix.FRA_FWMARK), table: num(unix.FRA_TABLE), suppress: len(a[unix.FRA_SUPPRESS_PREFIXLEN]) == 4 && num(unix.FRA_SUPPRESS_PREFIXLEN) == suppressed(fam == unix.AF_INET6)}
			if r.pref >= prefFirst && r.pref <= prefLast {
				there[r] = true
			}
		}
	}
	return there, nil
}

// mwan3Runs: its service is up. As it starts it puts in a rule that drops what bears a mark of its own (at 2000 + the highest numbers
// its mark can hold), before any line of the provider's, and it takes it out as it stops. Its folder in /var/run says nothing: it also
// stands after a stop, once any command of mwan3 was typed.
func mwan3Runs() bool {
	msgs, _ := netlink(unix.NETLINK_ROUTE, unix.RTM_GETRULE, unix.NLM_F_DUMP, []byte{unix.AF_INET, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0})
	return slices.ContainsFunc(msgs, func(m []byte) bool {
		if len(m) < 12 || m[7] != unix.FR_ACT_BLACKHOLE {
			return false
		}
		a := unpack(m[12:])
		pref := a[unix.FRA_PRIORITY]
		return len(pref) == 4 && binary.NativeEndian.Uint32(pref)/1000 == 2 && len(a[unix.FRA_FWMARK]) == 4
	})
}

// watchRules: gone is called as soon as a rule of ours is taken away (the router's network does it when it starts anew)
func watchRules(gone func()) error {
	fd, err := unix.Socket(unix.AF_NETLINK, unix.SOCK_RAW|unix.SOCK_CLOEXEC, unix.NETLINK_ROUTE)
	if err != nil {
		return err
	}
	if err := unix.Bind(fd, &unix.SockaddrNetlink{Family: unix.AF_NETLINK, Groups: 1<<(unix.RTNLGRP_IPV4_RULE-1) | 1<<(unix.RTNLGRP_IPV6_RULE-1)}); err != nil {
		unix.Close(fd)
		return err
	}
	go func() {
		buf := make([]byte, 1<<16)
		for {
			n, _, err := unix.Recvfrom(fd, buf, 0)
			ours := errors.Is(err, unix.ENOBUFS) // more at once than fits: perhaps
			if err != nil {
				n = 0
			}
			for m := buf[:n]; len(m) >= 28; {
				l := int(binary.NativeEndian.Uint32(m))
				if l < 28 || l > len(m) {
					break
				}
				p := unpack(m[28:l])[unix.FRA_PRIORITY]
				if binary.NativeEndian.Uint16(m[4:]) == unix.RTM_DELRULE && len(p) == 4 {
					v := binary.NativeEndian.Uint32(p)
					ours = ours || v >= prefFirst && v <= prefLast
				}
				m = m[min((l+3)&^3, len(m)):]
			}
			if ours {
				gone()
			} else if err != nil && !errors.Is(err, unix.EINTR) {
				say(err)
				unix.Close(fd)
				return
			}
		}
	}()
	return nil
}

// setRules: these rules of ours and no other
func setRules(want []ipRule) error {
	there, err := rulesThere()
	if err != nil {
		return err
	}
	for _, r := range want {
		if there[r] {
			delete(there, r)
			continue
		}
		_, err := netlink(unix.NETLINK_ROUTE, unix.RTM_NEWRULE, unix.NLM_F_CREATE|unix.NLM_F_EXCL, r.body())
		if err != nil && !errors.Is(err, unix.EEXIST) && !(r.v6 && errors.Is(err, unix.EAFNOSUPPORT)) {
			return fmt.Errorf("ip rule %d: %w", r.pref, err)
		}
	}
	for r := range there {
		netlink(unix.NETLINK_ROUTE, unix.RTM_DELRULE, 0, r.body())
	}
	return nil
}

// A default route of our table: by dev, or (dev 0) none: refused at once
type defRoute struct {
	v6  bool
	dev uint32
}

const refusedMetric = 4096

func (r defRoute) body() []byte {
	fam, kind, scope, at := byte(unix.AF_INET), byte(unix.RTN_UNICAST), byte(unix.RT_SCOPE_LINK), []attr{{unix.RTA_TABLE, u32(ourTable)}}
	if r.v6 {
		fam = unix.AF_INET6
	}
	if r.dev == 0 {
		kind, scope = unix.RTN_UNREACHABLE, unix.RT_SCOPE_UNIVERSE
		at = append(at, attr{unix.RTA_PRIORITY, u32(refusedMetric)})
	} else {
		at = append(at, attr{unix.RTA_OIF, u32(r.dev)})
	}
	return pack([]byte{fam, 0, 0, 0, unix.RT_TABLE_UNSPEC, unix.RTPROT_STATIC, scope, kind, 0, 0, 0, 0}, at...)
}

func setRoutes(want []defRoute) error {
	there := map[defRoute]bool{}
	for _, fam := range []byte{unix.AF_INET, unix.AF_INET6} {
		body := pack([]byte{fam, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0}, attr{unix.RTA_TABLE, u32(ourTable)})
		msgs, err := netlink(unix.NETLINK_ROUTE, unix.RTM_GETROUTE, unix.NLM_F_DUMP, body)
		if err != nil { // the table is not there before its first route
			continue
		}
		for _, m := range msgs {
			if len(m) < 12 {
				continue
			}
			a := unpack(m[12:])
			if t := a[unix.RTA_TABLE]; len(t) != 4 || binary.NativeEndian.Uint32(t) != ourTable || m[1] != 0 {
				continue
			}
			r := defRoute{v6: fam == unix.AF_INET6}
			if o := a[unix.RTA_OIF]; m[7] == unix.RTN_UNICAST && len(o) == 4 {
				r.dev = binary.NativeEndian.Uint32(o)
			}
			there[r] = true
		}
	}
	for _, r := range want {
		if there[r] {
			delete(there, r)
			continue
		}
		_, err := netlink(unix.NETLINK_ROUTE, unix.RTM_NEWROUTE, unix.NLM_F_CREATE|unix.NLM_F_REPLACE, r.body())
		// the unreachable route refuses alone where csqtt0 has no IPv6 (an MTU below 1280, or the owner turned IPv6 off), and for the
		// moment it is down: the router's network, as it starts, takes down every interface it knows
		if err != nil && !(r.dev != 0 && (r.v6 || errors.Is(err, unix.ENETDOWN))) && !(r.v6 && (errors.Is(err, unix.EAFNOSUPPORT) || errors.Is(err, unix.EOPNOTSUPP))) {
			return fmt.Errorf("ip route: %w", err)
		}
	}
	for r := range there {
		netlink(unix.NETLINK_ROUTE, unix.RTM_DELROUTE, 0, r.body())
	}
	return nil
}

// ourRoute: the protocol number that tells our routes of the router's own table from the owner's
const ourRoute = 117

type mainRoute struct {
	to    netip.Prefix
	dev   uint32 // 0: several, or a refusal
	proto byte
}

func mainRoutes() (l []mainRoute, err error) {
	msgs, err := netlink(unix.NETLINK_ROUTE, unix.RTM_GETROUTE, unix.NLM_F_DUMP,
		pack([]byte{unix.AF_INET, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0}, attr{unix.RTA_TABLE, u32(unix.RT_TABLE_MAIN)}))
	if err != nil {
		return nil, fmt.Errorf("ip route: %w", err)
	}
	for _, m := range msgs {
		if len(m) < 12 {
			continue
		}
		a, to, dev := unpack(m[12:]), [4]byte{}, uint32(0)
		if t := a[unix.RTA_TABLE]; len(t) != 4 || binary.NativeEndian.Uint32(t) != unix.RT_TABLE_MAIN {
			continue
		}
		copy(to[:], a[unix.RTA_DST])
		if o := a[unix.RTA_OIF]; len(o) == 4 {
			dev = binary.NativeEndian.Uint32(o)
		}
		l = append(l, mainRoute{netip.PrefixFrom(netip.AddrFrom4(to), int(m[1])), dev, m[5]})
	}
	return l, nil
}

// changeRoute: p into dev in the router's own table, a route of ours, or no more
func changeRoute(p netip.Prefix, dev uint32, in bool) error {
	kind, flags, a4 := uint16(unix.RTM_NEWROUTE), uint16(unix.NLM_F_CREATE|unix.NLM_F_EXCL), p.Addr().As4()
	if !in {
		kind, flags = unix.RTM_DELROUTE, 0
	}
	_, err := netlink(unix.NETLINK_ROUTE, kind, flags,
		pack([]byte{unix.AF_INET, byte(p.Bits()), 0, 0, unix.RT_TABLE_MAIN, ourRoute, unix.RT_SCOPE_LINK, unix.RTN_UNICAST, 0, 0, 0, 0},
			attr{unix.RTA_DST, a4[:]}, attr{unix.RTA_OIF, u32(dev)}))
	if err != nil && !(!in && errors.Is(err, unix.ESRCH)) {
		return fmt.Errorf("ip route %s: %w", p, err)
	}
	return nil
}

// setAddress: ip/32 on the interface and no other IPv4 address, and the interface up. The new one first: with its last address
// an interface loses every route into it, those of PBR and of the owner too.
func setAddress(index uint32, ip netip.Addr, mtu int) error {
	msgs, err := netlink(unix.NETLINK_ROUTE, unix.RTM_GETADDR, unix.NLM_F_DUMP, []byte{unix.AF_INET, 0, 0, 0, 0, 0, 0, 0})
	if err != nil {
		return fmt.Errorf("ip addr: %w", err)
	}
	there, old, a4 := false, [][]byte{}, ip.As4()
	for _, m := range msgs {
		if len(m) < 8 || binary.NativeEndian.Uint32(m[4:]) != index {
			continue
		}
		l := unpack(m[8:])[unix.IFA_LOCAL]
		if m[1] == 32 && bytes.Equal(l, a4[:]) {
			there = true
		} else if len(l) == 4 {
			old = append(old, pack(append([]byte{unix.AF_INET, m[1], 0, 0}, u32(index)...), attr{unix.IFA_LOCAL, l}))
		}
	}
	if !there {
		_, err := netlink(unix.NETLINK_ROUTE, unix.RTM_NEWADDR, unix.NLM_F_CREATE|unix.NLM_F_REPLACE,
			pack(append([]byte{unix.AF_INET, 32, 0, 0}, u32(index)...), attr{unix.IFA_LOCAL, a4[:]}, attr{unix.IFA_ADDRESS, a4[:]}))
		if err != nil {
			return fmt.Errorf("ip addr: %w", err)
		}
	}
	for _, o := range old {
		netlink(unix.NETLINK_ROUTE, unix.RTM_DELADDR, 0, o)
	}
	if i, err := net.InterfaceByIndex(int(index)); err == nil && i.Flags&net.FlagUp != 0 && i.MTU == mtu {
		return nil
	}
	return setUp(index, mtu)
}

// setUp: the interface up, and the size of a packet; the same again changes nothing
func setUp(index uint32, mtu int) error {
	head := append(append([]byte{0, 0, 0, 0}, u32(index)...), append(u32(unix.IFF_UP), u32(unix.IFF_UP)...)...) // ifinfomsg
	if _, err := netlink(unix.NETLINK_ROUTE, unix.RTM_NEWLINK, 0, pack(head, attr{unix.IFLA_MTU, u32(uint32(mtu))})); err != nil {
		return fmt.Errorf("ip link: %w", err)
	}
	return nil
}

// nftThere: our table is in the kernel's (firewall stop, and any flush ruleset, take it away)
func nftThere() bool {
	_, err := netlink(unix.NETLINK_NETFILTER, unix.NFNL_SUBSYS_NFTABLES<<8|unix.NFT_MSG_GETTABLE, 0,
		pack([]byte{unix.NFPROTO_INET, 0, 0, 0}, attr{unix.NFTA_TABLE_NAME, str(nftTable)}))
	return err == nil
}

// makeTun: the interface, the one that is there or a new one. It stays when the file given back is closed, until dropTun: what the
// owner sends into it (PBR, routes of his own) waits there while the program or the core begins anew, and does not go past the tunnel.
func makeTun(name string) (*os.File, uint32, error) {
	fd, err := unix.Open("/dev/net/tun", unix.O_RDWR|unix.O_CLOEXEC, 0)
	if err != nil {
		return nil, 0, err
	}
	var ifr [40]byte // struct ifreq
	copy(ifr[:15], name)
	binary.NativeEndian.PutUint16(ifr[16:], unix.IFF_TUN|unix.IFF_NO_PI)
	if _, _, e := unix.Syscall(unix.SYS_IOCTL, uintptr(fd), unix.TUNSETIFF, uintptr(unsafe.Pointer(&ifr[0]))); e != 0 {
		unix.Close(fd)
		return nil, 0, e
	}
	if err := unix.IoctlSetInt(fd, unix.TUNSETPERSIST, 1); err != nil {
		unix.Close(fd)
		return nil, 0, err
	}
	s, err := unix.Socket(unix.AF_INET, unix.SOCK_DGRAM|unix.SOCK_CLOEXEC, 0)
	if err != nil {
		unix.Close(fd)
		return nil, 0, err
	}
	defer unix.Close(s)
	req, _ := unix.NewIfreq(name)
	if err := unix.IoctlIfreq(s, unix.SIOCGIFINDEX, req); err != nil {
		unix.Close(fd)
		return nil, 0, err
	}
	return os.NewFile(uintptr(fd), name), req.Uint32(), nil
}

// keepTun: the interface there and up before the first try of all; its number, 0 when there can be none
func keepTun(mtu int) uint32 {
	if f, index, err := makeTun(adapter); err == nil {
		defer f.Close()
		say(setUp(index, mtu))
		return index
	}
	if i, err := net.InterfaceByName(adapter); err == nil { // the core of a killed daemon still holds it
		return uint32(i.Index)
	}
	return 0
}

func dropTun() {
	if i, err := net.InterfaceByName(adapter); err == nil {
		_, err := netlink(unix.NETLINK_ROUTE, unix.RTM_DELLINK, 0, pack(append(append([]byte{0, 0, 0, 0}, u32(uint32(i.Index))...), make([]byte, 8)...)))
		say(err)
	}
}

// handOver: the interface to the core, which listens on the abstract socket name and answers one byte
func handOver(name string, tun *os.File) error {
	fd, err := unix.Socket(unix.AF_UNIX, unix.SOCK_STREAM|unix.SOCK_CLOEXEC, 0)
	if err != nil {
		return err
	}
	defer unix.Close(fd)
	unix.SetsockoptTimeval(fd, unix.SOL_SOCKET, unix.SO_RCVTIMEO, &unix.Timeval{Sec: 5})
	if err := unix.Connect(fd, &unix.SockaddrUnix{Name: "@" + name}); err != nil {
		return err
	}
	raw, err := tun.SyscallConn()
	if err != nil {
		return err
	}
	var sent error
	if err := raw.Control(func(t uintptr) { sent = unix.Sendmsg(fd, []byte{1}, unix.UnixRights(int(t)), nil, 0) }); err != nil {
		return err
	}
	if sent != nil {
		return sent
	}
	if n, err := unix.Read(fd, make([]byte, 1)); n != 1 {
		return fmt.Errorf("клиент не взял интерфейс: %v", err)
	}
	return nil
}
