package main

import (
	"bytes"
	"compress/gzip"
	"encoding/base64"
	"encoding/json"
	"slices"
	"strings"
	"testing"
)

// logins: a TURN_LOGINS event's payload, as the core packs the server's JSON
func logins(t *testing.T, server string) string {
	var b bytes.Buffer
	z := gzip.NewWriter(&b)
	z.Write([]byte(server))
	if err := z.Close(); err != nil {
		t.Fatal(err)
	}
	p, _ := json.Marshal(map[string]string{"logins_gz": base64.StdEncoding.EncodeToString(b.Bytes())})
	return string(p)
}

// The owner's word against DNS is kept from the server's logins and from its settings, and nothing else of the logins is
func TestNoDNSKept(t *testing.T) {
	r := newRig(t, 0)
	const groups = `"groups":[[{"username":"SECRET-NAME","credential":"SECRET-WORD","urls":["turn:192.0.2.1:3478"],"until":1}]]`
	at := func(want bool, when string) {
		t.Helper()
		if got := r.stored().NoDNS; got != want {
			t.Errorf("%s: %v", when, got)
		}
		if b, _ := readFile(r.path); strings.Contains(string(b), "SECRET") || strings.Contains(string(b), "192.0.2.1") {
			t.Errorf("%s: a login on the disk: %s", when, b)
		}
	}
	r.event("TURN_LOGINS", logins(t, `{"v":1,"streams":10,"no_dns":true,`+groups+`}`))
	at(true, "closed, with the logins")
	r.event("TURN_LOGINS", `{"logins_gz":"bm8gZ3ppcA=="}`)
	r.event("TURN_LOGINS", `{`)
	at(true, "an event that cannot be read")
	r.wrapped("HASHES", "hashes", `{"hashes":[],"set":{}}`)
	at(true, "an older server's settings")
	r.event("TURN_LOGINS", logins(t, `{"v":1,"streams":10,`+groups+`}`))
	at(false, "logins without the word")
	r.wrapped("HASHES", "hashes", `{"hashes":[],"set":{},"no_dns":true}`)
	at(true, "closed, with the settings")
	if o := loadOwner(r.path, r.conn).free(); !o.NoDNS {
		t.Error("a server that fixes nothing opened it")
	}
	if loadOwner(r.path, conn{Line: "2.5", Host: "other", Port: "1", Password: "p"}).NoDNS {
		t.Error("another link's")
	}
}

func TestDNSWay(t *testing.T) {
	asked := 0
	network := func(list ...string) func() []string { return func() []string { asked++; return list } }
	s := settings{MTU: 1500, DNS: "default", Port: 1089, Streams: 10}
	for _, c := range []struct {
		name string
		o    owner
		way  string
		list []string
		want string
		boot string
	}{
		{"named", owner{}, wayServer, []string{"192.168.1.1", "10.0.0.1", "10.0.0.2"}, "192.168.1.1,10.0.0.1", ""},
		{"none of this computer's, no IPv6, none twice", owner{}, wayServer, []string{"127.0.0.53", "fe80::1", "0.0.0.0", "x", "10.0.0.1", "10.0.0.1"}, "10.0.0.1", ""},
		{"a network without DNS", owner{}, wayServer, nil, "", ""},
		{"closed by the owner", owner{NoDNS: true}, wayServer, []string{"10.0.0.1"}, "", `{"v":1,"no_dns":true}`},
		{"its own call", owner{}, wayOwn, []string{"10.0.0.1"}, "", ""},
	} {
		asked = 0
		p := makePlan(sealed, s, c.o, 0, "", false, c.way)
		want := []string(nil)
		if c.want != "" {
			want = []string{"--network-dns", c.want}
		}
		if got := p.dnsArgs(network(c.list...)); !slices.Equal(got, want) {
			t.Errorf("%s: %q", c.name, got)
		}
		if (asked > 0) != (c.way == wayServer && !c.o.NoDNS) {
			t.Errorf("%s: looked %d times", c.name, asked)
		}
		if c.way != wayServer {
			continue
		}
		kept, ok := strings.CutPrefix(p.boot(vkToken{}), "TURN_LOGINS_BOOTSTRAP:")
		b, err := base64.StdEncoding.DecodeString(strings.TrimSuffix(kept, "\n"))
		if !ok || err != nil || string(b) != c.boot {
			t.Errorf("%s: boot %q %v", c.name, b, err)
		}
	}
}

func TestReadDNS(t *testing.T) {
	if got := nameservers("# Interface wan\nnameserver 10.0.0.1\nnameserver 2001:db8::1\nsearch lan\nnameserver\n nameserver 10.0.0.2\n"); !slices.Equal(got, []string{"10.0.0.1", "10.0.0.2"}) {
		t.Error(got)
	}
	for out, want := range map[string]string{
		"Link 2 (wlp0s20f3): 192.168.1.1 fe80::1\n": "192.168.1.1 fe80::1",
		"Link 2 (eth0):\n":                          "",
		"":                                          "",
		"Failed to resolve interface \"x\"\n":       "",
	} {
		if got := strings.Join(linkDNS(out), " "); got != want {
			t.Errorf("%q: %q", out, got)
		}
	}
	const mac = `DNS configuration

resolver #1
  nameserver[0] : 10.8.0.1
  if_index : 6 (en0)
  flags    : Request A records
  reach    : 0x00000002 (Reachable)

resolver #2
  domain   : local
  options  : mdns
  timeout  : 5

DNS configuration (for scoped queries)

resolver #1
  search domain[0] : lan
  nameserver[0] : 192.168.1.1
  nameserver[1] : fe80::1%en0
  if_index : 6 (en0)
  flags    : Scoped, Request A records
  reach    : 0x00020002 (Reachable,Directly Reachable Address)

resolver #2
  nameserver[0] : 172.20.10.1
  if_index : 16 (en01)
  flags    : Scoped, Request A records
`
	if got := scopedDNS(mac, "en0"); !slices.Equal(got, []string{"192.168.1.1", "fe80::1%en0"}) {
		t.Error(got)
	}
	if got := scopedDNS(mac, "en5"); got != nil {
		t.Error(got)
	}
}
