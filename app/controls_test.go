package main

import (
	"encoding/json"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"
)

var sealed = conn{Line: "2.5", Host: "h", Port: "1", Password: "p", Calls: "server"}

func num(n int) *int   { return &n }
func yes(b bool) *bool { return &b }

func TestTake(t *testing.T) {
	links := owner{For: "x", Hashes: []string{"old"}}
	for _, c := range []struct {
		name, msg string
		from      owner
		want      owner
		set, ok   bool
	}{
		{"all fixed", `{"version":1,"hashes":["a","b"],"calls":"hashes","prov":"dion","set":{"calls":true,"prov":true,"streams":30,"dns":true,"lan":false}}`,
			owner{}, owner{Calls: "hashes", Prov: "dion", Streams: num(30), DNS: true, LAN: yes(false), Hashes: []string{"a", "b"}, Main: "dion"}, true, true},
		{"dynamic", `{"set":{"streams":0}}`, owner{}, owner{Streams: num(0)}, true, true},
		{"streams out of range", `{"set":{"streams":2}}`, owner{}, owner{}, true, true},
		{"streams above the top", `{"set":{"streams":101}}`, owner{}, owner{}, true, true},
		{"calls without which", `{"set":{"calls":true}}`, owner{}, owner{}, true, true},
		{"an unknown way", `{"calls":"new","set":{"calls":true}}`, owner{}, owner{}, true, true},
		{"calls said, not fixed", `{"calls":"own","prov":"vk","set":{"dns":true}}`, owner{}, owner{DNS: true}, true, true},
		{"unlocked: the user's are back, the links stay", `{"hashes":[],"set":{}}`, owner{Calls: "own", DNS: true, Hashes: []string{"old"}}, links.free(), true, true},
		{"an older server: links alone", `{"hashes":["n"]}`, owner{Calls: "own", Hashes: []string{"old"}}, owner{Calls: "own", Hashes: []string{"n"}}, false, true},
		{"links that would part the core's list", `{"hashes":["a,b","c d","ok"],"set":{}}`, owner{}, owner{Hashes: []string{"ok"}}, true, true},
		{"another set ends stuck", `{"calls":"own","set":{"calls":true}}`, owner{Calls: "hashes", Stuck: stuckLinks}, owner{Calls: "own"}, true, true},
		{"the same set keeps it", `{"calls":"hashes","set":{"calls":true}}`, owner{Calls: "hashes", Stuck: stuckLinks}, owner{Calls: "hashes", Stuck: stuckLinks}, true, true},
		{"links end stuck", `{"hashes":["n"],"calls":"hashes","set":{"calls":true}}`, owner{Calls: "hashes", Stuck: stuckLinks}, owner{Calls: "hashes", Hashes: []string{"n"}}, true, true},
		{"DNS closed", `{"hashes":[],"set":{},"no_dns":true}`, owner{}, owner{NoDNS: true}, true, true},
		{"DNS open again", `{"hashes":[],"set":{},"no_dns":false}`, owner{NoDNS: true}, owner{}, true, true},
		{"a server that does not say it: what was heard stays", `{"hashes":[],"set":{}}`, owner{NoDNS: true}, owner{NoDNS: true}, true, true},
		{"not a yes or no", `{"set":{},"no_dns":"false"}`, owner{NoDNS: true}, owner{NoDNS: true}, true, true},
		{"broken", `{"set":`, links, links, false, false},
	} {
		n, set, ok := c.from.take(c.msg)
		c.want.For, n.For = "", ""
		if set != c.set || ok != c.ok || !reflect.DeepEqual(n, c.want) {
			a, _ := json.Marshal(n)
			b, _ := json.Marshal(c.want)
			t.Errorf("%s: set %v ok %v\n got %s\nwant %s", c.name, set, ok, a, b)
		}
	}
}

func TestPlan(t *testing.T) {
	user := settings{MTU: 1500, DNS: "https://dns.example/q", Port: 1089, Streams: 17}
	six := []string{"1", "2", "3", "4", "5", "6"}
	for _, c := range []struct {
		name   string
		conn   conn
		s      settings
		o      owner
		signed bool
		args   string
		dns    string
		need   string
	}{
		{"nothing fixed: as before", sealed, user, owner{}, false, "server|-n 17", user.DNS, ""},
		{"the user's way", sealed, settings{Streams: 10, DNS: "default", Calls: "own"}, owner{}, false, "auto_js|-n 10", "default", ""},
		{"the owner's over it", sealed, settings{Streams: 10, DNS: "default", Calls: "own"}, owner{Calls: "server"}, false, "server|-n 10", "default", ""},
		{"stuck: the user's", sealed, settings{Streams: 10, DNS: "default", Calls: "own"}, owner{Calls: "hashes", Stuck: stuckLinks}, false, "auto_js|-n 10", "default", ""},
		{"stuck, nothing chosen: still the owner's", sealed, settings{Streams: 10, DNS: "default"}, owner{Calls: "hashes", Stuck: stuckLinks}, false, "manual|-n 10 --exact-workers", "default", stuckLinks},
		{"an exact total", sealed, user, owner{Streams: num(33)}, false, "server|-n 33 --exact-workers", user.DNS, ""},
		{"the own call's top", sealed, user, owner{Calls: "own", Streams: num(100)}, false, "auto_js|-n 70 --exact-workers", user.DNS, ""},
		{"dynamic", sealed, user, owner{Streams: num(0)}, false, "server|-n 20 --exact-workers --dynamic-workers", user.DNS, ""},
		{"the server's DNS", sealed, user, owner{DNS: true}, false, "server|-n 17", "default", ""},
		{"a rule with sites: DoH rests", sealed, user, owner{Names: true}, false, "server|-n 17", "default", ""},
		{"a rule with sites: a plain address stays", sealed, settings{Streams: 10, DNS: "1.1.1.1"}, owner{Names: true}, false, "server|-n 10", "1.1.1.1", ""},
		{"links: 33 over 6 is 5 each", sealed, user, owner{Calls: "hashes", Streams: num(33), Hashes: six}, true, "manual|--provider vk --streams-per-hash 5 -n 33 --exact-workers", user.DNS, ""},
		{"links: no more of them than streams", sealed, user, owner{Calls: "hashes", Streams: num(4), Hashes: six}, true, "manual|--provider vk --streams-per-hash 1 -n 4 --exact-workers", user.DNS, ""},
		{"links: ten each at most", sealed, user, owner{Calls: "hashes", Streams: num(100), Hashes: six[:2]}, true, "manual|--provider vk --streams-per-hash 10 -n 100 --exact-workers", user.DNS, ""},
		{"links: dynamic", sealed, user, owner{Calls: "hashes", Streams: num(0), Hashes: six}, true, "manual|--provider vk --streams-per-hash 3 -n 20 --exact-workers --dynamic-workers", user.DNS, ""},
		{"VK links need the account", sealed, user, owner{Calls: "hashes", Hashes: six}, false, "manual|-n 17 --exact-workers", user.DNS, stuckSignIn},
		{"a Dion room does not", sealed, user, owner{Calls: "hashes", Prov: "dion", Hashes: six, Dion: []string{"r"}}, false, "manual|--provider dion -n 17", user.DNS, ""},
		{"an older server decides nothing", conn{Line: "2.1"}, user, owner{Calls: "server", Streams: num(33), DNS: true}, true, "auto_js|-n 17", user.DNS, ""},
	} {
		p := makePlan(c.conn, c.s, c.o, 0, "", c.signed, "")
		a := strings.Join(p.args(), " ")
		mode, rest, _ := strings.Cut(c.args, "|")
		if p.PerLink > 0 { // the pieces in order
			for _, part := range strings.Split(rest, " -") {
				if !strings.Contains(a, strings.TrimPrefix(part, "-")) {
					t.Errorf("%s: %q lacks %q", c.name, a, part)
				}
			}
		} else if !strings.HasSuffix(a, " "+rest) {
			t.Errorf("%s: %q does not end in %q", c.name, a, rest)
		}
		if !strings.HasPrefix(a, "--vk-hash-mode "+mode+" ") || p.DNS != c.dns || p.Need != c.need {
			t.Errorf("%s: %q, dns %q, need %q", c.name, a, p.DNS, p.Need)
		}
	}
	// one run's N and DNS go over the user's, not over the owner's
	if p := makePlan(sealed, user, owner{}, 50, "8.8.8.8", false, ""); p.Total != 50 || p.DNS != "8.8.8.8" {
		t.Errorf("env: %+v", p)
	}
	if p := makePlan(sealed, user, owner{Streams: num(12), DNS: true}, 50, "8.8.8.8", false, ""); p.Total != 12 || p.DNS != "default" {
		t.Errorf("env over the owner's: %+v", p)
	}
	// «С сервера» that gave no calls goes on as the own call, with the owner's streams
	if p := makePlan(sealed, user, owner{Calls: "server", Streams: num(100)}, 0, "", false, wayOwn); p.Way != wayOwn || p.Total != ownCallTop {
		t.Errorf("fallback: %+v", p)
	}
	p := makePlan(sealed, user, owner{Calls: "hashes", Hashes: six[:2], Teams: []string{"t"}}, 0, "", true, "")
	if e := p.env("k"); !slices.Contains(e, "CSQTT_VK_HASHES=1,2,t") || !slices.Contains(e, "CSQTT_DEVICE_KEY=k") || !slices.Contains(e, "CSQTT_OWNER_CONTROLS=1") {
		t.Error(e)
	}
}

func TestRule(t *testing.T) {
	r, ok := parseRule(`{"forced":true,"is_whitelist":true,"packages":["a.b"],"domains":["ya.ru","bad domain","a;b.c","ya.ru","nodot"],"ips":["10.0.0.0/8","1.2.3.4-1.2.3.9","::1","x"],"ip_mode":"whitelist"}`)
	if !ok || !reflect.DeepEqual(r, rule{Forced: true, Only: true, Domains: []string{"ya.ru"}, IPOnly: true, IPs: []string{"10.0.0.0/8", "1.2.3.4-1.2.3.9"}}) {
		t.Errorf("%+v %v", r, ok)
	}
	if l := r.command(); l != "UPDATE_DOMAINS|enabled=1;template=0;whitelist=1;domains=ya.ru;ip_enabled=1;ip_whitelist=1;ips=10.0.0.0/8,1.2.3.4-1.2.3.9" {
		t.Error(l)
	}
	// an empty list is «everything», whatever its mode: «only these» of nothing would stop all traffic
	if r, ok := parseRule(`{"forced":true,"is_whitelist":true,"domains":[],"template_domains":true}`); !ok || r.Only || !r.Template {
		t.Errorf("%+v %v", r, ok)
	}
	if r, ok := parseRule(`{"forced":true,"packages":["a.b"]}`); !ok || !r.empty() {
		t.Errorf("apps alone: %+v", r)
	}
	for _, bad := range []string{`{"forced":true,"domains":"x"}`, `{"forced":tru`, ""} {
		if _, ok := parseRule(bad); ok {
			t.Errorf("read: %q", bad)
		}
	}
	// the longest rule there is goes to the core whole: it reads a line of 4 MiB
	var long rule
	for range maxRuleList {
		long.Domains = append(long.Domains, strings.Repeat("a", 249)+".org")
		long.IPs = append(long.IPs, "255.255.255.254-255.255.255.255")
	}
	if l := long.command(); len(l) >= 4<<20 || strings.Count(l, ",") != 2*(maxRuleList-1) {
		t.Error(len(l))
	}
	if l := (rule{}).command(); l != "UPDATE_DOMAINS|enabled=0;template=0;whitelist=0;domains=;ip_enabled=0;ip_whitelist=0;ips=" {
		t.Error(l)
	}
}

type rig struct {
	*tracker
	mu   sync.Mutex
	sent []string
	last facts
	path string
}

func newRig(t *testing.T, wait time.Duration) *rig {
	d := t.TempDir()
	r := &rig{path: filepath.Join(d, "owner.json")}
	r.tracker = newTracker(r.path, filepath.Join(d, "messages.json"), sealed, func(string) {}, func(f facts) {
		r.mu.Lock()
		r.last = f
		r.mu.Unlock()
	})
	r.wait = wait
	r.start()
	return r
}

func (r *rig) start() {
	r.process(func(l string) { r.mu.Lock(); r.sent = append(r.sent, l); r.mu.Unlock() }, owner{}, "", "")
}
func (r *rig) event(kind, payload string) { r.line(eventPrefix + kind + "|" + payload) }
func (r *rig) wrapped(kind, field, json_ string) {
	b, _ := json.Marshal(map[string]string{field: json_})
	r.event(kind, string(b))
}
func (r *rig) commands() []string { r.mu.Lock(); defer r.mu.Unlock(); return slices.Clone(r.sent) }
func (r *rig) stored() owner      { return loadOwner(r.path, sealed) }

func TestTracker(t *testing.T) {
	r := newRig(t, 60*time.Millisecond)
	if !r.line(eventPrefix+"NEW_KIND|{}") || !r.line(eventPrefix+"DOWN") || r.line("[КЛИЕНТ] строка") {
		t.Error("events are not told from lines")
	}
	r.wrapped("HASHES", "hashes", `{"calls":"own","set":{"calls":true,"streams":30}}`)
	r.wrapped("ROUTING", "routing", `{"forced":true,"domains":["ya.ru"]}`)
	if o := r.stored(); o.Calls != "own" || *o.Streams != 30 || !o.Names {
		t.Errorf("%+v", o)
	}
	if c := r.commands(); len(c) != 1 || !strings.Contains(c[0], "enabled=1;") || !strings.Contains(c[0], "ya.ru") || !r.last.Heard {
		t.Error(c)
	}
	// a new process of the same run: told the rule kept, once
	r.start()
	r.event("CONFIG", `{"config":"x"}`)
	r.event("READY", `{"worker":1}`)
	if c := r.commands(); len(c) != 2 || c[0] != c[1] {
		t.Error(c)
	}
	// the stream goes down before the wait is over, comes back, and goes again: never silent for the whole wait
	for range 4 {
		time.Sleep(30 * time.Millisecond)
		r.event("DOWN", `{"worker":1}`)
		r.event("READY", `{"worker":1}`)
	}
	r.event("DOWN", `{"worker":1}`)
	time.Sleep(90 * time.Millisecond)
	if o := r.stored(); o.Calls != "own" || r.facts().Rule == nil {
		t.Errorf("freed by a stream that did not hold: %+v", o)
	}
	// another worker's is not stream 1's
	r.event("READY", `{"worker":2}`)
	time.Sleep(90 * time.Millisecond)
	if r.stored().Calls != "own" {
		t.Error("worker 2 counted")
	}
	// up for the whole wait, and nothing said: the server has nothing
	r.event("READY", `{"worker":1}`)
	for i := 0; i < 100 && (r.stored().Calls != "" || r.facts().Rule != nil); i++ { // a busy machine is late, not wrong
		time.Sleep(50 * time.Millisecond)
	}
	if o := r.stored(); o.Calls != "" || o.Streams != nil || o.Names || r.facts().Rule != nil {
		t.Errorf("%+v %+v", o, r.facts())
	}
	if c := r.commands(); !strings.Contains(c[len(c)-1], "enabled=0;") {
		t.Error(c)
	}
}

// options: the user's settings, as csq-socks set writes them; "": there are none
func options(t *testing.T) (set func(string)) {
	old := optPath
	t.Cleanup(func() { optPath = old })
	optPath = filepath.Join(t.TempDir(), "settings.json")
	return func(s string) {
		os.Remove(optPath)
		if s != "" {
			os.WriteFile(optPath, []byte(s), 0o600)
		}
	}
}

func TestTrackerRule(t *testing.T) {
	options(t)
	r := newRig(t, time.Hour)
	r.wrapped("ROUTING", "routing", `{"domains":["ya.ru"]}`)
	if c := r.commands(); len(c) != 1 || !strings.Contains(c[0], "enabled=1;") || !strings.Contains(c[0], "ya.ru") || r.stored().Names {
		t.Errorf("a rule that is not forced is followed, and the user's DoT stays: %q %+v", c, r.stored())
	}
	r.wrapped("ROUTING", "routing", `{"forced":true,"domains":["ya.ru"]}`)
	if !r.stored().Names {
		t.Error("a forced one with sites rests the user's DoT")
	}
	// an event that is not whole is no JSON: the rule in force stays
	r.line((eventPrefix + `ROUTING|{"routing":"{\"forced\":true,\"domains\":[\"` + strings.Repeat("a.b", 2000))[:4096])
	if f := r.facts(); !f.RuleBad || f.inForce() == nil || len(r.commands()) != 2 {
		t.Errorf("%+v", f)
	}
	r.wrapped("ROUTING", "routing", `{"domains":["ya.ru"]}`)
	if f := r.facts(); f.RuleBad || f.inForce() == nil || f.Rule.Forced || r.stored().Names {
		t.Errorf("forced no more: %+v %+v", f, r.stored())
	}
	r.wrapped("ROUTING", "routing", `{}`)
	if f, c := r.facts(), r.commands(); f.Rule != nil || len(c) != 4 || !strings.Contains(c[3], "enabled=0;") {
		t.Errorf("%+v %q", f, c)
	}
	// the server repeats its rule as stream 1 comes back: with addresses alone it is told once to a core, with sites each time
	for _, x := range []struct {
		rule string
		sent int
	}{{`{"ips":["1.1.1.1"]}`, 1}, {`{"domains":["ya.ru"],"ips":["1.1.1.1"]}`, 3}} {
		r := newRig(t, time.Hour)
		for range 3 {
			r.wrapped("ROUTING", "routing", x.rule)
			r.event("DOWN", `{"worker":1}`)
		}
		if c := r.commands(); len(c) != x.sent {
			t.Errorf("%s: %q", x.rule, c)
		}
		r.start()
		r.event("CONFIG", "{}")
		if c := r.commands(); len(c) != x.sent+1 {
			t.Errorf("%s: a new core is told it: %q", x.rule, c)
		}
	}
	// silence about the settings frees them; the server that does speak of them is not silent
	r2 := newRig(t, 30*time.Millisecond)
	r2.event("READY", `{"worker":0}`)
	r2.wrapped("HASHES", "hashes", `{"calls":"own","set":{"calls":true}}`)
	time.Sleep(80 * time.Millisecond)
	if r2.stored().Calls != "own" {
		t.Error("freed although the server spoke")
	}
}

// csq-socks set -routes: off takes a rule that is not forced from the core, at once, and no other
func TestRoutesOff(t *testing.T) {
	set := options(t)
	r := newRig(t, time.Hour)
	in := func(when string, want bool, sent int) {
		t.Helper()
		c := r.commands()
		if (r.facts().inForce() != nil) != want || len(c) != sent || sent > 0 && strings.Contains(c[sent-1], "enabled=1;") != want {
			t.Errorf("%s: %+v %q", when, r.facts(), c)
		}
	}
	set(`{"routes":"off"}`)
	r.wrapped("ROUTING", "routing", `{"domains":["ya.ru"]}`)
	in("off before it came", false, 0)
	if !r.facts().Off || r.facts().Rule == nil {
		t.Errorf("status has nothing to say: %+v", r.facts())
	}
	set("")
	r.look()
	r.look()
	in("on again", true, 1)
	set(`{"mtu":"1400","routes":"off"}`)
	r.look()
	in("off, a value of the wrong kind beside it", false, 2)
	r.line(eventPrefix + `ROUTING|{"routing":`)
	set(`{"rou`)
	r.look()
	in("settings half written", false, 2)
	if !r.facts().RuleBad {
		t.Error("a broken copy is said no more")
	}
	r.start()
	r.event("CONFIG", "{}")
	in("a new core is not told it", false, 2)
	r.wrapped("ROUTING", "routing", `{"forced":true,"domains":["ya.ru"]}`)
	set(`{"routes":"off"}`)
	r.look()
	in("forced: holds", true, 3)
	r.wrapped("ROUTING", "routing", `{"domains":["ya.ru"]}`)
	in("forced no more: the user's off acts", false, 4)
	for rule, want := range map[string]bool{"": true, `{"domains":["ya.ru"]}`: true, `{"domains":["ya.ru"],"domains_mode":"whitelist"}`: false, `{"ips":["1.1.1.1"],"ip_mode":"whitelist"}`: false} {
		p, _ := parseRule(rule)
		if f := (facts{Rule: &p}); f.exitShown() != want {
			t.Errorf("exitShown under %q: %v", rule, !want)
		} else if f.Off = true; !f.exitShown() {
			t.Errorf("%q is turned off", rule)
		}
	}
	r.wrapped("ROUTING", "routing", `{}`)
	set("")
	r.look()
	in("none", false, 4)
	if r.facts().Off {
		t.Error("nothing is turned off")
	}
}

// Windows' tun starts the client again on another network: a full key is still no end of the run
func TestCarried(t *testing.T) {
	r := newRig(t, time.Hour)
	r.event("CONFIG", "{}")
	r.start()
	r.line("[С СЕРВЕРА] Ответ сервера: групп 0, отказ devices")
	if f := r.facts(); f.Stop != "" || !f.Full {
		t.Errorf("%+v", f)
	}
}

// the owner removed the rule: the next life of stream 1 comes without one
func TestRuleGone(t *testing.T) {
	r := newRig(t, 30*time.Millisecond)
	life := func(rule bool) facts {
		if rule {
			r.wrapped("ROUTING", "routing", `{"forced":true,"domains":["ya.ru"]}`)
		}
		r.event("READY", `{"worker":1}`)
		time.Sleep(80 * time.Millisecond)
		f := r.facts()
		r.event("DOWN", `{"worker":1}`)
		return f
	}
	if life(true).Rule == nil || life(true).Rule == nil {
		t.Error("the rule lifted although it came again")
	}
	if life(false).Rule != nil || len(r.commands()) != 3 {
		t.Errorf("%+v %q", r.facts(), r.commands())
	}
}

func TestUnread(t *testing.T) {
	r := newRig(t, 30*time.Millisecond)
	r.wrapped("ROUTING", "routing", `{"forced":true,"domains":["ya.ru"]}`)
	r.wrapped("HASHES", "hashes", `{"calls":"own","set":{"calls":true}}`)
	r.start()
	r.event("UNREAD", `{"kind":"ROUTING","why":"long","bytes":5000000}`)
	r.event("UNREAD", `{"kind":"HASHES","why":"lost","bytes":0}`)
	r.event("READY", `{"worker":1}`)
	time.Sleep(80 * time.Millisecond)
	if f := r.facts(); f.Rule == nil || !f.RuleBad || r.stored().Calls != "own" {
		t.Errorf("%+v %+v", f, r.stored())
	}
}

func TestHalves(t *testing.T) {
	for in, want := range map[string]string{
		"192.168.1.0/24":     "[192.168.1.0/25 192.168.1.128/25]",
		"10.0.0.0/8":         "[10.0.0.0/9 10.128.0.0/9]",
		"192.168.1.4/31":     "[192.168.1.4/32 192.168.1.5/32]",
		"192.168.1.7/32":     "[]",
		"255.255.255.255/32": "[]",
		"224.0.0.0/4":        "[]",
		"0.0.0.0/0":          "[]",
	} {
		if got := fmt.Sprint(halves(netip.MustParsePrefix(in))); got != want {
			t.Errorf("%s: %s, want %s", in, got, want)
		}
	}
}

func TestEachLine(t *testing.T) {
	long := strings.Repeat("я", 100_000)
	var got []string
	eachLine(strings.NewReader("a\r\n\n"+long+"\n"+strings.Repeat("x", maxLine+maxLine/2)+"\nb"), func(l string) { got = append(got, l) })
	if len(got) != 4 || got[0] != "a" || got[1] != long || len(got[2]) > maxLine || got[3] != "b" {
		t.Errorf("%d lines", len(got))
	}
}

func TestRefused(t *testing.T) {
	r := newRig(t, time.Hour)
	r.line("[ВОРКЕР #1] FATAL_AUTH: достигнут лимит устройств для этого пароля")
	if r.facts().Stop != stopLimit {
		t.Error("a start with no place goes on")
	}
	r.start()
	r.event("CONFIG", "{}")
	r.line("[ВОРКЕР #1] FATAL_AUTH: достигнут лимит устройств для этого пароля")
	if f := r.facts(); f.Stop != "" || !f.Full {
		t.Errorf("%+v", f)
	}
	r.event("READY", `{"worker":3}`)
	if r.facts().Full {
		t.Error("still full after a stream came up")
	}
	r.line("FATAL_AUTH: у этого ключа нет места для этого устройства: его освобождает владелец сервера")
	if r.facts().Stop != stopBound {
		t.Error("a bound key's refusal goes on")
	}
	// mid-run the core says it as an event alone
	reject := func(text string) { r.event("ERROR", `{"code":"handshake_rejected","fatal":true,"message":"`+text+`"}`) }
	r = newRig(t, time.Hour)
	reject("FATAL_AUTH: срок действия пароля истёк")
	if r.facts().Stop != "" {
		t.Error("a start's refused key is up's to tell")
	}
	r.event("CONFIG", "{}")
	r.event("ERROR", `{"code":"handshake_rejected","fatal":false,"message":"x"}`)
	r.event("ERROR", `{"code":"PROVIDERS_REFUSED","fatal":true,"message":"x"}`)
	reject("FATAL_AUTH: достигнут лимит устройств для этого пароля")
	if f := r.facts(); f.Stop != "" || !f.Full {
		t.Errorf("%+v", f)
	}
	reject("FATAL_AUTH: срок действия пароля истёк")
	if f := r.facts(); f.Stop != stopKey || !strings.Contains(f.stopText(), ": его срок закончился.") {
		t.Errorf("%+v", f)
	}
	r.start()
	if f := r.facts(); f.Stop != "" || f.Why != "" {
		t.Errorf("%+v", f)
	}
	r.event("CONFIG", "{}")
	reject("FATAL_AUTH: у этого ключа нет места для этого устройства: его освобождает владелец сервера")
	if r.facts().Stop != stopBound {
		t.Error("unbound while it runs: goes on")
	}
	if refusedDevice("[С СЕРВЕРА] Ответ сервера: групп 0, отказ devices") != stopPlace || refusedDevice("[С СЕРВЕРА] Ответ сервера: групп 0, отказ denied") != "" {
		t.Error("«С сервера»")
	}
	if refusedDevice("FATAL_AUTH: неверный пароль подключения") != "" {
		t.Error("a wrong password is no place")
	}
}

func TestOwnerIsItsLinks(t *testing.T) {
	p := filepath.Join(t.TempDir(), "owner.json")
	saveOwner(p, owner{For: connKey(sealed), Calls: "own", Stuck: stuckSignIn})
	other := sealed
	other.Password = "q"
	if loadOwner(p, other).Calls != "" || loadOwner(p, sealed).Calls != "own" {
		t.Error("another link reads it, or its own does not")
	}
	if loadOwnerFor(p, sealed, true).Stuck != "" || loadOwnerFor(p, sealed, false).Stuck == "" {
		t.Error("stuck for a sign-in")
	}
	if i, err := os.Stat(p); err != nil || os.PathSeparator == '/' && i.Mode().Perm() != 0o600 {
		t.Error(i.Mode(), err)
	}
}

func TestNotices(t *testing.T) {
	p, now := filepath.Join(t.TempDir(), "messages.json"), time.Unix(1_800_000_000, 0)
	set := func(id string, rev int, text string, left int) string {
		b, _ := json.Marshal(map[string]any{"version": 1, "notices": []any{map[string]any{"id": id, "rev": rev, "text": text, "created_at": 1, "expires_in": left}}})
		return string(b)
	}
	takeNotices(p, sealed, set("a", 1, "one\x1b[31m\x07 \xe2\x80\xaetwo\r\n\n\n\nthree", 1000), now)
	got := showNotices(p, sealed, false, now)
	if len(got) != 4 || got[1] != "  one[31m two" || got[3] != "  three" {
		t.Errorf("%q", got)
	}
	// after a restart the server says it again: not new
	takeNotices(p, sealed, set("a", 1, "one", 995), now.Add(5*time.Second))
	if got := showNotices(p, sealed, false, now); got != nil {
		t.Errorf("twice: %q", got)
	}
	if got := showNotices(p, sealed, true, now); len(got) == 0 {
		t.Error("status does not show it")
	}
	takeNotices(p, sealed, set("a", 2, "edited", 1000), now)
	if got := showNotices(p, sealed, false, now); len(got) != 2 {
		t.Errorf("an edit: %q", got)
	}
	if got := showNotices(p, sealed, true, now.Add(time.Hour)); got != nil {
		t.Errorf("expired: %q", got)
	}
	takeNotices(p, sealed, `{"version":1,"notices":[]}`, now)
	if got := showNotices(p, sealed, true, now); got != nil {
		t.Errorf("deleted: %q", got)
	}
	if n := len([]rune(cleanText(strings.Repeat("я", 5000)))); n != noticeRunes {
		t.Error(n)
	}
	if n := strings.Count(cleanText(strings.Repeat("a\n", 500)), "\n"); n != noticeLines {
		t.Error(n)
	}
}

func TestLines(t *testing.T) {
	s := settings{MTU: 1500, DNS: "tls://9.9.9.9", Port: 1089, Streams: 10, Calls: "own"}
	if l := reportLines(s, owner{}, facts{}, true); l != nil {
		t.Errorf("nothing decided, and said: %q", l)
	}
	l := strings.Join(reportLines(s, owner{Calls: "server", Streams: num(30)}, facts{DNS: s.DNS, Rule: &rule{Forced: true, Domains: []string{"a.b"}}}, true), "\n")
	for _, want := range []string{"«С сервера» (ваша настройка: -calls own)", "потоки — 30 (ваша настройка: 10)", "сайтов: 1", "со следующего подключения", "tls://9.9.9.9"} {
		if !strings.Contains(l, want) {
			t.Errorf("no %q in\n%s", want, l)
		}
	}
	free, forced := facts{DNS: s.DNS, Rule: &rule{Template: true, Domains: []string{"a.b"}}}, facts{DNS: s.DNS, Rule: &rule{Forced: true, Template: true}}
	s.DNS = "default" // set while the run goes on: it has its DNS until the next one
	l = strings.Join(reportLines(s, owner{}, free, true), "\n")
	for _, want := range []string{"Маршруты сервера: напрямую, мимо туннеля, идёт то, что выбрал владелец сервера (список российских сайтов, сайтов: 1). Отключить: csq-socks set -routes off", "узнаёт имя сайта, только когда он открывается"} {
		if !strings.Contains(l, want) || strings.Contains(l, "a.b") || strings.Contains(l, "Задано сервером") {
			t.Errorf("no %q in\n%s", want, l)
		}
	}
	for _, x := range []struct {
		dns  string
		o    owner
		want bool
	}{{"tls://9.9.9.9", owner{}, true}, {"tls://9.9.9.9", owner{DNS: true}, false}, {"default", owner{}, false}} {
		s.DNS = x.dns
		if l := strings.Join(reportLines(s, x.o, free, true), "\n"); strings.Contains(l, "set -dns default") != x.want || !strings.Contains(l, "csq-socks down и снова up или tun.") {
			t.Errorf("%+v: %s", x, l)
		}
	}
	forLog = true
	for _, x := range []struct {
		f    facts
		live bool
		want int
	}{{facts{Heard: true}, true, 1}, {facts{Heard: true}, false, 0}, {facts{}, true, 0}, {facts{Heard: true, RuleBad: true}, true, 1}} {
		if l := reportLines(s, owner{}, x.f, x.live); len(l) != x.want || x.want == 1 && strings.Contains(l[0], "нет.") == x.f.RuleBad {
			t.Errorf("%+v: %q", x, l)
		}
	}
	forLog = false
	s.Routes = "off"
	for _, live := range []bool{true, false} { // set while it runs, and after down
		if l := reportLines(s, owner{}, free, live); len(l) != 1 || !strings.Contains(l[0], "отключены вашей настройкой -routes off") {
			t.Error(live, l)
		}
		if l := reportLines(s, owner{}, forced, live); len(l) < 2 || !strings.Contains(l[1], "маршруты — напрямую") {
			t.Error(live, l)
		}
	}
	if l := setLines(owner{Streams: num(0)}, free, []string{"-streams", "12", "-port=1", "-routes", "off"}); len(l) != 2 || !strings.Contains(l[0], "динамически") || !strings.Contains(l[1], "действует сразу") {
		t.Error(l)
	}
	if l := setLines(owner{}, forced, []string{"-routes=off"}); len(l) != 1 || !strings.Contains(l[0], "Маршруты сейчас задаёт владелец сервера") {
		t.Error(l)
	}
	o, err := applyOpts(settings{}, []string{"-routes", "off"})
	if o.Routes != "off" || err != nil || !strings.Contains(o.String(), "-routes off") {
		t.Error(o, err)
	}
	if o, err = applyOpts(o, []string{"-routes=server"}); o.Routes != "" || err != nil || !strings.Contains(o.String(), "-routes server") {
		t.Error(o, err)
	}
	if _, err = applyOpts(o, []string{"-routes", "on"}); err == nil {
		t.Error("-routes on was taken")
	}
}
