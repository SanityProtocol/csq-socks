package main

// What a server's owner decides for the clients of a csqtt 2.6.1 server (csqttPanel's or swg-panel's «Настройки клиентов» and
// a routing rule), and the 2.6.1 core's events it comes in. One copy for both platforms: the daemon on
// Windows and csqs-socks on Linux (../linux/client.go) read the events with it, and both start the core by its plan.
//
// The owner's values are kept in owner.json, beside settings.json and never in it: they are laid over the user's where a run is
// planned (makePlan), so the user's are back once the owner lets go. They hold from the next connection, as in the csqtt app.
// The routing rule is not kept: the server says it at every connection, and it goes to the core, which routes by it. A forced one holds
// whatever the user set; any other holds until the user turns it off (csq-socks set -routes off).

import (
	"bufio"
	"bytes"
	"compress/gzip"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"
)

const (
	eventPrefix = "__CSQTT_EVENT__|"
	// how long after the core's stream 1 is up a server that has said nothing is taken to have nothing: the server speaks on
	// that stream alone, and an older one never does. Counted within one life of the stream (READY to DOWN).
	ownerWait = 30 * time.Second

	maxStreams     = 100 // the core's
	ownCallTop     = 70  // the most streams of the client's own call, as the csqtt app's
	dynamicTop     = 20  // «Динамически»: 3 streams at rest, up to this many while something loads
	linkTop        = 10  // the most streams an account puts on one VK link
	linkDynamicTop = 3
	maxLinks       = 6       // of a kind, the core's
	maxRuleList    = 4096    // a list of the server's: a command of two full ones is 1.2 MB, and the core takes 4 MiB
	maxLine        = 5 << 20 // of the core's output: longer than any event it says (4 MiB)
)

const (
	wayAccount = "account" // a readable (2.0/2.1) link: the old cores' own call on the VK account
	wayOwn     = "own"     // «Свой звонок»
	wayServer  = "server"  // «С сервера»
	wayLinks   = "hashes"  // «По ссылкам» (the name links and servers use)

	stuckSignIn = "sign-in" // the fixed way needs a VK sign-in and there is none
	stuckLinks  = "links"   // the fixed way is «По ссылкам» and the server gave none
)

// owner: owner.json. A field that is not there is the user's.
type owner struct {
	For string `json:"for"` // whose it is (connKey): another link's is not read
	// fixed by the owner
	Calls   string `json:"calls,omitempty"`
	Prov    string `json:"prov,omitempty"`
	Streams *int   `json:"streams,omitempty"` // 0: «Динамически»
	DNS     bool   `json:"dns,omitempty"`
	LAN     *bool  `json:"lan,omitempty"`
	// why no run can start on Calls: the user's own way acts then, until the owner sends another set
	Stuck string `json:"stuck,omitempty"`
	// the calls of «По ссылкам», and which of them come first ("dion"; "": VK)
	Hashes []string `json:"hashes,omitempty"`
	Teams  []string `json:"teams,omitempty"`
	Dion   []string `json:"dion,omitempty"`
	Main   string   `json:"main,omitempty"`
	// the last forced rule named sites: the core learns names from plain DNS alone
	Names bool `json:"names,omitempty"`
	// the owner closed «С сервера»'s way through the network's DNS: the core asks no name of this server
	NoDNS bool `json:"no_dns,omitempty"`
}

func connKey(c conn) string {
	h := sha256.Sum256([]byte(c.Host + "|" + c.Port + "|" + c.Password))
	return hex.EncodeToString(h[:8])
}

// loadOwnerFor: loadOwner for a run: a way that lacked a VK sign-in no longer lacks it once there is one
func loadOwnerFor(path string, c conn, signedIn bool) owner {
	o := loadOwner(path, c)
	if o.Stuck == stuckSignIn && signedIn {
		o.Stuck = ""
	}
	return o
}

// loadOwner: what c's server last said; nothing for another link's
func loadOwner(path string, c conn) owner {
	var o owner
	if b, err := readFile(path); err != nil || json.Unmarshal(b, &o) != nil || o.For != connKey(c) {
		return owner{For: connKey(c)}
	}
	return o
}

func saveOwner(path string, o owner) error {
	b, _ := json.Marshal(o)
	return replaceFile(path, append(b, '\n'))
}

// On macOS tun runs as root on the user's files: asOwner does what is done to path as the user it belongs to, with that user's rights
// only, and given is called with every file just made where only root writes. Elsewhere both are nothing.
var (
	asOwner = func(path string, do func()) error { do(); return nil }
	given   = func(path string) {}
)

func readFile(path string) (b []byte, err error) {
	if e := asOwner(path, func() { b, err = os.ReadFile(path) }); e != nil {
		return nil, e
	}
	return b, err
}

func removeFile(path string) {
	asOwner(path, func() { os.Remove(path) })
}

// replaceFile: through a temporary file of its own and a rename, so a reader never sees half a file
func replaceFile(path string, b []byte) (err error) {
	if e := asOwner(path, func() { err = replaceNow(path, b) }); e != nil {
		return e
	}
	return err
}

func replaceNow(path string, b []byte) error {
	f, err := os.CreateTemp(filepath.Dir(path), filepath.Base(path)+".*.tmp") // 0600
	if err != nil {
		return err
	}
	_, err = f.Write(b)
	if serr := f.Sync(); err == nil { // the rename can reach a router's flash before the contents
		err = serr
	}
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	given(f.Name())
	for i := 0; err == nil; i++ {
		// Windows: the rename fails while a reader holds the file open
		if err = os.Rename(f.Name(), path); err == nil || i == 20 {
			break
		}
		err = nil
		time.Sleep(10 * time.Millisecond)
	}
	if err != nil {
		os.Remove(f.Name())
	}
	return err
}

func sameFixed(a, b owner) bool {
	return a.Calls == b.Calls && a.Prov == b.Prov && a.DNS == b.DNS &&
		(a.Streams == nil) == (b.Streams == nil) && (a.Streams == nil || *a.Streams == *b.Streams) &&
		(a.LAN == nil) == (b.LAN == nil) && (a.LAN == nil || *a.LAN == *b.LAN)
}

// take: the server's HASHES message laid into o; set: whether it carried the owner's set (a server before 2.6.1 sends the
// links alone). The way and the provider are fixed only when the message says beside the set which ones they are.
func (o owner) take(message string) (n owner, set, ok bool) {
	var m map[string]json.RawMessage
	if json.Unmarshal([]byte(message), &m) != nil {
		return o, false, false
	}
	n = o
	if h, t, d := linkList(m["hashes"]), linkList(m["teams"]), linkList(m["dion"]); len(h)+len(t)+len(d) > 0 {
		n.Hashes, n.Teams, n.Dion, n.Main = h, t, d, ""
		if text(m["prov"]) == "dion" {
			n.Main = "dion"
		}
	}
	if v := string(m["no_dns"]); v == "true" || v == "false" { // an older server says nothing of it: what was heard last stays
		n.NoDNS = v == "true"
	}
	var s map[string]json.RawMessage
	if json.Unmarshal(m["set"], &s) == nil && s != nil {
		set = true
		n.Calls, n.Prov, n.Streams, n.DNS, n.LAN = "", "", nil, false, nil
		if way := text(m["calls"]); isTrue(s["calls"]) && (way == wayOwn || way == wayServer || way == wayLinks) {
			n.Calls = way
		}
		if prov := text(m["prov"]); isTrue(s["prov"]) && (prov == "vk" || prov == "dion") {
			n.Prov = prov
		}
		var streams int
		if v, there := s["streams"]; there && string(v) != "null" && json.Unmarshal(v, &streams) == nil &&
			(streams == 0 || streams >= 3 && streams <= maxStreams) {
			n.Streams = &streams
		}
		n.DNS = isTrue(s["dns"])
		var lan bool
		if v, there := s["lan"]; there && string(v) != "null" && json.Unmarshal(v, &lan) == nil {
			n.LAN = &lan
		}
		if !sameFixed(o, n) {
			n.Stuck = ""
		}
	}
	if n.Stuck == stuckLinks && len(n.Hashes)+len(n.Teams)+len(n.Dion) > 0 {
		n.Stuck = ""
	}
	return n, set, true
}

// free: the server says it fixes nothing (or is older than 2.6.1); its links stay
func (o owner) free() owner {
	o.Calls, o.Prov, o.Streams, o.DNS, o.LAN, o.Stuck = "", "", nil, false, nil, ""
	return o
}

func text(v json.RawMessage) string {
	var s string
	json.Unmarshal(v, &s)
	return s
}

func isTrue(v json.RawMessage) bool { return string(v) == "true" }

// linkList: links as the core takes them in one variable, so none may hold what parts them there
func linkList(v json.RawMessage) []string {
	var all, out []string
	if json.Unmarshal(v, &all) != nil {
		return nil
	}
	for _, l := range all {
		if l = strings.TrimSpace(l); l != "" && len(l) <= 512 && len(out) < maxLinks && !strings.ContainsFunc(l, func(r rune) bool {
			return r <= ' ' || r == ',' || r == ';' || r == 0x7f
		}) {
			out = append(out, l)
		}
	}
	return out
}

// plan: how a run connects, the owner's values over the user's
type plan struct {
	Way       string
	OwnersWay bool // the owner's, not the user's
	Prov      string
	Total     int  // streams
	PerLink   int  // under «По ссылкам», when the account joins the links
	Exact     bool // the owner's total runs as it is; a user's own the core rounds down to tens, as always
	Dynamic   bool
	Links     []string
	DNS       string
	PlainDNS  bool   // DoT/DoH rests: a forced rule names sites (beside any other the user's own DNS stays)
	LAN       bool   // tun: the local network goes directly
	Need      string // what the way lacks to start: stuckLinks | stuckSignIn
	NoDNS     bool   // «С сервера»: no question through the network's DNS (owner.NoDNS)
}

// makePlan: s is the user's settings with the defaults filled in; envStreams and envDNS are one run's (N, DNS), over the
// user's settings and under the owner's; way, when not "", is the way of a run that goes on (after «С сервера»)
func makePlan(c conn, s settings, o owner, envStreams int, envDNS string, signedIn bool, way string) plan {
	p := plan{Way: way, Total: s.Streams, DNS: s.DNS, LAN: true}
	if envStreams > 0 {
		p.Total = envStreams
	}
	if envDNS != "" {
		p.DNS = envDNS
	}
	if c.Line != "2.5" { // an older server decides nothing
		p.Way = wayAccount
		return p
	}
	if p.Way == "" {
		p.Way, p.OwnersWay = wayFor(c, s, o)
	}
	p.NoDNS = o.NoDNS
	if o.DNS {
		p.DNS = "default"
	} else if o.Names && encryptedDNS(p.DNS) {
		p.DNS, p.PlainDNS = "default", true
	}
	if o.LAN != nil {
		p.LAN = *o.LAN
	}
	if o.Streams != nil {
		p.Total, p.Exact = *o.Streams, true
		if p.Total == 0 {
			p.Total, p.Dynamic = dynamicTop, true
		}
	}
	switch p.Way {
	case wayOwn:
		if p.Exact {
			p.Total = min(p.Total, ownCallTop)
		}
	case wayLinks:
		p.Exact = true
		p.Prov = firstNonEmpty(o.Prov, firstNonEmpty(o.Main, "vk"))
		vk := o.Hashes
		if !p.Dynamic {
			vk = vk[:min(len(vk), p.Total)] // no more links than streams
		}
		p.PerLink = perLink(p.Total, len(vk), p.Dynamic)
		p.Links = append(append(append([]string{}, vk...), o.Teams...), o.Dion...)
		switch {
		case len(p.Links) == 0:
			p.Need = stuckLinks
		case len(o.Teams)+len(o.Dion) == 0 && !signedIn: // only VK's own links: an account alone joins them
			p.Need = stuckSignIn
		}
	}
	return p
}

// wayFor: the way a run starts on, and whether the owner fixed it
func wayFor(c conn, s settings, o owner) (string, bool) {
	mine := s.Calls
	if mine == "links" {
		mine = wayLinks
	}
	if o.Calls != "" && (o.Stuck == "" || mine == "") {
		return o.Calls, true
	}
	return firstNonEmpty(mine, c.firstWay()), false
}

// perLink: total streams over n VK links, rounded down, 1–10 a link
func perLink(total, n int, dynamic bool) int {
	if dynamic {
		return linkDynamicTop
	}
	return min(max(total/max(n, 1), 1), linkTop)
}

func encryptedDNS(spec string) bool {
	return strings.HasPrefix(spec, "tls://") || strings.HasPrefix(spec, "https://")
}

// args: the core's flags of the plan; the links go in the environment (env), where no other user reads them
func (p plan) args() []string {
	var a []string
	switch p.Way {
	case wayServer:
		a = []string{"--vk-hash-mode", "server", "--vk-auth-mode", "server"}
	case wayOwn:
		a = []string{"--vk-hash-mode", "auto_js", "--vk-auth-mode", "auto_js", "--vk-identity", "auto"}
	case wayLinks:
		a = []string{"--vk-hash-mode", "manual", "--vk-auth-mode", "account", "--vk-identity", "auto",
			"--provider", p.Prov, "--streams-per-hash", strconv.Itoa(p.PerLink)}
	default:
		a = []string{"--vk-hash-mode", "auto_js", "--vk-auth-mode", "auto_js"}
	}
	a = append(a, "-n", strconv.Itoa(p.Total))
	if p.Exact {
		a = append(a, "--exact-workers")
	}
	if p.Dynamic {
		a = append(a, "--dynamic-workers")
	}
	return a
}

// env: what a 2.6.1 core is given beside the password. deviceKey: this install's (32 hex digits, never sent: the core makes
// the id a server sees from it and the password, so two servers never see the same one).
func (p plan) env(deviceKey string) []string {
	if p.Way == wayAccount {
		return nil
	}
	// CSQTT_OWNER_CONTROLS: the core tells the server `o1`, that this client follows what its owner sets — all of controls.go
	e := []string{"CSQTT_EVENTS=1", "CSQTT_OWNER_CONTROLS=1", "CSQTT_DEVICE_KEY=" + deviceKey}
	if len(p.Links) > 0 {
		e = append(e, "CSQTT_VK_HASHES="+strings.Join(p.Links, ","))
	}
	return e
}

// dnsArgs: «С сервера» — the DNS servers of the network under the tunnel, which the core asks for its first logins when the server
// itself does not answer (without them it asks public ones). network looks them up. Two at most, the core's; none on this
// computer: that one may ask through the tunnel.
func (p plan) dnsArgs(network func() []string) []string {
	if p.Way != wayServer || p.NoDNS {
		return nil
	}
	var of []string
	for _, s := range network() {
		if a, err := netip.ParseAddr(s); err == nil && a.Is4() && !a.IsLoopback() && !a.IsUnspecified() && !slices.Contains(of, a.String()) && len(of) < 2 {
			of = append(of, a.String())
		}
	}
	if of == nil {
		return nil
	}
	return []string{"--network-dns", strings.Join(of, ",")}
}

// boot: the first line the core reads on its stdin — «С сервера»: TURN_LOGINS_BOOTSTRAP: and no logins (none are kept, the server
// gives them), with the owner's word against DNS as the server writes it; any other way: the VK token, or an empty one with no
// sign-in saved
func (p plan) boot(tok vkToken) string {
	if p.Way == wayServer {
		kept := ""
		if p.NoDNS {
			kept = base64.StdEncoding.EncodeToString([]byte(`{"v":1,"no_dns":true}`))
		}
		return "TURN_LOGINS_BOOTSTRAP:" + kept + "\n"
	}
	return tok.bootLine()
}

// loginsWord: the owner's word against DNS in a TURN_LOGINS event; a set without it says the way is open. The logins themselves are
// read by nobody here and kept nowhere.
func loginsWord(payload string) (noDNS, ok bool) {
	var e struct {
		Packed []byte `json:"logins_gz"`
	}
	if json.Unmarshal([]byte(payload), &e) != nil {
		return false, false
	}
	z, err := gzip.NewReader(bytes.NewReader(e.Packed))
	if err != nil {
		return false, false
	}
	var l struct {
		NoDNS bool `json:"no_dns"`
	}
	return l.NoDNS, json.NewDecoder(io.LimitReader(z, 1<<20)).Decode(&l) == nil
}

// rule: the server's routing rule, its sites and addresses. The apps of one are a phone's (package names): a computer has none.
type rule struct {
	Forced   bool     `json:"forced,omitempty"` // it holds whatever the user set
	Only     bool     `json:"only,omitempty"`   // only the listed sites go through the tunnel; else they go past it
	Domains  []string `json:"domains,omitempty"`
	Template bool     `json:"template,omitempty"` // the core's own list of Russian sites too, past the tunnel
	IPOnly   bool     `json:"ip_only,omitempty"`
	IPs      []string `json:"ips,omitempty"`
}

// parseRule: the server's rule, as the csqtt app reads it: an entry the core could not take is left out, a rule that is broken
// as a whole is none (ok false).
func parseRule(message string) (r rule, ok bool) {
	var m map[string]json.RawMessage
	if json.Unmarshal([]byte(message), &m) != nil {
		return r, false
	}
	list := func(name string, good func(string) bool) (out []string) {
		v, there := m[name]
		if !there {
			return nil
		}
		var all []string
		if json.Unmarshal(v, &all) != nil || len(all) > maxRuleList {
			ok = false
			return nil
		}
		seen := map[string]bool{}
		for _, e := range all {
			if e = strings.TrimSpace(e); !seen[e] && good(e) {
				seen[e] = true
				out = append(out, e)
			}
		}
		return out
	}
	only := func(flag, mode string, def bool) bool {
		if v, there := m[flag]; there {
			return isTrue(v)
		}
		if v, there := m[mode]; there {
			return text(v) == "whitelist"
		}
		return def
	}
	ok = true
	apps := only("is_whitelist", "mode", false)
	r.Domains = list("domains", goodDomain)
	r.IPs = list("ips", goodIPRule)
	// a list the owner left empty is «Всё, кроме выбранных» with nothing chosen, whatever its mode says
	r.Only = only("domains_is_whitelist", "domains_mode", apps) && len(r.Domains) > 0
	r.IPOnly = only("ip_is_whitelist", "ip_mode", false) && len(r.IPs) > 0
	r.Template = isTrue(m["template_domains"]) && !r.Only
	r.Forced = isTrue(m["forced"])
	return r, ok
}

func goodDomain(e string) bool {
	return len(e) >= 3 && len(e) <= 253 && strings.Contains(e, ".") && !strings.ContainsFunc(e, func(r rune) bool {
		return r <= ' ' || r >= 0x7f && r <= 0xa0 || strings.ContainsRune(";|=,", r)
	})
}

func goodIPRule(e string) bool {
	if a, b, ok := strings.Cut(e, "-"); ok {
		return goodIPRule(a) && goodIPRule(b) && !strings.ContainsAny(e, "/ ") && !strings.Contains(b, "-")
	}
	if strings.Contains(e, "/") {
		p, err := netip.ParsePrefix(e)
		return err == nil && p.Addr().Is4()
	}
	a, err := netip.ParseAddr(e)
	return err == nil && a.Is4()
}

func (r rule) names() bool { return len(r.Domains) > 0 || r.Template }
func (r rule) empty() bool { return !r.names() && len(r.IPs) == 0 }

// command: the rule as the core takes it on its stdin; it replaces everything the core had
func (r rule) command() string {
	flag := func(b bool) string {
		if b {
			return "1"
		}
		return "0"
	}
	return "UPDATE_DOMAINS|enabled=" + flag(r.names()) + ";template=" + flag(r.Template) + ";whitelist=" + flag(r.Only) +
		";domains=" + strings.Join(r.Domains, ",") + ";ip_enabled=" + flag(len(r.IPs) > 0) + ";ip_whitelist=" + flag(r.IPOnly) +
		";ips=" + strings.Join(r.IPs, ",")
}

// facts: what a run has heard and why it was stopped, for up and status
type facts struct {
	Rule    *rule  `json:"rule,omitempty"`     // the server's, also when the user turned it off: inForce
	Off     bool   `json:"off,omitempty"`      // the user turned Rule off, and it is not forced
	RuleBad bool   `json:"rule_bad,omitempty"` // the server's rule could not be read
	Stop    string `json:"stop,omitempty"`     // stopBound | stopLimit | stopPlace | stopKey
	Why     string `json:"why,omitempty"`      // stopKey: the core's words for it
	Heard   bool   `json:"heard,omitempty"`    // the server has spoken: what it says of itself comes together, right after stream 1 is up
	Ran     owner  `json:"ran"`                // the owner's values this run was planned with
	DNS     string `json:"dns,omitempty"`      // plan.DNS of this run
	Rested  string `json:"rested,omitempty"`   // the user's DoT/DoH that rests in this run (plan.PlainDNS)
	Full    bool   `json:"full,omitempty"`     // connected before, and now refused for the number of devices: the core keeps trying
}

// inForce: the rule the core routes by
func (f facts) inForce() *rule {
	if f.Off {
		return nil
	}
	return f.Rule
}

// exitShown: a site that says the visitor's address says the tunnel's. Under a rule that sends only chosen sites through the tunnel it
// is asked past it, and would say the ordinary one.
func (f facts) exitShown() bool {
	r := f.inForce()
	return r == nil || !r.Only && !r.IPOnly
}

const (
	stopBound = "device_bound" // «Привязка к устройствам»: every place of the key is another device's
	stopLimit = "device_limit" // as many devices are connected as the owner allows
	stopPlace = "devices"      // «С сервера»: one of the two, the server does not say which
	stopKey   = "key"          // a run the server took before: the key was switched off, ran out or changed (facts.Why)
)

// refusedDevice: a line of the core that says the server has no place for this computer. No later try helps: the core would go on
// asking, 5 s to 5 min apart.
func refusedDevice(l string) string {
	switch {
	case strings.Contains(l, "нет места для этого устройства"):
		return stopBound
	case strings.Contains(l, "достигнут лимит устройств"):
		return stopLimit
	case strings.Contains(l, "[С СЕРВЕРА]") && strings.Contains(l, "отказ devices"):
		return stopPlace
	}
	return ""
}

func (f facts) stopText() string {
	switch f.Stop {
	case stopBound:
		return "Сервер не принял " + thisDevice + ": все места на вашем ключе заняты другими устройствами.\n" +
			"Освободить место может владелец сервера — тот, кто дал вам ссылку: попросите его отвязать одно из устройств.\n" +
			"Если он отвязал сам " + thisDevice + ", подключиться можно через 10 минут."
	case stopLimit:
		return "Сервер не принял " + thisDevice + ": с вашим ключом уже работает столько устройств, сколько разрешил владелец сервера.\n" +
			"Отключите другое устройство (его место освободится не позже чем через 10 минут) или попросите владельца сервера\n" +
			"увеличить «Подключений одновременно»."
	case stopPlace:
		return "Сервер не принял " + thisDevice + ": на вашем ключе для него нет места. Либо уже работает столько устройств, сколько\n" +
			"разрешил владелец сервера, либо все места закреплены за другими устройствами.\n" +
			"Отключите другое устройство и попробуйте через 10 минут или попросите владельца сервера освободить место."
	case stopKey:
		return "Сервер больше не принимает ваш ключ: " + f.Why + ".\nСпросите у владельца сервера — того, кто дал вам ссылку. Подключиться снова можно, когда он это исправит."
	}
	return ""
}

// tracker follows one run after another by the core's events: keeps the owner's values, puts the rule in force to the core, and takes a
// server that stays silent for one with nothing to say.
type tracker struct {
	path     string // owner.json
	notices  string // messages.json
	options  string // settings.json
	conn     conn
	wait     time.Duration
	log      func(string)
	changed  func(facts) // called under mu
	mu       sync.Mutex
	send     func(string)
	f        facts
	life     int // of stream 1
	ruleSeen bool
	setSeen  bool
	told     bool   // the core knows the rule kept from the process before it
	last     string // the last rule sent to the core
	off      bool   // the user's -routes off, as last read
	carried  bool   // the run has had the tunnel's settings: past its start, also when its core is started again (tun on Windows)
}

// halves of a local network's prefix: ahead of it on another interface; none for a host's own, multicast's or the default route's
func halves(p netip.Prefix) []netip.Prefix {
	p = p.Masked()
	if !p.Addr().Is4() || p.Bits() == 0 || p.Bits() >= 32 || p.Addr().IsMulticast() || p.Addr().IsLoopback() {
		return nil
	}
	a := p.Addr().As4()
	a[p.Bits()/8] |= 0x80 >> (p.Bits() % 8)
	return []netip.Prefix{netip.PrefixFrom(p.Addr(), p.Bits()+1), netip.PrefixFrom(netip.AddrFrom4(a), p.Bits()+1)}
}

// eachLine: r's lines without their ends, however long up to maxLine (an event carries a whole rule); more of one is left out, and
// the reading goes on: a client whose output nobody reads stops
func eachLine(r io.Reader, line func(string)) {
	br := bufio.NewReaderSize(r, 1<<16)
	var b []byte
	for {
		part, err := br.ReadSlice('\n')
		if len(b)+len(part) <= maxLine {
			b = append(b, part...)
		}
		if err == bufio.ErrBufferFull {
			continue
		}
		if l := strings.TrimRight(string(b), "\r\n"); l != "" {
			line(l)
		}
		if b = b[:0]; err != nil {
			return
		}
	}
}

func newTracker(path, notices string, c conn, log func(string), changed func(facts)) *tracker {
	return &tracker{path: path, notices: notices, options: optPath, conn: c, wait: ownerWait, log: log, changed: changed, send: func(string) {}}
}

// process: a new core process, reading commands from send, planned with ran. A rule in force stays so: the new core is told it,
// until its own server connection says otherwise.
func (t *tracker) process(send func(string), ran owner, dns, rested string) {
	t.mu.Lock()
	defer t.mu.Unlock()
	t.send, t.last = send, rule{}.command()
	t.life++
	t.ruleSeen, t.setSeen, t.told = false, false, false
	t.f.Stop, t.f.Why, t.f.Heard, t.f.Full, t.f.Ran, t.f.DNS, t.f.Rested = "", "", false, false, ran, dns, rested
	t.changed(t.f)
}

// line: one line of the core's output; true for an event, which is no line for the log (one kind of them holds logins). Events this
// version does not know pass.
func (t *tracker) line(l string) bool {
	i := strings.Index(l, eventPrefix)
	if i < 0 {
		if stop := refusedDevice(l); stop != "" {
			t.mu.Lock()
			t.refused(stop, "")
			t.mu.Unlock()
		}
		return false
	}
	kind, payload, _ := strings.Cut(l[i+len(eventPrefix):], "|")
	var e struct {
		Worker  *int   `json:"worker"`
		Routing string `json:"routing"`
		Hashes  string `json:"hashes"`
		Notices string `json:"notices"`
		Code    string `json:"code"`    // ERROR
		Message string `json:"message"` // ERROR
		Fatal   bool   `json:"fatal"`   // ERROR
		Kind    string `json:"kind"`    // UNREAD: the event the core could not hand on
	}
	bad := json.Unmarshal([]byte(payload), &e) != nil
	t.mu.Lock()
	defer t.mu.Unlock()
	if (kind == "ROUTING" || kind == "HASHES" || kind == "NOTICES") && !t.f.Heard {
		t.f.Heard = true
		defer func() { t.changed(t.f) }() // once what it said is taken
	}
	switch kind {
	case "CONFIG":
		t.carried = true
		t.tellKept()
	case "READY":
		if t.f.Full {
			t.f.Full = false
			t.changed(t.f)
		}
		if e.Worker != nil && *e.Worker <= 1 {
			t.tellKept()
			t.life++
			life := t.life
			time.AfterFunc(t.wait, func() { t.silent(life) })
		}
	case "DOWN":
		if e.Worker != nil && *e.Worker <= 1 {
			t.life++
			t.ruleSeen = false // it is said anew at the next life, and its absence there is how the server says a rule is gone
		}
	case "ROUTING":
		t.ruleSeen, t.told = true, true
		r, ok := parseRule(e.Routing)
		switch {
		case bad || !ok: // the rule in force, if any, stays: the server has one, only this copy of it is broken
			t.f.RuleBad = true
			t.log("[csq-socks] Правило маршрутизации сервера не прочитано")
			t.changed(t.f)
		case !r.empty():
			t.setRule(&r)
		default:
			t.setRule(nil)
		}
	case "HASHES":
		o := loadOwner(t.path, t.conn)
		n, set, ok := o.take(e.Hashes)
		if bad || !ok {
			t.log("[csq-socks] Настройки сервера не прочитаны")
			t.setSeen = true
			return true
		}
		t.setSeen = t.setSeen || set
		t.save(o, n)
	case "TURN_LOGINS":
		if no, ok := loginsWord(payload); ok {
			o := loadOwner(t.path, t.conn)
			n := o
			n.NoDNS = no
			t.save(o, n)
		}
	case "CALL_UNAVAILABLE": // VK or Dion says this call is no more: a way of dead links is a way with none, until the server sends others
		var d struct{ Hash string }
		if json.Unmarshal([]byte(payload), &d) == nil && d.Hash != "" {
			o := loadOwner(t.path, t.conn)
			n, dead := o, func(l string) bool { return l == d.Hash }
			n.Hashes, n.Teams, n.Dion = without(o.Hashes, dead), without(o.Teams, dead), without(o.Dion, dead)
			t.save(o, n)
		}
	case "ERROR": // a run the server took and now refuses says it here alone: the core goes on asking, and logs no line of it
		if e.Code == "handshake_rejected" && e.Fatal {
			if stop := refusedDevice(e.Message); stop != "" {
				t.refused(stop, "")
			} else if t.carried { // a start's is told by up, from the core's own lines
				t.refused(stopKey, plainWhy(e.Message))
			}
		}
	case "UNREAD": // it came, and is not to be had: what stands stays
		t.log("[csq-socks] Клиент не смог передать сообщение сервера: " + cleanText(e.Kind))
		switch e.Kind {
		case "ROUTING":
			t.ruleSeen, t.told, t.f.RuleBad = true, true, true
			t.changed(t.f)
		case "HASHES":
			t.setSeen = true
		}
	case "NOTICES":
		if !bad {
			takeNotices(t.notices, t.conn, e.Notices, time.Now())
		}
	}
	return true
}

func without(l []string, drop func(string) bool) (out []string) {
	for _, e := range l {
		if !drop(e) {
			out = append(out, e)
		}
	}
	return out
}

// plainWhy: the core's word for a key the server no longer takes, in the user's terms
func plainWhy(l string) string {
	switch {
	case strings.Contains(l, "деактивирован"):
		return "владелец сервера его отключил"
	case strings.Contains(l, "истёк"):
		return "его срок закончился"
	case strings.Contains(l, "неверный пароль"):
		return "такого ключа на сервере больше нет"
	}
	_, why, _ := strings.Cut(l, ": ")
	return cleanText(why)
}

// refused: the server does not take this computer (stop), mu held. A full key ends a start alone: a run that carried goes on
// trying (a laptop that slept while a phone took its place gets it back once the phone is off); the others do not pass by themselves.
func (t *tracker) refused(stop, why string) {
	if t.carried && (stop == stopLimit || stop == stopPlace) {
		if !t.f.Full {
			t.f.Full = true
			t.changed(t.f)
		}
	} else if t.f.Stop == "" {
		t.f.Stop, t.f.Why = stop, why
		t.changed(t.f)
	}
}

func (t *tracker) tellKept() {
	if !t.told {
		t.tell()
	}
	t.told = true
}

func (t *tracker) setRule(r *rule) {
	t.f.RuleBad = false
	t.off = routesOff(t.options, t.off)
	t.putRule(r)
	o := loadOwner(t.path, t.conn)
	n := o
	n.Names = r != nil && r.Forced && r.names()
	t.save(o, n)
	t.changed(t.f)
}

// putRule: r is the server's rule now, and the core is told what that and the user's -routes make of it
func (t *tracker) putRule(r *rule) {
	t.f.Rule, t.f.Off = r, r != nil && !r.Forced && t.off
	t.tell()
}

// tell: the rule in force to the core. The server repeats its rule each time stream 1 comes back. One with sites goes to the core
// again, which looks their addresses up anew; any other would only break the connections that go past the tunnel.
func (t *tracker) tell() {
	r := t.f.inForce()
	if r == nil {
		r = &rule{}
	}
	if l := r.command(); r.names() || l != t.last {
		t.last = l
		t.send(l)
	}
}

// look: csq-socks set -routes acts on a run that goes on
func (t *tracker) look() {
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.f.Rule == nil || t.f.Rule.Forced {
		return
	}
	if t.off = routesOff(t.options, t.off); t.off != t.f.Off {
		t.putRule(t.f.Rule)
		t.changed(t.f)
	}
}

func (t *tracker) follow() {
	for range time.Tick(2 * time.Second) {
		t.look()
	}
}

// routesOff: the user's -routes off in the settings at path; ones that cannot be read say nothing new (was)
func routesOff(path string, was bool) bool {
	b, err := readFile(path)
	if errors.Is(err, os.ErrNotExist) {
		return false
	}
	var s settings
	var odd *json.UnmarshalTypeError // one value of the wrong kind: the others are read, as loadOpts does
	if err == nil {
		err = json.Unmarshal(b, &s)
	}
	if err != nil && !errors.As(err, &odd) {
		return was
	}
	return s.Routes == "off"
}

func (t *tracker) save(o, n owner) {
	a, _ := json.Marshal(o)
	if b, _ := json.Marshal(n); string(a) == string(b) {
		return
	}
	if err := saveOwner(t.path, n); err != nil {
		t.log("[csq-socks] owner.json: " + err.Error())
	}
}

// silent: stream 1 has been up for the whole wait, in one life of it
func (t *tracker) silent(life int) {
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.life != life {
		return
	}
	if !t.ruleSeen {
		t.ruleSeen = true
		t.setRule(nil)
	}
	if !t.setSeen {
		t.setSeen = true
		o := loadOwner(t.path, t.conn)
		t.save(o, o.free())
	}
}

// heardFacts: the facts of a run that has just connected. What the server says of itself comes right after the connection, its routes
// last; one with nothing to say is not waited for long.
func heardFacts(read func() facts) facts {
	f := read()
	for i := 0; i < 10 && !f.Heard; i++ {
		time.Sleep(200 * time.Millisecond)
		f = read()
	}
	if f.Heard && f.Rule == nil {
		time.Sleep(500 * time.Millisecond)
		f = read()
	}
	return f
}

func (t *tracker) facts() facts {
	t.mu.Lock()
	defer t.mu.Unlock()
	return t.f
}

// What the user reads

func wayName(way string) string {
	switch way {
	case wayServer:
		return "«С сервера»"
	case wayLinks:
		return "«По ссылкам»"
	}
	return "«Свой звонок»"
}

func provName(prov string) string {
	if prov == "dion" {
		return "Dion"
	}
	return "VK"
}

func streamsName(n int) string {
	if n == 0 {
		return "динамически"
	}
	return strconv.Itoa(n)
}

// ownerLines: what the owner decides, a line each, beside the user's own values; none when nothing
func ownerLines(s settings, o owner, f facts) []string {
	var out []string
	add := func(name, value, mine string) {
		l := "  " + name + " — " + value
		if mine != "" {
			l += " (ваша настройка: " + mine + ")"
		}
		out = append(out, l)
	}
	if o.Calls != "" {
		mine := ""
		if s.Calls != "" {
			mine = "-calls " + s.Calls
		}
		add("звонки", wayName(o.Calls), mine)
		if o.Stuck != "" && s.Calls != "" {
			out[len(out)-1] += ". С ним подключиться не удалось, поэтому действует ваша"
		}
	}
	if o.Prov != "" {
		add("провайдер звонков", provName(o.Prov), "")
		if way, _ := wayFor(conn{Line: "2.5"}, s, o); o.Prov == "dion" && way == wayOwn {
			out[len(out)-1] += ". Свой звонок csq-socks делает только в VK"
		}
	}
	if o.Streams != nil {
		add("потоки", streamsName(*o.Streams), strconv.Itoa(s.Streams))
	}
	if o.DNS {
		mine := ""
		if s.DNS != "default" {
			mine = s.DNS
		}
		add("DNS", "DNS сервера"+map[bool]string{true: ", если вы не настроили на роутере свой"}[router], mine)
	}
	if o.LAN != nil && !router { // a home's networks stay direct
		v := "напрямую"
		if !*o.LAN {
			v = "через туннель"
		}
		add("локальная сеть в режиме tun", v, "")
	}
	r := f.Rule
	if r != nil && r.Forced {
		add("маршруты", r.way(), "")
	}
	if len(out) > 0 {
		out = append([]string{"Задано сервером (изменить может только его владелец):"}, out...)
	}
	switch {
	case f.Off:
		out = append(out, "Маршруты сервера ("+r.count()+") отключены вашей настройкой -routes off. Включить: csq-socks set -routes server")
	case r != nil && !r.Forced:
		out = append(out, "Маршруты сервера: "+r.way()+". Отключить: csq-socks set -routes off")
	}
	if f.RuleBad {
		out = append(out, "Маршруты, заданные сервером, не прочитаны: сообщите об этом владельцу сервера.")
	}
	return out
}

// way: what the rule does, in the user's terms
func (r rule) way() string {
	if r.Only || r.IPOnly {
		return "через туннель идёт только то, что выбрал владелец сервера (" + r.count() + "), остальное — напрямую"
	}
	return "напрямую, мимо туннеля, идёт то, что выбрал владелец сервера (" + r.count() + ")"
}

func (r rule) count() string {
	var parts []string
	if r.Template {
		parts = append(parts, "список российских сайтов")
	}
	if n := len(r.Domains); n > 0 {
		parts = append(parts, fmt.Sprintf("сайтов: %d", n))
	}
	if n := len(r.IPs); n > 0 {
		parts = append(parts, fmt.Sprintf("адресов и сетей: %d", n))
	}
	return strings.Join(parts, ", ")
}

// reportLines: all of it, as status says it and up and tun do once connected; s: the user's settings with the defaults filled in;
// live: a run is on
func reportLines(s settings, o owner, f facts, live bool) []string {
	f.Off = f.Rule != nil && !f.Rule.Forced && s.Routes == "off" // also set after the run these facts are of
	out := ownerLines(s, o, f)
	if forLog && live && f.Heard && f.Rule == nil && !f.RuleBad {
		out = append(out, "Маршруты сервера: нет.") // or for a phone's apps alone
	}
	if live && !sameFixed(f.Ran, o) {
		out = append(out, "Настройки сервера изменились: новые начнут действовать со следующего подключения (csq-socks down, затем снова up или tun).")
	}
	if live && f.Rested != "" {
		out = append(out, plainDNSLine(f.Rested))
	} else if r := f.inForce(); live && r != nil && r.names() && encryptedDNS(f.DNS) {
		if r.Forced {
			out = append(out, "DNS: с вашим "+f.DNS+" csq-socks не видит имён сайтов, поэтому маршруты сервера для сайтов пока не действуют.\n"+
				"Со следующего подключения имена будут спрашиваться у DNS сервера, и маршруты начнут действовать.")
		} else {
			how := "csq-socks down и снова up или tun."
			if encryptedDNS(s.DNS) && !o.DNS { // else the next connection has the server's DNS as it is
				how = "csq-socks set -dns default, затем " + how
			}
			out = append(out, "DNS: с вашим "+f.DNS+" csq-socks узнаёт имя сайта, только когда он открывается, поэтому часть сайтов может пойти не по\n"+
				"маршрутам сервера, чаще всего в первый раз. Чтобы маршруты действовали сразу: "+how)
		}
	}
	if live && f.Full {
		out = append(out, "Связи нет: с вашим ключом работает столько устройств, сколько разрешил владелец сервера. csq-socks подключится сам, когда\n"+
			"одно из них отключится (его место освободится не позже чем через 10 минут).")
	}
	return out
}

// setLines: after csq-socks set — which of the settings just changed the owner decides, and which acts at once
func setLines(o owner, f facts, args []string) []string {
	var out []string
	say := func(what string) {
		out = append(out, what+" сейчас задаёт владелец сервера. Ваша настройка сохранена и начнёт действовать, когда он это отменит.")
	}
	for _, a := range args {
		k, _, _ := strings.Cut(strings.TrimLeft(a, "-"), "=")
		switch {
		case !strings.HasPrefix(a, "-"):
		case k == "calls" && o.Calls != "" && o.Stuck == "":
			say("Звонки (" + wayName(o.Calls) + ")")
		case k == "streams" && o.Streams != nil:
			say("Потоки (" + streamsName(*o.Streams) + ")")
		case k == "dns" && o.DNS:
			say("DNS (DNS сервера)")
		case k == "routes" && f.Rule != nil && f.Rule.Forced:
			say("Маршруты")
		case k == "routes":
			out = append(out, "Маршруты: действует сразу, переподключаться не нужно.")
		}
	}
	return out
}

// plainDNSLine: the user chose DoT or DoH on purpose, so a rest of it is always said
func plainDNSLine(mine string) string {
	return "DNS: ваш " + mine + " сейчас не используется. Владелец сервера задал маршруты для отдельных сайтов, а с зашифрованным DNS\n" +
		"csq-socks не видит имён сайтов и не может их соблюдать. Имена спрашиваются у DNS сервера, через туннель."
}

// needLine: the way cannot start and why; what the user can do
func needLine(p plan) string {
	why := "Для звонков «По ссылкам» нужны ссылки, а сервер их не прислал."
	if p.Need == stuckSignIn {
		why = "Для звонков " + wayName(p.Way) + " нужен вход в VK."
	}
	return why
}

// otherWayLine: the fixed way cannot start, so the user's own choice counts until the owner sends another set
func otherWayLine(o owner) string {
	var ways []string
	for _, w := range []struct{ way, arg string }{{wayServer, "server"}, {wayOwn, "own"}, {wayLinks, "links"}} {
		if w.way != o.Calls && (w.way != wayLinks || len(o.Hashes)+len(o.Teams)+len(o.Dion) > 0) {
			ways = append(ways, "csq-socks set -calls "+w.arg+" — "+wayName(w.way))
		}
	}
	return "Способ звонков " + wayName(o.Calls) + " задал владелец сервера, но подключиться с ним не получается. Можно выбрать другой:\n  " +
		strings.Join(ways, "\n  ")
}

// lanLine: said before tun starts, when the owner sends the local network into the tunnel
const lanLine = "Локальная сеть: владелец сервера задал, что она идёт через туннель. Пока включён tun, принтеры, папки и роутер в ней с этого\n" +
	"компьютера недоступны. Подключиться к нему из локальной сети (SSH, удалённый рабочий стол) по-прежнему можно."
