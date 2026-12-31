package main

// csq-socks log: one file a person can send to whoever helps them. What the program knows is taken out by its value (the link, the VK
// sign-in, this device's ids, the call links, the names in the server's rules); everything else by its look, as it can also come from
// a line of the client's own, a server's answer or an older link. What is not known to be harmless goes: a masked word costs little.

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"net/url"
	"os"
	"os/user"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"
)

// forLog: status is read into the file: the owner's messages are counted there, not shown, and the log follows it whole
var forLog = os.Getenv("CSQ_SOCKS_LOG") != ""

const (
	logHint = "Если нужна помощь: csq-socks log соберёт файл, который можно отправить: ссылки, входа в VK и адресов в нём нет."
	logOut  = "ссылка и пароль, вход в VK и аккаунт, ссылки на звонки, адрес и имя сервера, внешний IP, адреса домашней сети, " +
		"имена сайтов, имя пользователя"

	logHead = 256 << 10 // of a long log its beginning and its end are taken
	logLast = 768 << 10
)

// cleaner: equal things get equal stand-ins, so that one of them can be followed through the file
type cleaner struct {
	known map[string]string // lower case → its stand-in
	words map[string]bool   // of those, the ones that count as whole words alone
	sites map[string]bool   // the names in the server's rules
	find  *regexp.Regexp    // the known, the longest first
	names map[string]string
	count map[string]int
}

func (c *cleaner) know(value, stand string, word bool) {
	value = strings.ToLower(strings.TrimSpace(value))
	if utf8.RuneCountInString(value) < 3 || c.known[value] != "" {
		return
	}
	c.known[value], c.words[value] = stand, word
	if e := strings.ToLower(url.QueryEscape(value)); e != value {
		c.known[e], c.words[e] = stand, word
	}
}

// stand: the stand-in of a value nothing here knows, one number for each
func (c *cleaner) stand(kind, value string) string {
	key := kind + "|" + strings.ToLower(value)
	if c.names[key] == "" {
		c.count[kind]++
		c.names[key] = fmt.Sprintf("[%s %d]", kind, c.count[kind])
	}
	return c.names[key]
}

// newCleaner: for the files in cfg. One that is there and cannot be read is an error: what it holds could not be taken out.
func newCleaner(cfg string, f facts) (*cleaner, error) {
	c := &cleaner{known: map[string]string{}, words: map[string]bool{}, sites: map[string]bool{}, names: map[string]string{}, count: map[string]int{}}
	read := func(name string) ([]byte, error) {
		b, err := readFile(filepath.Join(cfg, name))
		if err != nil && !errors.Is(err, os.ErrNotExist) {
			return nil, fmt.Errorf("Файл не сделан: не прочитать %s, а без него не убрать то, что в нём записано.", filepath.Join(cfg, name))
		}
		return bytes.TrimSpace(b), nil
	}
	var cn conn
	var tok vkToken
	var own owner
	for _, v := range []struct {
		name string
		to   any
	}{{"conn.json", &cn}, {"vk.json", &tok}, {"owner.json", &own}} {
		b, err := read(v.name)
		if err != nil {
			return nil, err
		}
		if len(b) > 0 && json.Unmarshal(b, v.to) != nil {
			return nil, fmt.Errorf("Файл не сделан: %s испорчен, и не узнать, что из него убрать.", filepath.Join(cfg, v.name))
		}
	}
	c.know(cn.Password, "[пароль]", utf8.RuneCountInString(cn.Password) < 6)
	c.know(tok.Token, "[вход в VK]", false)
	c.know(tok.UserID, "[аккаунт VK]", true)
	c.know(cn.Host, "[сервер]", true)
	for _, name := range []string{"device", "device-key"} {
		b, err := read(name)
		if err != nil {
			return nil, err
		}
		if id := string(b); id != "csq-socks" { // 1.0's, everyone's
			c.know(id, "[номер устройства]", true)
		}
	}
	for _, l := range [][]string{own.Hashes, own.Teams, own.Dion} {
		for _, link := range l {
			s := c.stand("ссылка на звонок", link)
			c.know(link, s, false)
			link, _, _ = strings.Cut(link, "?")
			if link = strings.TrimRight(link, "/"); strings.Contains(link, "/") {
				c.know(link[strings.LastIndex(link, "/")+1:], s, false)
			}
		}
	}
	if f.Rule != nil {
		for _, d := range f.Rule.Domains {
			c.sites[strings.ToLower(strings.TrimPrefix(d, "*."))] = true
		}
	}
	if home, err := os.UserHomeDir(); err == nil && len(home) > 5 && home != "/root" {
		c.know(home, "[домашняя папка]", false)
	}
	person := []string{os.Getenv("SUDO_USER"), os.Getenv("USER"), os.Getenv("USERNAME")}
	if u, err := user.Current(); err == nil {
		person = append(person, u.Username[strings.LastIndex(u.Username, "\\")+1:], u.Name)
	}
	for _, p := range person {
		if l := strings.ToLower(p); l != "root" && l != "csq-socks" && l != "openwrt" {
			c.know(p, "[пользователь]", true)
		}
	}
	if h, err := os.Hostname(); err == nil && !strings.EqualFold(h, "openwrt") && !strings.EqualFold(h, "localhost") {
		c.know(h, "[имя компьютера]", true)
	}
	var all []string
	for v := range c.known {
		all = append(all, v)
	}
	sort.Slice(all, func(i, j int) bool { return len(all[i]) > len(all[j]) || len(all[i]) == len(all[j]) && all[i] < all[j] })
	for i := range all {
		all[i] = regexp.QuoteMeta(all[i])
	}
	if len(all) > 0 {
		c.find = regexp.MustCompile("(?i)(?:" + strings.Join(all, "|") + ")")
	}
	return c, nil
}

const secretKey = `[\w-]*(?:password|passwd|token|secret|authorization|cookie|remixsid|session_?(?:key|data|id)?|joinlink|join_link|credential|username|ufrag|pwd|hash|device_?id|user_?id|owner_?id|peer_?id|uid)[\w-]*|пароль|токен|хеш`

var (
	reCsqtt    = regexp.MustCompile(`(?i)csqttr?:\S+`)
	reVKToken  = regexp.MustCompile(`vk[12]\.a\.[\w.-]+`)
	reURL      = regexp.MustCompile(`(?i)\b([a-z][a-z0-9+.-]*)://([^\s"'<>\\|]+)`)
	reEscaped  = regexp.MustCompile(`(?i)\b[a-z]+%3A%2F%2F[^\s"'<>\\|]+`)
	reCall     = regexp.MustCompile(`(?i)(/join/|/event/|/slug/)([^\s"'<>\\|/?)]+)`)
	rePercent  = regexp.MustCompile(`(?i)[a-z0-9_.-]*(?:%[0-9a-f]{2}[a-z0-9_.-]*){3,}`) // a name in another alphabet, as an address on the web has it
	reJSONList = regexp.MustCompile(`(?i)(\\*"(?:hashes|teams|dion|domains|ips)\\*"\s*:\s*)\[[^\]]*\]?`)
	reJSONText = regexp.MustCompile(`(\\*"([\w.-]+)\\*"\s*:\s*)\\*"((?:[^"\\]|\\[^"])*)(?:\\*"|$)`)
	reJSONNum  = regexp.MustCompile(`(?i)(\\*"(?:[\w-]*id)\\*"\s*:\s*)-?\d+`)
	reValue    = regexp.MustCompile(`(?i)(^|[^\p{L}\p{N}_])(` + secretKey + `)(\s*[=:]\s*)((?:bearer\s+)?[^\s,;&"'|()\[\]]+)`)
	reLists    = regexp.MustCompile(`((?:^|[|;])(?:domains|ips)=)[^;\s]+`)
	reIdent    = regexp.MustCompile(`(Identity - Name: )([^|]*[^|\s])`)
	reDevice   = regexp.MustCompile(`(?i)((?:id устройства|device id)\s*:\s*)([^\s|]+)`)
	reShort    = regexp.MustCompile(`((?:звонок|хеш): )([^\s()]+?)(\.\.\.|…|\))`)
	reDirect   = regexp.MustCompile(`(РОУТИНГ\].*домен: )(\S+)`)
	reBadName  = regexp.MustCompile(`(DNS-имя )"[^"]*"`)
	reMail     = regexp.MustCompile(`[\p{L}\p{N}_.+-]+@[\p{L}\p{N}_-]+(?:\.[\p{L}\p{N}_-]+)+`)
	reMAC      = regexp.MustCompile(`(?i)\b[0-9a-f]{2}(?:[:-][0-9a-f]{2}){5}\b`)
	reIPv6     = regexp.MustCompile(`(?i)[0-9a-f]*:[0-9a-f]*:[0-9a-f:.]*`)
	reIPv4     = regexp.MustCompile(`\d{1,3}(?:\.\d{1,3}){3}`)
	reName     = regexp.MustCompile(`(?:[\p{L}\p{N}_][\p{L}\p{N}_-]*\.)+(\p{L}[\p{L}\p{N}-]+)(:\d+)?`)
	reLong     = regexp.MustCompile(`[A-Za-z0-9_+=-]{12,}`)
	reNumber   = regexp.MustCompile(`\b\d{9,}\b`)
	rePerson   = regexp.MustCompile(`(?i)((?:/home|/users)/|\\+users\\+)([^/\\"'\r\n]+)`)
	reTime     = regexp.MustCompile(`^\d{1,2}:\d{1,2}:\d{1,2}:?(\.\d+)?$`)
	camel      = regexp.MustCompile(`[a-z][A-Z]`)
	reHex      = regexp.MustCompile(`^[0-9a-fA-F]+$`)
)

// the names a line may keep: the call providers' and public DNS servers', which everyone's client asks; and files of this program
var (
	publicHosts = []string{"vk.com", "vk.ru", "ok.ru", "okcdn.ru", "mail.ru", "dion.vc", "userapi.com", "vkuser.net", "mycdn.me", "github.com", "ifconfig.me", "icanhazip.com",
		"dns.google", "one.one.one.one", "cloudflare-dns.com", "dns.quad9.net", "dns.yandex.ru", "dns.yandex.net"}
	publicDNS = map[string]bool{"1.1.1.1": true, "1.0.0.1": true, "8.8.8.8": true, "8.8.4.4": true, "9.9.9.9": true, "149.112.112.112": true, "77.88.8.8": true, "77.88.8.1": true}
	fileEnds  = map[string]bool{"log": true, "json": true, "exe": true, "dll": true, "sock": true, "txt": true, "go": true, "conf": true, "pid": true, "service": true}
	jsonKeeps = map[string]bool{"error": true, "error_code": true, "error_msg": true, "error_type": true, "error_reason": true, "code": true, "message": true, "reason": true, "status": true, "type": true, "method": true}
	logKinds  = regexp.MustCompile("^(daemon|user|kern)\\.(debug|info|notice|warn|err|crit)$") // a router's journal
)

func publicHost(h string) bool {
	h = strings.ToLower(h)
	for _, p := range publicHosts {
		if h == p || strings.HasSuffix(h, "."+p) {
			return true
		}
	}
	return false
}

// each: re's matches in s, by their groups
func each(re *regexp.Regexp, s string, to func(m []string) string) string {
	at := re.FindAllStringSubmatchIndex(s, -1)
	if at == nil {
		return s
	}
	var b strings.Builder
	end := 0
	for _, p := range at {
		m := make([]string, len(p)/2)
		for i := range m {
			if p[2*i] >= 0 {
				m[i] = s[p[2*i]:p[2*i+1]]
			}
		}
		b.WriteString(s[end:p[0]])
		b.WriteString(to(m))
		end = p[1]
	}
	return b.String() + s[end:]
}

func wordRune(r rune) bool { return r != utf8.RuneError && (unicode.IsLetter(r) || unicode.IsDigit(r)) }

func (c *cleaner) knownOut(s string) string {
	if c.find == nil {
		return s
	}
	var b strings.Builder
	end := 0
	for _, p := range c.find.FindAllStringIndex(s, -1) {
		v := strings.ToLower(s[p[0]:p[1]])
		before, _ := utf8.DecodeLastRuneInString(s[:p[0]])
		after, _ := utf8.DecodeRuneInString(s[p[1]:])
		if c.words[v] && (wordRune(before) || wordRune(after)) {
			continue
		}
		b.WriteString(s[end:p[0]])
		b.WriteString(c.known[v])
		end = p[1]
	}
	return b.String() + s[end:]
}

func (c *cleaner) addr(s string) string {
	a, err := netip.ParseAddr(s)
	if a = a.Unmap(); err != nil || a.IsLoopback() || a.IsUnspecified() || a.IsMulticast() || publicDNS[a.String()] || strings.HasPrefix(s, "255.") {
		return s
	}
	if a.IsPrivate() || a.IsLinkLocalUnicast() {
		return c.stand("частный адрес", a.String())
	}
	return c.stand("адрес", a.String())
}

func (c *cleaner) addr6(s string) string {
	if reTime.MatchString(s) {
		return s
	}
	for _, t := range []string{s, strings.TrimRight(s, ":."), strings.TrimPrefix(s, ":"), strings.TrimRight(strings.TrimPrefix(s, ":"), ":.")} {
		if a, err := netip.ParseAddr(t); err == nil && a.Is6() {
			return strings.Replace(s, t, c.addr(t), 1)
		}
	}
	if strings.ContainsAny(s, "abcdefABCDEF0123456789") && strings.Count(s, ":") > 2 {
		return c.stand("адрес", s)
	}
	return s
}

func (c *cleaner) name(m []string) string {
	host := strings.TrimSuffix(m[0], m[2])
	low, dots := strings.ToLower(host), strings.Count(host, ".")
	switch end := strings.ToLower(m[1]); {
	case publicHost(host):
		return m[0]
	case c.sites[low]:
	case camel.MatchString(m[1]): // a method of VK's: vchat.getConversationParams
		return m[0]
	case logKinds.MatchString(low), fileEnds[end], dots == 1 && m[2] != "" && end == "rs": // a line of the client's source
		return m[0]
	}
	return c.stand("имя", low) + m[2]
}

// link: of an address on the web its host, the port and what kind it is
func (c *cleaner) link(m []string) string {
	scheme, rest := m[1]+"://", m[2]
	tail := ""
	if t := strings.TrimRight(rest, ".,;:)]}"); t != rest {
		rest, tail = t, rest[len(t):]
	}
	end := strings.IndexAny(rest, "/?#")
	if end < 0 {
		end = len(rest)
	}
	host, more := rest[:end], rest[end:]
	host = host[strings.LastIndex(host, "@")+1:]
	bare := host
	if i := strings.LastIndex(host, ":"); i >= 0 && !strings.HasSuffix(host, "]") {
		bare = host[:i]
	}
	if publicHost(bare) {
		if p, q, cut := strings.Cut(more, "?"); cut && q != "" {
			more = p + "?[скрыто]"
		}
		if strings.HasPrefix(strings.ToLower(scheme), "ws") && len(more) > 1 { // a room's own
			more = "/[скрыто]"
		}
		return scheme + host + more + tail
	}
	if strings.HasPrefix(more, "#") { // tls://IP#NAME
		return scheme + host + more + tail
	}
	if len(more) > 1 {
		more = "/[скрыто]"
	}
	return scheme + host + more + tail
}

// long: a word that is no word: letters and digits mixed in a long piece, or all of it hexadecimal
func (c *cleaner) long(s string) string {
	digit, letter := strings.ContainsAny(s, "0123456789"), strings.IndexFunc(s, unicode.IsLetter) >= 0
	odd := len(s) >= 32 && !strings.ContainsAny(s, "_-")
	for _, p := range strings.FieldsFunc(s, func(r rune) bool { return strings.ContainsRune("_-+=", r) }) {
		odd = odd || len(p) > 7 && strings.ContainsAny(p, "0123456789") && strings.IndexFunc(p, unicode.IsLetter) >= 0
	}
	if odd || digit && letter && reHex.MatchString(strings.ReplaceAll(s, "-", "")) {
		return c.stand("ключ", s)
	}
	return s
}

func (c *cleaner) line(s string) string {
	hide := func(m []string) string {
		if strings.HasPrefix(m[4], "[") {
			return m[0]
		}
		return m[1] + m[2] + m[3] + "[скрыто]"
	}
	s = c.knownOut(s)
	s = reCsqtt.ReplaceAllString(s, "[ссылка csqtt]")
	s = reVKToken.ReplaceAllString(s, "[вход в VK]")
	s = reLists.ReplaceAllString(s, "$1[скрыто]")
	s = reJSONList.ReplaceAllString(s, "$1[скрыто]")
	s = reEscaped.ReplaceAllString(s, "[ссылка]")
	s = each(reURL, s, c.link)
	s = each(reCall, s, func(m []string) string {
		if strings.HasPrefix(m[2], "[") {
			return m[0]
		}
		return m[1] + c.stand("ссылка на звонок", m[2])
	})
	s = each(reJSONText, s, func(m []string) string {
		if jsonKeeps[strings.ToLower(m[2])] || m[3] == "" {
			return m[0]
		}
		return m[1] + "[скрыто]"
	})
	s = reJSONNum.ReplaceAllString(s, "$1[скрыто]")
	s = reIdent.ReplaceAllString(s, "$1[скрыто]")
	s = each(reDevice, s, func(m []string) string {
		if m[2] == "нет" || strings.HasPrefix(m[2], "[") {
			return m[0]
		}
		return m[1] + c.stand("устройство", strings.TrimRight(m[2], "….,"))
	})
	s = each(reShort, s, func(m []string) string {
		if strings.HasPrefix(m[2], "[") {
			return m[0]
		}
		for v, s := range c.known { // the first letters of a call link
			if strings.HasPrefix(s, "[ссылка на звонок") && strings.HasPrefix(v, strings.ToLower(m[2])) {
				return m[1] + s + m[3]
			}
		}
		return m[1] + c.stand("звонок", m[2]) + m[3]
	})
	s = each(reValue, s, hide)
	s = each(reDirect, s, func(m []string) string { return m[1] + c.stand("имя", m[2]) })
	s = reBadName.ReplaceAllString(s, "$1[скрыто]")
	s = each(rePerson, s, func(m []string) string {
		if strings.HasPrefix(m[2], "[") {
			return m[0]
		}
		return m[1] + "[пользователь]"
	})
	s = each(rePercent, s, func(m []string) string { return c.stand("имя", m[0]) })
	s = each(reMail, s, func(m []string) string { return c.stand("почта", m[0]) })
	s = each(reMAC, s, func(m []string) string { return c.stand("MAC", m[0]) })
	s = each(reIPv6, s, func(m []string) string { return c.addr6(m[0]) })
	s = each(reIPv4, s, func(m []string) string { return c.addr(m[0]) })
	s = each(reName, s, c.name)
	s = each(reLong, s, func(m []string) string { return c.long(m[0]) })
	return each(reNumber, s, func(m []string) string { return c.stand("номер", m[0]) })
}

func (c *cleaner) text(s string) string {
	lines := strings.Split(strings.ReplaceAll(strings.ToValidUTF8(s, "?"), "\r\n", "\n"), "\n")
	for i, l := range lines {
		lines[i] = c.line(l)
	}
	return strings.Join(lines, "\n")
}

// wholeLog: a log's lines; of a long one its beginning and its end
func wholeLog(b []byte) string {
	if len(b) > logHead+logLast {
		head, last := b[:logHead], b[len(b)-logLast:]
		head = head[:bytes.LastIndexByte(head, '\n')+1]
		last = last[bytes.IndexByte(last, '\n')+1:]
		return string(head) + "… середина пропущена …\n" + string(last)
	}
	return string(b)
}

// lastLog: where the log of the start before this one is kept, beside the log at path
func lastLog(path string) string { return path + ".1" }

// saveReport writes the file and says where it is. system: a line each; logs: the last two of them are taken, the newest first; more:
// what else speaks of the tunnel, by its name.
func saveReport(ver, cfg string, f facts, system []string, status string, logs []string, more map[string]string, dirs []string) (string, error) {
	c, err := newCleaner(cfg, f)
	if err != nil {
		return "", err
	}
	type part struct {
		path string
		at   time.Time
	}
	var found []part
	for _, p := range logs {
		if i, err := os.Stat(p); err == nil && i.Size() > 0 {
			found = append(found, part{p, i.ModTime()})
		}
	}
	sort.SliceStable(found, func(i, j int) bool { return found[i].at.After(found[j].at) })
	var out strings.Builder
	now := time.Now()
	fmt.Fprintf(&out, "csq-socks %s, файл для разбора неполадки (csq-socks log), %s\n", ver, now.Format("02.01.2006 15:04:05 -07:00"))
	fmt.Fprintf(&out, "Убрано: %s. Вместо каждого — обозначение в скобках, у одинакового оно одно и то же.\n", logOut)
	section := func(title, text string) {
		fmt.Fprintf(&out, "\n===== %s =====\n%s\n", title, strings.TrimRight(c.text(text), "\n "))
	}
	fmt.Fprintf(&out, "\n===== Система =====\n%s\n", strings.Join(system, "\n")) // the system's own names: a version there reads like an address
	section("Состояние (csq-socks status)", status)
	for i, p := range found[:min(2, len(found))] {
		b, err := readFile(p.path)
		text := wholeLog(b)
		if err != nil {
			text = "не прочитан: " + err.Error()
		}
		section([]string{"Лог клиента, последний запуск", "Лог клиента, запуск перед ним"}[i]+", до "+p.at.Format("02.01 15:04:05"), text)
	}
	if len(found) == 0 {
		section("Лог клиента", "нет: csq-socks ещё не запускался")
	}
	var titles []string
	for t := range more {
		titles = append(titles, t)
	}
	sort.Strings(titles)
	for _, t := range titles {
		if strings.TrimSpace(more[t]) != "" {
			section(t, more[t])
		}
	}
	file, err := reportFile(now, dirs)
	if err != nil {
		return "", err
	}
	theirs(file)
	_, err = file.WriteString(out.String())
	if cerr := file.Close(); err == nil {
		err = cerr
	}
	if err != nil {
		os.Remove(file.Name())
		return "", err
	}
	fmt.Println("Файл готов: " + file.Name())
	fmt.Println("Его можно отправить тому, кто вам помогает. Сам csq-socks его никуда не отправляет.")
	fmt.Println("В нём версия, система, настройки, статус и лог двух последних запусков. Убрано: " + logOut + ".")
	return file.Name(), nil
}

// theirs: a file made with other rights than the user's (macOS under sudo) becomes the user's
var theirs = func(*os.File) {}

// reportFile: a new file in the first of dirs that takes one
func reportFile(now time.Time, dirs []string) (f *os.File, err error) {
	name := "csq-socks-log-" + now.Format("20060102-150405") + ".txt"
	for _, d := range dirs {
		if d == "" {
			continue
		}
		if d, err = filepath.Abs(d); err != nil {
			continue
		}
		if f, err = os.OpenFile(filepath.Join(d, name), os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600); err == nil {
			return f, nil
		}
	}
	return nil, err
}

// linuxName: the system and its kernel, on a computer and on a router
func linuxName() []string {
	name := "Linux"
	b, _ := os.ReadFile("/etc/os-release")
	for _, l := range strings.Split(string(b), "\n") {
		if v, ok := strings.CutPrefix(l, "PRETTY_NAME="); ok {
			name = strings.Trim(v, "\"'")
		}
	}
	k, _ := os.ReadFile("/proc/sys/kernel/osrelease")
	return []string{name, "Linux " + strings.TrimSpace(string(k))}
}
