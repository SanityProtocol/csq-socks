package main

// csqtt link → connection JSON, and a pasted VK token → vk.json: the same files link.py writes on Linux.
// Two link forms (swg-panel turn-artifacts.js csqttArtifact, the 2.5 server's encrypt_csqtt_link):
//   2.0/2.1: csqtt://connect?v=2&host=&peer=&password=&hashes=a+b   ('+' joins hashes, a literal '+' is %2B) — the same
//            form from a 2.0 and a 2.1 server: parsed as "2.1", and the daemon finds a 2.0 server by its refusal
//   2.5/2.6: csqtt://<base64url(iv12 ‖ AES-256-GCM(payload) ‖ tag)>, key SHA-256("csqtt-chiper-key"), payload = the 2.1
//            query; a 2.6 server's adds calls=hashes|server, teams=, dion=, prov=, name= (csqtt rust-server make_client_link)

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"unicode"
)

const seed = "csqtt-chiper-key" // sic — the csqtt authors' spelling

// a link's VK hashes, VK Teams and Dion links are not kept: the client makes its own call (1.0.x's "hashes" field, still
// in an older conn.json, is ignored). Calls: "server" when a 2.6 server hands out its own VK calls («С сервера»).
type conn struct {
	Line     string `json:"line"`
	Host     string `json:"host"`
	Port     string `json:"port"`
	Password string `json:"password"`
	Calls    string `json:"calls,omitempty"`
}

// firstWay: how a run gets its VK calls, as the 2.6 app's — "server": the link's 2.6 server hands them out
// («С сервера»), no sign-in; "own": the 2.6 core's own call under «Авто», first as a VK Teams guest (no account), the
// saved VK sign-in only when VK refuses the guest; "account": a readable (2.0/2.1) link, the 2.1.9/2.0.0 core's own call
// on the VK account
func (c conn) firstWay() string {
	switch {
	case c.Line != "2.5":
		return "account"
	case c.Calls == "server":
		return "server"
	}
	return "own"
}

// lineName: what the link's form says — sealed: a 2.5 or a 2.6 server; readable: a 2.0 or a 2.1 server
func (c conn) lineName() string {
	if c.Line == "2.5" {
		return "2.5/2.6"
	}
	return "2.0/2.1"
}

// shown: the server version the client is started for (a readable link: 2.1, or 2.0 once a 2.0 server refused 2.1)
func (c conn) shown() string {
	if c.Line == "2.5" {
		return "2.5/2.6"
	}
	return c.Line
}

func unseal(blob string) (string, error) {
	raw, err := base64.RawURLEncoding.DecodeString(strings.TrimRight(blob, "="))
	if err != nil || len(raw) < 12+16 {
		return "", errors.New("Это не ссылка csqtt: её не удаётся расшифровать.")
	}
	key := sha256.Sum256([]byte(seed))
	block, _ := aes.NewCipher(key[:])
	gcm, _ := cipher.NewGCM(block)
	plain, err := gcm.Open(nil, raw[:12], raw[12:], nil)
	if err != nil {
		return "", errors.New("Это не ссылка csqtt: её не удаётся расшифровать.")
	}
	return string(plain), nil
}

func parseLink(link string) (conn, error) {
	link = strings.Map(func(r rune) rune {
		if unicode.IsSpace(r) {
			return -1
		}
		return r
	}, link)
	if !strings.HasPrefix(link, "csqtt://") {
		return conn{}, errors.New("Это не ссылка csqtt:// — такая ссылка начинается с csqtt://")
	}
	body, line := strings.TrimPrefix(link, "csqtt://"), "2.1"
	if strings.Contains(body, "@") && !strings.HasPrefix(body, "connect?") {
		return parseShortLink(body)
	}
	if !strings.HasPrefix(body, "connect?") {
		var err error
		if body, err = unseal(body); err != nil {
			return conn{}, err
		}
		line = "2.5"
	}
	if i := strings.Index(body, "?"); i >= 0 {
		body = body[i+1:]
	}
	q := map[string]string{}
	for _, kv := range strings.Split(body, "&") {
		k, v, _ := strings.Cut(kv, "=")
		q[k] = v
	}
	unq := func(s string) string {
		if u, err := url.PathUnescape(s); err == nil {
			return u
		}
		return s
	}
	c := conn{Line: line, Host: strings.Trim(unq(q["host"]), "[]"), Port: q["peer"], Password: unq(q["password"])}
	if line == "2.5" && q["calls"] == "server" {
		c.Calls = "server"
	}
	return c, c.check()
}

// check: what every link needs, whatever its form
func (c conn) check() error {
	if _, err := strconv.Atoi(c.Port); c.Host == "" || err != nil {
		return errors.New("В ссылке нет адреса или порта сервера.")
	}
	if c.Password == "" {
		return errors.New("В ссылке нет пароля.")
	}
	if !reachable(c.Host) {
		return fmt.Errorf("Адрес сервера в ссылке, %s, внутренний (сеть сервера или туннель): ретрансляторы VK до него "+
			"не дойдут. Возьмите ссылку в панели сервера, открытой по его внешнему адресу.", c.Host)
	}
	return nil
}

// parseShortLink: csqtt://PASSWORD@HOST:PORT — the short form the 2.0 and 2.1 apps read too (a sealed link has no @)
func parseShortLink(body string) (conn, error) {
	unq := func(s string) string {
		if u, err := url.PathUnescape(s); err == nil {
			return u
		}
		return s
	}
	at := strings.LastIndex(body, "@")
	pw, hp := body[:at], strings.TrimRight(body[at+1:], "/")
	var host, port string
	if strings.HasPrefix(hp, "[") {
		h, rest, _ := strings.Cut(hp[1:], "]")
		host, port = h, strings.TrimPrefix(rest, ":")
	} else if i := strings.LastIndex(hp, ":"); i >= 0 {
		host, port = hp[:i], hp[i+1:]
	}
	c := conn{Line: "2.1", Host: unq(host), Port: port, Password: unq(pw)}
	return c, c.check()
}

func reachable(host string) bool {
	if strings.EqualFold(host, "localhost") {
		return false
	}
	ip, err := netip.ParseAddr(host)
	if err != nil {
		return true // a name
	}
	return !(ip.IsLoopback() || ip.IsUnspecified() || ip.IsLinkLocalUnicast() || ip.IsPrivate())
}

// A VK token pasted by hand, as the csqtt app takes one (VkTokenParse): a vk1.a.… token, or the whole address the VK
// sign-in ends on (https://oauth.vk.ru/blank.html#access_token=…&expires_in=0&user_id=…). The client takes the token
// once at its start and never renews it, so a token that expires (expires_in > 0) is refused.
type vkToken struct {
	Token  string `json:"token"`
	UserID string `json:"user_id"`
}

var reToken = regexp.MustCompile(`^vk1\.a\.[A-Za-z0-9_.-]{20,}$`)

func parseToken(text string) (vkToken, error) {
	t := strings.Map(func(r rune) rune {
		if unicode.IsSpace(r) {
			return -1
		}
		return r
	}, text)
	if reToken.MatchString(t) {
		return vkToken{Token: t}, nil
	}
	// VK ID's first answer to a fresh sign-in (…blank.html#payload={"type":"silent_token",…}): the same address opened
	// again in that browser gives the access_token (the csqtt app repeats the sign-in for it the same way)
	if u, err := url.PathUnescape(t); (err == nil && strings.Contains(u, "silent_token") || strings.Contains(t, "silent_token")) &&
		!strings.Contains(t, "access_token=") {
		return vkToken{}, errors.New("VK выдал промежуточный адрес (silent_token), а нужен адрес с access_token. Откройте адрес из шага 1 ещё раз в том же браузере — во второй раз VK отдаст нужный.")
	}
	q := map[string]string{}
	if _, frag, ok := strings.Cut(t, "#"); ok {
		for _, kv := range strings.Split(frag, "&") {
			k, v, _ := strings.Cut(kv, "=")
			if u, err := url.PathUnescape(v); err == nil {
				v = u
			}
			q[k] = v
		}
	}
	if !reToken.MatchString(q["access_token"]) {
		return vkToken{}, errors.New("Это не адрес входа VK. Скопируйте весь адрес из адресной строки: он начинается с " +
			"https://oauth.vk.ru/blank.html#access_token=")
	}
	if n, err := strconv.ParseInt(q["expires_in"], 10, 64); err == nil && n > 0 {
		return vkToken{}, fmt.Errorf("У этого входа есть срок (expires_in=%d), а нужен бессрочный: войдите через адрес из "+
			"шага 1 — он даёт бессрочный, его адрес заканчивается на expires_in=0.", n)
	}
	id := strings.Map(func(r rune) rune {
		if r >= '0' && r <= '9' {
			return r
		}
		return -1
	}, q["user_id"])
	return vkToken{Token: q["access_token"], UserID: id}, nil
}

// bootLine: the first line the client reads on its stdin for its own VK call (--vk-hash-mode auto_js); an empty token
// under «Авто» when no sign-in is saved (the guest needs none)
func (v vkToken) bootLine() string {
	b, _ := json.Marshal(map[string]string{"token": v.Token})
	return "VK_JS_BOOTSTRAP:" + base64.StdEncoding.EncodeToString(b) + "\n"
}

func (v vkToken) account() string {
	if v.UserID == "" {
		return "без номера (вставлен только токен)"
	}
	return v.UserID
}
