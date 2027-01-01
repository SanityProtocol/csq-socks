// csq-socks for Windows and macOS: one csqtt client on this machine, exposed as a SOCKS5 proxy on 127.0.0.1:PORT (default 1089).
// How: the client runs in its UDP mode (no --tun-uds: one raw IP packet per datagram on a 127.0.0.1 port), and a
// userspace TCP/IP stack in this program is the other end of that port — so only what you point at the proxy uses the
// tunnel; the machine's own routing is untouched, and no admin rights or driver are needed.
// What differs between the systems is behind functions of the same names: sys_, paths_ and tun_ with the system's name. The Linux
// program is ../csq-socks and ../linux, which share the settings, the link and the owner's part.
//
//	csq-socks set          — paste a csqtt:// link (2.0/2.1 plain, or 2.5/2.6 sealed); saved to conn.json in the data
//	                         folder (setPaths: on Windows data\ next to this program)
//	csq-socks set -token   — paste your VK token, or the whole address the VK sign-in ended on (README: how to get it),
//	                         at the prompt or through a pipe — never as an argument, which shell history keeps; saved to
//	                         vk.json there. A link's VK hashes are not used: see the ways below.
//	csq-socks set -mtu N -dns X -port N -streams N -calls X
//	                       — settings, kept in settings.json beside it (a new link keeps them); with a link saved, no paste.
//	                         -dns: default (the server's DNS), an IP or IP,IP, tls://IP[:PORT][#NAME] (DoT),
//	                         https://URL (DoH). -calls: own | server | links. -X default, or -reset for all.
//	csq-socks up [PORT]    — connect; then use socks5h://127.0.0.1:PORT. With no link saved yet it asks for one first,
//	                         and for the VK sign-in when it needs one: a 2.0/2.1 link always; a 2.5/2.6 link only once
//	                         VK refuses the guest (the ways below).
//	csq-socks tun          — connect as a full tunnel instead (admin terminal): ALL traffic goes through csqtt, no
//	                         proxy to set; only the client's own traffic leaves directly (VK/TURN, «С сервера»'s request to
//	                         the server). If the tunnel dies,
//	                         traffic is blocked (kill switch) until csq-socks down. See tun.go.
//	csq-socks status       — client state, tunnel address, the VK account (its id, never the token), exit IP, log tail
//	csq-socks down         — disconnect (after tun: from an admin terminal, it lifts the kill switch). After that,
//	                         deleting the folder removes csq-socks.
//
// env (one run, over the settings): PORT (1089), N client streams (10), MTU (1500), DNS (as -dns), WAIT seconds to wait
//
//	for the tunnel (240; VK pauses 30–60 s on a flood), DEVID device id (the one in the file device, random per install): a
//	2.0/2.1 server binds the password to it, and its client shows it to VK as the call's device.
//
// 2.0/2.1 and 2.5/2.6 do not talk to each other: the link's form picks the client (client-2.6.1 for a sealed
// link — the csqtt 2.6.1 core, which sends the ICE checks a 2.6 server's «Защита от сканеров» needs and talks to 2.5.x
// servers too; for a readable one client-2.1.9, or client-2.0.0 once a 2.0 server refused it — next to this
// program). The ways a run gets its VK calls: conn.firstWay (link.go); «С сервера» that gets none goes on as the 2.6
// core's own call, as the 2.6 app's run does. The connection lives in a background csq-socks process ("csq-socks
// daemon"), which holds the client (holdClient): the client goes when it goes.
// What the server's owner decides (csqtt 2.6.1) goes over the user's settings: controls.go.
package main

import (
	"bufio"
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"sync/atomic"
	"time"
)

const version = "1.3.1"

var routed atomic.Bool // the core routes by the server's rule: some of what it brings comes past the tunnel (tun_linux.go)

type state struct {
	Pid    int      `json:"pid"`
	Port   int      `json:"port"`
	Mode   string   `json:"mode"`
	Phase  string   `json:"phase"` // connecting | up | failed
	Detail string   `json:"detail,omitempty"`
	TIP    string   `json:"tunnel_ip,omitempty"`
	DNS    []string `json:"dns,omitempty"`
	Phys   string   `json:"physical,omitempty"` // tun: the network the client's own traffic leaves by
	Way    string   `json:"way,omitempty"`      // how the run gets its VK calls: server | own | hashes | account (plan.Way)
	Owners bool     `json:"owners,omitempty"`   // that way is the owner's
	Nets   string   `json:"networks,omitempty"` // a router's: how the home stands towards the server's users
	Need   string   `json:"need,omitempty"`     // failed: "token" — the 2.6 core asked for a VK token (VK_TOKEN_NEEDED); "device" — the server has no place for this computer
}

// where the files are: dataDir (and exeDir, the clients') is the system's to choose (setPaths)
var (
	exeDir, dataDir          string
	cfgPath, optPath, vkPath string
	devPath, keyPath         string
	ownerPath, noticesPath   string
	factsPath                string
	run, logPath             string
	otherRun                 string // macOS: the way that did not run last keeps its log elsewhere
)

func placeFiles() {
	run = dataDir
	cfgPath = filepath.Join(dataDir, "conn.json")
	optPath = filepath.Join(dataDir, "settings.json")
	vkPath = filepath.Join(dataDir, "vk.json")
	devPath = filepath.Join(dataDir, "device")
	keyPath = filepath.Join(dataDir, "device-key")
	ownerPath = filepath.Join(dataDir, "owner.json")
	noticesPath = filepath.Join(dataDir, "messages.json")
	factsPath = filepath.Join(run, "facts.json")
	logPath = filepath.Join(run, "client.log")
}

func main() {
	setPaths()
	migrate()
	args := os.Args[1:]
	if len(args) == 0 {
		args = []string{""}
	}
	if done, err := ownCommand(args); done {
		if err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(1)
		}
		return
	}
	var err error
	switch args[0] {
	case "set":
		err = setLink(args[1:])
	case "up":
		if len(args) > 1 {
			os.Setenv("PORT", args[1])
		}
		if err = mayRun("socks"); err == nil {
			err = connect("socks")
		}
	case "tun":
		if err = mayRun("tun"); err == nil {
			err = connect("tun")
		}
	case "status":
		status()
	case "log":
		err = saveLog()
	case "down":
		if s, ok := readState(); (killSwitchOn() || ok && s.Mode == "tun") && !elevated() {
			err = errors.New(downNeedsAdmin)
			break
		}
		down()
		fmt.Println("Отключено.")
	case "daemon":
		err = daemon(args[1:])
	case "version":
		fmt.Println("csq-socks", version)
	case "help", "-help", "--help", "-h", "/?":
		fmt.Print("csq-socks " + version + "\n\n" + helpText)
	default:
		fmt.Println(commandsLine)
		fmt.Println(helpHint)
		os.Exit(2)
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}

func env(k, def string) string {
	if v := os.Getenv(k); v != "" {
		return v
	}
	return def
}

func envInt(k string, def int) int {
	if n, err := strconv.Atoi(os.Getenv(k)); err == nil && n > 0 {
		return n
	}
	return def
}

const (
	noToken  = "Нет входа в VK: csq-socks set -token."
	tokenArg = "После -token адрес не нужен: csq-socks сам попросит войти и покажет шаги, и адрес не останется в истории команд. " +
		"Запустите: csq-socks set -token"
	vkURL = "https://oauth.vk.ru/authorize?client_id=7793118&scope=1073737727&redirect_uri=https%3A%2F%2Foauth.vk.ru%2Fblank.html" +
		"&display=page&response_type=token&revoke=1&v=5.199"
)

// stdin: one reader for every question, so a pipe's next answer is not lost in a reader thrown away
var stdin = bufio.NewReaderSize(os.Stdin, 1<<16)

// errVKRefused: VK refused the saved sign-in (API 5, 18, or the 2.6 core's call for a fresh token); it is forgotten,
// and connect asks for a new one. errVKNeeded: VK did not let the guest in and no sign-in is saved.
var (
	errVKRefused = errors.New("VK не принял вход")
	errVKNeeded  = errors.New("нужен вход в VK")
)

// connect: up or tun, with what they need asked first — the link, and the VK sign-in for a readable (2.0/2.1) link,
// whose cores have no other way — and once more after a sign-in when VK refused the saved one or a run on a 2.5/2.6
// link needs its first (asked only at a console)
func connect(mode string) error {
	c, err := loadConn()
	if err != nil {
		if err := askLink(); err != nil {
			return err
		}
		fmt.Println()
		if c, err = loadConn(); err != nil {
			return err
		}
	}
	if _, err := loadToken(); err != nil && c.Line != "2.5" {
		if err := askVK(); err != nil {
			return err
		}
		fmt.Println()
	}
	err = up(mode)
	if !errors.Is(err, errVKRefused) && !errors.Is(err, errVKNeeded) {
		return err
	}
	if !console() {
		return fmt.Errorf("Войдите в VK: csq-socks set -token, и подключитесь снова.")
	}
	if killSwitchOn() { // the browser cannot reach VK through it
		return errors.New(signInBlocked)
	}
	dropTyped() // keys pressed while up waited do not answer it
	fmt.Println()
	fmt.Println("Войдите в VK.")
	if err := askVK(); err != nil {
		return err
	}
	fmt.Println()
	return up(mode)
}

// askLink: the link; a wrong paste is explained and asked again, an empty line gives up
func askLink() error {
	fmt.Println("Нужна ссылка csqtt:// на сервер — её выдаёт администратор сервера.")
	fmt.Println("Вставьте ссылку и нажмите Enter:")
	for {
		line := askLine(false)
		if strings.TrimSpace(line) == "" {
			return fmt.Errorf("Ссылка не вставлена — ничего не сохранено.")
		}
		c, err := parseLink(line)
		if err == nil && router && c.Line != "2.5" {
			err = errors.New("Это ссылка сервера csqtt 2.0 или 2.1. На роутере csq-socks работает с серверами 2.5 и новее: попросите владельца сервера обновить его и дать новую ссылку.")
		}
		if err != nil {
			fmt.Println(err)
			fmt.Println("Вставьте ссылку ещё раз (пустая строка — выйти):")
			continue
		}
		device()
		return saveLink(c)
	}
}

// saveLink: -networks on was said for one server: the link of another one takes it back, and before that link counts
func saveLink(c conn) error {
	was, _ := loadConn()
	o := loadOpts()
	other := o.Networks && was.Host != "" && !strings.EqualFold(was.Host, c.Host)
	if o.Networks = o.Networks && !other; other {
		if err := saveOpts(o); err != nil {
			return err
		}
		setNow()
	}
	if err := saveConn(c); err != nil {
		return err
	}
	fmt.Printf("Ссылка сохранена: сервер csqtt %s, %s:%s.\n", c.lineName(), c.Host, c.Port)
	if other {
		fmt.Printf("Домашние сети закрыты: вы открывали их серверу %s, а это другой. Открыть этому: csq-socks set -networks on\n", was.Host)
	}
	return nil
}

// askVK: the VK sign-in, with the steps on the screen; the paste is not echoed (it is a key to the account)
func askVK() error {
	fmt.Print(`Нужен вход в VK: csq-socks создаёт звонок VK на вашем аккаунте, и туннель идёт через этот звонок.
Лучше отдельный аккаунт: VK может принять такие звонки за автоматические действия и ограничить аккаунт.

  1. Откройте в браузере адрес:
     ` + vkURL + `
  2. Войдите в VK и разрешите доступ.
  3. Откроется страница с просьбой не копировать адрес для сторонних сайтов. Скопируйте весь адрес из адресной
     строки: он начинается с https://oauth.vk.ru/blank.html#access_token=
     Это ключ к аккаунту — никому его не давайте. csq-socks хранит его только здесь и отправляет только в VK.
     Если в адресе вместо access_token стоит silent_token — откройте адрес из шага 1 ещё раз в том же браузере.

Вставьте адрес и нажмите Enter (на экране он не появится):
`)
	for {
		text := askLine(true)
		if strings.TrimSpace(text) == "" {
			return fmt.Errorf("Ничего не вставлено — вход не сохранён.")
		}
		tok, err := parseToken(text)
		if err != nil {
			fmt.Println(err)
			fmt.Println("Вставьте адрес ещё раз (пустая строка — выйти):")
			continue
		}
		if err := ensureData(); err != nil {
			return err
		}
		b, _ := json.Marshal(tok)
		if err := replaceFile(vkPath, append(b, '\n')); err != nil {
			return err
		}
		fmt.Printf("Вход в VK сохранён: аккаунт %s.\n", tok.account())
		return nil
	}
}

func saveOpts(o settings) error {
	if err := ensureData(); err != nil {
		return err
	}
	b, _ := json.Marshal(o)
	return replaceFile(optPath, append(b, '\n'))
}

func setLink(flags []string) error {
	var optArgs []string
	tokSet := false
	for i := 0; i < len(flags); i++ {
		k, _, eq := strings.Cut(strings.TrimLeft(flags[i], "-"), "=")
		switch k {
		case "hash":
			return fmt.Errorf("-hash больше нет: csq-socks сам создаёт звонок VK на вашем аккаунте, хеши не нужны.")
		case "token":
			if eq || i+1 < len(flags) && !strings.HasPrefix(flags[i+1], "-") {
				return fmt.Errorf("%s", tokenArg)
			}
			tokSet = true
			continue
		}
		optArgs = append(optArgs, flags[i])
	}
	// all checked before anything is written
	o, err := applyOpts(loadOpts(), optArgs)
	if err != nil {
		return err
	}
	if len(optArgs) > 0 {
		if err := ensureData(); err != nil {
			return err
		}
		if err := saveOpts(o); err != nil {
			return err
		}
		fmt.Println("Настройки: " + o.String())
		setNow()
		if c, err := loadConn(); err == nil {
			for _, l := range setLines(ownerNow(c), readFacts(), optArgs) {
				fmt.Println(l)
			}
		}
	}
	if tokSet {
		return askVK()
	}
	if _, err := loadConn(); err == nil && len(optArgs) > 0 {
		return nil
	}
	if err := askLink(); err != nil {
		return err
	}
	if c, err := loadConn(); err == nil && c.Line != "2.5" {
		if _, err := loadToken(); err != nil {
			fmt.Println("Войти в VK csq-socks попросит при первом up или tun.")
		}
	}
	return nil
}

// askLine: one line typed or pasted, a last one without its newline too; hidden: not shown on the screen (a token is a key to the
// whole VK account). From a pipe, as it is.
func askLine(hidden bool) string {
	if back := typing(hidden); back != nil {
		defer func() {
			back()
			if hidden {
				fmt.Println()
			}
		}()
	}
	s, _ := stdin.ReadString('\n')
	var b []rune // a terminal that does not edit the line itself (macOS: typing) leaves a Backspace and a Ctrl-U in it
	for _, r := range s {
		switch {
		case r == 0x15: // Ctrl-U: the line anew
			b = nil
		case r != 0x7f:
			b = append(b, r)
		case len(b) > 0:
			b = b[:len(b)-1]
		}
	}
	return string(b)
}

// device: this install's device id, random, made once (1.0.x passed "csq-socks" for everyone, and a 2.0/2.1 server
// lets only one password hold an id). Its own file, not settings.json, which -reset clears.
func device() string {
	if b, err := readFile(devPath); err == nil {
		// only id characters: a file the hint had a user write (PowerShell's echo: UTF-16, a BOM, CRLF) still works
		id := strings.Map(func(r rune) rune {
			if r < 128 && (r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' || r == '.' || r == '_' || r == '-') {
				return r
			}
			return -1
		}, string(b))
		if id != "" {
			return id
		}
	}
	r := make([]byte, 8)
	rand.Read(r)
	id := hex.EncodeToString(r)
	if ensureData() == nil {
		replaceFile(devPath, []byte(id+"\n"))
	}
	return id
}

// deviceKey: what a 2.6.1 core makes this install's id for a 2.5/2.6 server from (with the password, so two servers never see the
// same id); made once and kept, never sent. Its own file: `device` is the id 2.0/2.1 servers already hold.
func deviceKey() (string, error) {
	if b, err := readFile(keyPath); err == nil && len(strings.TrimSpace(string(b))) == 32 {
		return strings.TrimSpace(string(b)), nil
	}
	r := make([]byte, 16)
	rand.Read(r)
	key := hex.EncodeToString(r)
	if err := ensureData(); err != nil {
		return "", err
	}
	return key, replaceFile(keyPath, []byte(key+"\n"))
}

// planRun: how the next run connects, the owner's settings over the user's
func planRun(c conn, tok vkToken) (plan, settings, owner) {
	s, o := loadOpts().eff(), loadOwnerFor(ownerPath, c, tok.Token != "")
	n, _ := strconv.Atoi(os.Getenv("N"))
	return makePlan(c, s, o, n, os.Getenv("DNS"), tok.Token != "", ""), s, o
}

// ownerNow: the owner's settings as the next run takes them (planRun)
func ownerNow(c conn) owner {
	tok, _ := loadToken()
	return loadOwnerFor(ownerPath, c, tok.Token != "")
}

func readFacts() (f facts) {
	if b, err := readFile(factsPath); err == nil {
		json.Unmarshal(b, &f)
	}
	return f
}

// cannotStart: the owner's way lacks what it starts with (why): the user's own choice acts from here, until the owner sends
// another set; with none made, it is offered
func cannotStart(c conn, why string) {
	o := loadOwner(ownerPath, c)
	o.Stuck = why
	if err := saveOwner(ownerPath, o); err != nil {
		fmt.Println(err)
	}
	if loadOpts().Calls == "" {
		fmt.Println(otherWayLine(o))
	}
}

// sayOwner: what the server's owner decides and writes, once connected
func sayOwner(c conn) {
	if c.Line != "2.5" {
		return
	}
	f := heardFacts(readFacts)
	for _, l := range append(reportLines(loadOpts().eff(), ownerNow(c), f, true), showNotices(noticesPath, c, false, time.Now())...) {
		fmt.Println(l)
	}
}

func loadToken() (vkToken, error) {
	var v vkToken
	b, err := readFile(vkPath)
	if err != nil || len(b) == 0 {
		return v, fmt.Errorf("%s", noToken)
	}
	if err := json.Unmarshal(b, &v); err != nil || v.Token == "" {
		return v, fmt.Errorf("%s", noToken)
	}
	return v, nil
}

func saveConn(c conn) error {
	if err := ensureData(); err != nil {
		return err
	}
	b, _ := json.Marshal(c)
	return replaceFile(cfgPath, append(b, '\n'))
}

func loadConn() (conn, error) {
	var c conn
	b, err := readFile(cfgPath)
	if err != nil || len(b) == 0 {
		return c, fmt.Errorf("Нет ссылки на сервер: csq-socks set.")
	}
	return c, json.Unmarshal(b, &c)
}

func readState() (state, bool) { return stateIn(run) }

func stateIn(dir string) (state, bool) {
	var s state
	b, err := readFile(filepath.Join(dir, "state.json"))
	if err != nil || json.Unmarshal(b, &s) != nil {
		return s, false
	}
	return s, true
}

// writeState: one temporary name, not replaceFile's: down can end this process in the middle of it, and nothing may pile up
func writeState(s state) {
	b, _ := json.Marshal(s)
	tmp := filepath.Join(run, "state.json.tmp")
	if os.WriteFile(tmp, b, 0o644) != nil {
		return
	}
	// the rename fails while a reader (up polls every 250 ms, status) holds state.json open: os.ReadFile opens it without
	// FILE_SHARE_DELETE — try again shortly rather than lose the write
	for i := 0; i < 50; i++ {
		if os.Rename(tmp, filepath.Join(run, "state.json")) == nil {
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
}

func up(mode string) error {
	c, err := loadConn()
	if err != nil {
		return err
	}
	tok, err := loadToken() // a 2.5/2.6 link runs with none: the guest needs none
	if err != nil && c.Line != "2.5" {
		return err
	}
	if s, ok := readState(); ok && alive(s.Pid) {
		if router && s.Phase != "up" {
			return errors.New("csq-socks уже включён, но туннеля сейчас нет: он подключится сам. Попробовать сразу: /etc/init.d/csq-socks restart")
		}
		return fmt.Errorf("Уже подключено (%s): сначала csq-socks down.", map[bool]string{true: "up", false: s.Mode}[router && s.Mode != "tun"])
	}
	pl, _, _ := planRun(c, tok)
	if pl.Need != "" {
		fmt.Println(needLine(pl))
		why := pl.Need
		if pl.OwnersWay {
			cannotStart(c, why)
			pl, _, _ = planRun(c, tok)
		}
		switch pl.Need {
		case stuckSignIn:
			return errVKNeeded
		case stuckLinks:
			return fmt.Errorf("Не подключено.")
		}
	}
	port := envInt("PORT", loadOpts().eff().Port)
	if _, err := checkDNS(env("DNS", loadOpts().eff().DNS)); err != nil {
		return err
	}
	// an earlier tun's kill switch, still blocking: tun takes it over (it stays on while tun connects again), and a
	// tun that fails leaves it on; up cannot run under it
	ks := killSwitchOn()
	if ks && mode != "tun" {
		return errors.New(upBlocked)
	}
	if mode != "tun" && !router {
		if l, err := net.Listen("tcp", fmt.Sprintf("127.0.0.1:%d", port)); err != nil {
			next := port + 1
			if next > 65535 {
				next = 1095
			}
			return fmt.Errorf("Порт %d занят: укажите другой, например csq-socks up %d.", port, next)
		} else {
			l.Close()
		}
	}
	if !router || !ks { // a router's home that is shut keeps its mode, and nothing runs
		stopDaemon()
	}
	if err := ensureData(); err != nil {
		return err
	}
	keepLog()
	os.WriteFile(logPath, []byte(startLine(mode)), 0o600)
	given(logPath)
	removeFile(factsPath)
	if mode == "tun" && !pl.LAN && !router { // on a router the home's own networks stay reachable
		fmt.Println(lanLine)
	}
	startNote(mode)
	self, _ := os.Executable()
	pid, err := startDetached(self, "daemon", mode, strconv.Itoa(port))
	if err != nil {
		return err
	}
	peer := net.JoinHostPort(c.Host, c.Port)
	sayWay(peer, c, pl.Way, tok)
	switchNote := func() { // the daemon found the other readable version, or «С сервера» got no calls
		if n, err := loadConn(); err == nil && n.Line != c.Line {
			fmt.Printf("Это сервер csqtt %s: запущен его клиент (для этой ссылки запомнено).\n", n.Line)
		}
		// what the daemon did, not what the log says: a password the server refused is no fallback
		if s, ok := readState(); ok && s.Pid == pid && pl.Way == wayServer && s.Way == wayOwn {
			why := "сервер их не дал"
			if b, err := readFile(logPath); err == nil {
				if m := reServerGone.FindStringSubmatch(string(b)); m != nil {
					why = strings.TrimSpace(m[1])
				}
			}
			fmt.Printf("Звонки с сервера: %s. Этот раз — через свой звонок.\n", why)
			sayWay(peer, c, "own", tok)
		}
	}
	wait := envInt("WAIT", 240)
	for i := 0; i < wait*4; i++ {
		time.Sleep(250 * time.Millisecond)
		s, ok := readState()
		if ok && s.Pid == pid && s.Phase == "up" && router {
			switchNote()
			connectedLines(mode, s)
			sayOwner(c)
			sayExit("Внешний IP туннеля", exitIPDirect)
			return nil
		}
		if ok && s.Pid == pid && s.Phase == "up" && mode == "tun" {
			switchNote()
			fmt.Printf("Подключено, весь трафик идёт через туннель: %s %s, DNS %s; сеть %s.\n", adapter, s.TIP, strings.Join(s.DNS, ","), s.Phys)
			sayOwner(c)
			sayExit("Внешний IP", exitIPDirect)
			return nil
		}
		if ok && s.Pid == pid && s.Phase == "up" {
			switchNote()
			fmt.Printf("Подключено: туннель %s, DNS %s. Прокси SOCKS5 — 127.0.0.1:%d (указывайте socks5h, чтобы и имена шли через туннель).\n",
				s.TIP, strings.Join(s.DNS, ","), s.Port)
			sayOwner(c)
			return nil
		}
		if (ok && s.Pid == pid && s.Phase == "failed") || !alive(pid) {
			switchNote()
			// no place for this computer: another try, or another way, gets the same
			if ok && s.Pid == pid && s.Need == "device" {
				fmt.Println("Не подключено.")
				fmt.Println(readFacts().stopText())
				giveUp(mode, ks)
				os.Exit(1)
			}
			// the 2.6 core asked for a VK token: with a sign-in saved, VK refused it; with none, VK did not let the guest in
			if ok && s.Pid == pid && s.Need == "token" {
				giveUp(mode, ks)
				if tok.Token != "" {
					fmt.Println("VK не принял вход: из аккаунта вышли на всех устройствах, сменили пароль или убрали доступ.")
					return notConnected(true)
				}
				why := ""
				if b, err := readFile(logPath); err == nil {
					if m := reGuestWhy.FindStringSubmatch(string(b)); m != nil {
						why = " (" + strings.TrimSpace(m[1]) + ")"
					}
				}
				fmt.Printf("Без входа (гостем VK Teams) звонок не получился%s: нужен вход в VK.\n", why)
				if s.Owners {
					cannotStart(c, stuckSignIn)
				}
				return errVKNeeded
			}
			fmt.Println(sentence(firstNonEmpty(s.Detail, "Соединение прервалось")) + " Последние строки лога клиента:")
			logTail(20)
			refused := printVKHint()
			giveUp(mode, ks)
			sayLogHint(refused)
			return notConnected(refused)
		}
	}
	switchNote()
	fmt.Printf("Туннель не поднялся за %d с. Последние строки лога клиента:\n", wait)
	logTail(20)
	refused := printVKHint()
	if b, err := readFile(logPath); err == nil && noReply(string(b)) {
		fmt.Println("Сервер ни разу не ответил. Нечитаемая ссылка (csqtt 2.5/2.6) работает только с сервером 2.5 или 2.6, читаемая\n" +
			"(2.0/2.1) — только с 2.0 или 2.1. Если версия сервера другая, возьмите его новую ссылку: csq-socks set.")
	}
	giveUp(mode, ks)
	sayLogHint(refused)
	return notConnected(refused)
}

// sayLogHint: a sign-in VK refused is asked for anew at once, and needs no help
func sayLogHint(refused bool) {
	if !refused {
		fmt.Println(logHint)
	}
}

// sayWay: how this run gets its calls, said at the start and again at «С сервера»'s fallback
func sayWay(peer string, c conn, way string, tok vkToken) {
	switch way {
	case "server":
		fmt.Printf("Подключение к %s (csqtt %s) через звонки VK сервера («С сервера»): входить в VK не нужно.\n", peer, c.shown())
	case wayLinks:
		fmt.Printf("Подключение к %s (csqtt %s) через звонки по ссылкам, которые дал сервер.\n", peer, c.shown())
	case "own":
		if tok.Token != "" {
			fmt.Printf("Подключение к %s (csqtt %s) через свой звонок: гостем VK Teams, без входа, а если VK не пустит гостя — на аккаунте VK %s.\n",
				peer, c.shown(), tok.account())
		} else {
			fmt.Printf("Подключение к %s (csqtt %s) через свой звонок: гостем VK Teams, без входа.\n", peer, c.shown())
		}
	default:
		fmt.Printf("Подключение к %s (csqtt %s) через звонок VK на аккаунте %s.\n", peer, c.shown(), tok.account())
	}
}

// reGuestWhy: why the 2.6 core's own call got no guest in — VK refused it, or did not answer from this network
var reGuestWhy = regexp.MustCompile(`Гость не получен: ([^.(\r\n]*)`)

// reIdentity: who entered the 2.6 core's own call, the last line wins (status)
var reIdentity = regexp.MustCompile(`\[VK TEAMS\] Вход: гость|\[VK\] Вход: аккаунт VK`)

// reServerGone: «С сервера» got no calls — the 2.6 core stops with «[ФАТАЛ] [С СЕРВЕРА] <why>»
var reServerGone = regexp.MustCompile(`\[ФАТАЛ\] \[С СЕРВЕРА\] ([^\r\n]*)`)

// noReply: the server never answered — every session's handshake "входящих 0" (2.1.9, 2.0.0), or "сервер не ответил за"
// (2.6.0, after 4 s of silence): most often a sealed (2.5/2.6) link to a 2.0/2.1 server or the reverse
var reIncoming = regexp.MustCompile(`входящих [1-9]|рукопожатие завершено`)

func noReply(log string) bool {
	return (strings.Contains(log, "входящих 0") || strings.Contains(log, "сервер не ответил за")) && !reIncoming.MatchString(log)
}

// vkHint: the client stopped on VK's answer to the account — its last line is "[ФАТАЛ] … API <code>: …"
var (
	reFatalAPI     = regexp.MustCompile(`\[ФАТАЛ\] .*API ([0-9]+):`)
	reFatalCaptcha = regexp.MustCompile(`\[ФАТАЛ\] .*VK просит капчу`)
)

func vkHint(log string) string {
	m := reFatalAPI.FindAllStringSubmatch(log, -1)
	if m == nil {
		if reFatalCaptcha.MatchString(log) { // 2.6.0's words for what 2.5.3 called API 14
			return vkHint("[ФАТАЛ] API 14:")
		}
		return ""
	}
	switch m[len(m)-1][1] {
	case "5":
		return "VK не принял вход: из аккаунта вышли на всех устройствах, сменили пароль или убрали доступ."
	case "18":
		return "VK пишет, что этот аккаунт удалён или заблокирован: войдите другим."
	case "14":
		return "VK просит у аккаунта капчу, а показать её csq-socks не может. Подождите несколько минут и подключитесь\n" +
			"снова. Если VK продолжит просить, войдите этим аккаунтом на vk.com в браузере или войдите в csq-socks\n" +
			"другим аккаунтом: csq-socks set -token."
	case "17":
		return "VK просит подтвердить аккаунт: войдите им на vk.com в браузере, сделайте, что он просит, и подключитесь снова."
	}
	return ""
}

// tryLine: where a router's run begins in the log: it tries by itself, and an earlier answer of VK may no longer hold
const tryLine = "--- csq-socks: новая попытка ---"

// printVKHint: what the log says to do; true when VK refused the saved sign-in (API 5, or 18: deleted or banned)
func printVKHint() bool {
	b, err := readFile(logPath)
	if err != nil {
		return false
	}
	if i := bytes.LastIndex(b, []byte(tryLine)); i >= 0 {
		b = b[i:]
	}
	if h := vkHint(string(b)); h != "" {
		fmt.Println(h)
	}
	devHint(string(b))
	m := reFatalAPI.FindAllStringSubmatch(string(b), -1)
	return m != nil && (m[len(m)-1][1] == "5" || m[len(m)-1][1] == "18")
}

// notConnected: after a failed up — a sign-in VK refused is forgotten, so connect asks for a new one
func notConnected(refused bool) error {
	if refused {
		removeFile(vkPath)
		return errVKRefused
	}
	return fmt.Errorf("Не подключено.")
}

// devHint: a 2.0/2.1 server holds this link for another device id — a server run by swg-panel moves it to the new
// device itself, others refuse (stock csqtt binds a password to the first device id it sees)
func devHint(log string) {
	if strings.Contains(log, "пароль привязан к другому устройству") && !strings.Contains(log, "Tunnel IP:") {
		fmt.Printf("Сервер закрепил эту ссылку за другим устройством (номер устройства csq-socks — в файле %s).\n"+
			"Если ссылкой пользовался csq-socks 1.0, его номер был csq-socks: впишите csq-socks в этот файл и подключитесь снова.\n"+
			"Иначе попросите у сервера новую ссылку или отвязку.\n", devPath)
	}
}

// giveUp: a tun that did not connect leaves the kill switch as it found it — on if an earlier tun left it on
func giveUp(mode string, ks bool) {
	if ks && stopShut() {
		return
	}
	stopDaemon()
	if mode == "tun" && !ks {
		liftKillSwitch()
	}
}

// sentence: s ending as a sentence — a full stop only when it has no end mark of its own
func sentence(s string) string {
	if strings.HasSuffix(s, ".") || strings.HasSuffix(s, "?") || strings.HasSuffix(s, "!") {
		return s
	}
	return s + "."
}

// phaseRU: the daemon's phase, as status shows it
func phaseRU(p string) string {
	switch p {
	case "up":
		return "работает"
	case "connecting":
		return "подключается"
	case "reconnecting":
		return "переподключается"
	case "failed":
		return "ошибка"
	}
	return p
}

func status() {
	s, ok := readState()
	if router {
		statusHead(s, ok && alive(s.Pid))
	} else if ok && s.Mode == "tun" && alive(s.Pid) {
		if s.Phase == "blocked" {
			fmt.Println("Клиент: не запущен — " + s.Detail)
		} else {
			if s.TIP == "" {
				fmt.Println("Клиент: " + phaseRU(s.Phase))
			} else {
				fmt.Printf("Клиент: %s, туннель %s\n", phaseRU(s.Phase), s.TIP)
			}
		}
		fmt.Printf("Режим: весь трафик через туннель (%s), блокировка включена; сеть %s\n", adapter, s.Phys)
		fmt.Println("Настройки: " + loadOpts().String())
		if s.Phase == "up" {
			sayExit("Внешний IP", exitIPDirect)
		}
	} else if killSwitchOn() {
		fmt.Println("Клиент: не запущен")
		fmt.Println(nowBlocked)
	} else if !ok || !alive(s.Pid) {
		fmt.Println("Клиент: не запущен")
		fmt.Println("Прокси: не запущен")
	} else if s.Phase != "up" {
		fmt.Println("Клиент: " + phaseRU(s.Phase))
	} else {
		fmt.Printf("Клиент: работает, туннель %s\n", s.TIP)
		fmt.Printf("Прокси: 127.0.0.1:%d\n", s.Port)
	}
	if router || !(ok && s.Mode == "tun" && alive(s.Pid)) {
		fmt.Println("Настройки: " + loadOpts().String())
	}
	if ok && alive(s.Pid) {
		log, _ := readFile(logPath)
		switch s.Way {
		case "server":
			fmt.Println("Звонки VK: с сервера")
		case wayLinks:
			fmt.Println("Звонки: по ссылкам сервера")
		case "own":
			if m := reIdentity.FindAllString(string(log), -1); m != nil && strings.HasSuffix(m[len(m)-1], "гость") {
				fmt.Println("Звонок: свой, гостем VK Teams (без входа)")
			} else if m != nil {
				v, _ := loadToken()
				fmt.Println("Звонок: свой, на аккаунте VK " + v.account())
			}
		}
	}
	if v, err := loadToken(); err == nil {
		fmt.Println("VK: аккаунт " + v.account())
	} else if c, err := loadConn(); err == nil && c.Line == "2.5" {
		fmt.Println("VK: входа нет — с этой ссылкой он нужен, только если VK не пустит гостя")
	} else {
		fmt.Println("VK: входа нет — csq-socks up попросит войти")
	}
	if c, err := loadConn(); err == nil && c.Line == "2.5" {
		f := readFacts()
		live := ok && alive(s.Pid) && s.Phase != "failed"
		if f.Stop != "" {
			fmt.Println(f.stopText())
		}
		for _, l := range append(reportLines(loadOpts().eff(), ownerNow(c), f, live && f.Stop == ""), showNotices(noticesPath, c, true, time.Now())...) {
			fmt.Println(l)
		}
	}
	if ok && s.Mode != "tun" && alive(s.Pid) && s.Phase == "up" && !router {
		sayExit("Внешний IP через прокси", func() string { return exitIP(s.Port) })
	}
	fmt.Println("Файлы: " + dataDir)
	if _, err := os.Stat(logPath); err == nil {
		if !forLog {
			fmt.Println("Последние строки лога клиента:")
			logTail(5)
		}
		if !ok || !alive(s.Pid) || s.Phase == "blocked" || s.Phase == "failed" || router && s.Phase != "up" {
			printVKHint()
		}
	}
}

// startLine: a log's first line: the client's own say no time and no way
func startLine(mode string) string {
	if mode != "tun" {
		mode = "up"
	}
	return fmt.Sprintf("--- csq-socks %s, %s, %s ---\n", version, mode, time.Now().Format("02.01.2006 15:04:05 -07:00"))
}

// keepLog: every start has a log of its own; the one before it stays, for csq-socks log
func keepLog() {
	cutLog()
	if i, err := os.Stat(logPath); err == nil && i.Size() > 0 {
		os.Rename(logPath, lastLog(logPath))
	}
}

// saveLog: csq-socks log (report.go)
func saveLog() error {
	fmt.Println("Собираю файл, это до 20 секунд…")
	forLog = true
	logs := []string{logPath, lastLog(logPath)}
	if otherRun != "" {
		p := filepath.Join(otherRun, "client.log")
		logs = append(logs, p, lastLog(p))
	}
	name, err := saveReport(version, dataDir, readFacts(), systemLines(), printed(status), logs, reportMore(), reportDirs())
	if err == nil {
		reportSaid(name)
	}
	return err
}

// printed: what do prints
func printed(do func()) string {
	r, w, err := os.Pipe()
	if err != nil {
		return err.Error()
	}
	screen := os.Stdout
	os.Stdout = w
	all := make(chan string)
	go func() {
		b, _ := io.ReadAll(r)
		all <- string(b)
	}()
	do()
	os.Stdout = screen
	w.Close()
	return <-all
}

// exitURL: it says the visitor's address and is not on the core's list of Russian sites: a listed one would be asked past the tunnel
const exitURL = "https://ipv4.icanhazip.com"

func sayExit(what string, ask func() string) {
	if readFacts().exitShown() {
		fmt.Println(what + ": " + ask())
	}
}

func exitIP(port int) string {
	pu, _ := url.Parse(fmt.Sprintf("socks5://127.0.0.1:%d", port)) // Go sends the name to the proxy either way
	hc := &http.Client{Timeout: 15 * time.Second, Transport: &http.Transport{Proxy: http.ProxyURL(pu)}}
	req, _ := http.NewRequest("GET", exitURL, nil)
	req.Header.Set("User-Agent", "curl/8")
	r, err := hc.Do(req)
	if err != nil {
		return "нет ответа"
	}
	defer r.Body.Close()
	b, _ := io.ReadAll(io.LimitReader(r.Body, 256))
	return strings.TrimSpace(string(b))
}

func logTail(n int) {
	b, _ := readFile(logPath)
	var keep []string
	for _, l := range strings.Split(strings.TrimRight(string(b), "\r\n"), "\n") {
		if l != "" && !strings.Contains(l, "СТАТИСТИКА") && !strings.Contains(l, "[STDIN]") { // [STDIN]: a rule, as long as it is
			keep = append(keep, strings.TrimRight(l, "\r"))
		}
	}
	if len(keep) > n {
		keep = keep[len(keep)-n:]
	}
	for _, l := range keep {
		fmt.Println(l)
	}
}

// down: the connection, and as admin the kill switch — also one a tun that crashed left
func down() {
	stopDaemon()
	if elevated() {
		liftOld()
		liftKillSwitch()
	}
}

func stopDaemon() {
	stopOld()
	stopIn(run)
}

func stopIn(dir string) {
	if s, ok := stateIn(dir); ok && alive(s.Pid) {
		// first as the app stops its client (it leaves its VK call, releases its relays), then for sure
		if askStop(s.Pid) {
			for i := 0; i < 28 && alive(s.Pid); i++ {
				time.Sleep(250 * time.Millisecond)
			}
		}
		killPid(s.Pid)
	}
	removeFile(filepath.Join(dir, "state.json"))
	removeFile(filepath.Join(dir, "facts.json"))
}

var (
	rePort = regexp.MustCompile(`\(порт (\d+)\)`)
	reTIP  = regexp.MustCompile(`Tunnel IP: ([0-9.]+)(?:/\d+)?(?: \| DNS: ([0-9.,]+))?`)
)

func daemon(args []string) error {
	if len(args) != 2 {
		return fmt.Errorf("usage: csq-socks daemon MODE PORT")
	}
	mode := args[0]
	port, _ := strconv.Atoi(args[1])
	st := state{Pid: os.Getpid(), Port: port, Mode: mode, Phase: "connecting"}
	why, need := lastTry() // a router's: status names it until this try has an end of its own
	connecting := func() {
		s := st
		s.Detail, s.Need = why, need
		writeState(s)
	}
	connecting()
	fail := func(why string) error {
		st.Phase, st.Detail = "failed", why
		writeState(st)
		return fmt.Errorf("%s", why)
	}
	c, err := loadConn()
	if err != nil {
		return fail(err.Error())
	}
	tok, err := loadToken() // a 2.5/2.6 link runs with none (up checked)
	if err != nil && c.Line != "2.5" {
		return fail(err.Error())
	}
	pl, o, own := planRun(c, tok)
	if router && pl.Need != "" { // at power-on nobody is asked: as up does it
		why := pl.Need
		if pl.OwnersWay {
			cannotStart(c, why)
			pl, o, own = planRun(c, tok)
		}
		if pl.Need != "" {
			return fail(needLine(pl))
		}
	}
	devID := device()
	key := ""
	// the server has no place for this computer: said once, and the client is not started again
	placeless := make(chan struct{}, 1)
	var track *tracker
	if c.Line == "2.5" {
		if key, err = deviceKey(); err != nil {
			return fail(err.Error())
		}
		say := func(l string) {
			if f, err := os.OpenFile(logPath, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o600); err == nil {
				f.WriteString(l + "\n")
				f.Close()
			}
		}
		track = newTracker(ownerPath, noticesPath, c, say, func(v facts) {
			b, _ := json.Marshal(v)
			replaceFile(factsPath, append(b, '\n'))
			routed.Store(v.inForce() != nil)
			if v.Stop != "" {
				select {
				case placeless <- struct{}{}:
				default:
				}
			}
		})
		go track.follow()
	}
	rested := ""
	if pl.PlainDNS {
		rested = env("DNS", o.DNS)
	}
	// csq-socks down asks for this (askStop): the client then stops as the app stops it (clientRun.stop), and this process ends
	var current atomic.Pointer[clientRun]
	onStop(func() {
		current.Load().stop()
		os.Exit(0)
	})
	var ph physical // none: up
	switched := false
	start := func(ph physical) (*clientRun, error) {
		// «С сервера» got no calls (out of reach, or its own refusal): this run goes on as the 2.6 core's own call, as the
		// 2.6 app's run does — also when tun starts the client again on another network; the next up asks the server again
		if prev := current.Load(); prev != nil && prev.gone.Load() {
			lan, dns := pl.LAN, pl.DNS // the tunnel stands on them already
			pl = makePlan(c, o, own, envInt("N", 0), "", tok.Token != "", wayOwn)
			pl.LAN, pl.DNS = lan, dns
		}
		st.Way, st.Owners = pl.Way, pl.OwnersWay
		if st.Phase == "connecting" {
			connecting()
		} else {
			writeState(st)
		}
		// the way's flags; a 2.0/2.1 server's client takes the password and the id as flags too
		a := append([]string{"--peer", net.JoinHostPort(c.Host, c.Port)}, pl.args()...)
		if pl.Way == wayAccount {
			a = append(a, "--password", c.Password, "--device-id", env("DEVID", devID))
		}
		// a new generation each start, as the app does: the server then replaces the last run's streams at once
		salt := make([]byte, 8)
		rand.Read(salt)
		a = append(a, "--listen", "127.0.0.1:0", "--gen", strconv.FormatInt(time.Now().UnixMilli(), 10), "--salt", hex.EncodeToString(salt))
		a = append(a, ph.bindArgs()...)          // tun: its own traffic leaves by the physical network
		pl.NoDNS = loadOwner(ownerPath, c).NoDNS // the server may have said it since the run began
		a = append(a, pl.dnsArgs(networkDNS)...)
		refusal := ""
		if !switched {
			refusal = otherRefusal[c.Line]
		}
		var line func(string) bool
		commands := make(chan string, 64)
		if track != nil {
			track.process(func(l string) { commands <- l }, own, pl.DNS, rested)
			line = func(l string) bool {
				onLine(l)
				return track.line(l)
			}
		}
		cl, err := startClient(filepath.Join(exeDir, clientFor(c.Line)), a, append(append(pl.env(key), coreEnv(c.Host)...), "CSQTT_PASSWORD="+c.Password), pl.boot(tok), commands, line, refusal)
		if err == nil {
			current.Store(cl)
		}
		return cl, err
	}
	if mode == "tun" || router {
		liftOld()
		if ph, err = physicalNet(); err != nil {
			return fail(err.Error())
		}
	}
	cl, err := start(ph)
	if err != nil {
		return fail(err.Error())
	}
	var f [3]string
	var deniedFor <-chan time.Time // a refusal the server keeps giving: after 20 s, no use waiting out WAIT
	var patience <-chan time.Time  // a router's run has no WAIT: another one asks for the server's address anew
	if router {
		patience = time.After(10 * time.Minute)
	}
wait:
	for {
		select {
		case f = <-cl.found:
			break wait
		case <-cl.serverGone: // «С сервера» got no calls: start goes on as its own call
			cl.stop()
			deniedFor = nil
			if cl, err = start(ph); err != nil {
				return fail(err.Error())
			}
		case <-placeless:
			cl.stop()
			st.Need = "device"
			return fail("Сервер не принял " + thisDevice)
		case <-cl.tokenNeeded:
			// the 2.6 core asks for a VK token csq-socks cannot give: the guest got no way in with no sign-in saved, or VK
			// refused the saved one — up says which and asks for a sign-in. The client is still in its start and holds no
			// call (it reads STOP only after it): ended at once
			cl.proc.Kill()
			<-cl.exited
			st.Need = "token"
			return fail("Нужен вход в VK")
		case <-cl.exited:
			return fail("Клиент завершился")
		case <-patience:
			cl.stop()
			return fail("Сервер не отвечает")
		case <-cl.denied:
			deniedFor = time.After(20 * time.Second)
		case <-deniedFor:
			cl.stop()
			return fail("Сервер отказывает в доступе")
		case <-cl.refused:
			// a readable link is a 2.0 or a 2.1 server, in the same form: on the other version's refusal of this
			// client, once, that version's client — and the link keeps it (conn.json's line) until the next set
			switched = true
			cl.stop()
			if c.Line == "2.1" {
				c.Line = "2.0"
			} else {
				c.Line = "2.1"
			}
			saveConn(c)
			deniedFor = nil
			if cl, err = start(ph); err != nil {
				return fail(err.Error())
			}
		}
	}
	tip, err := netip.ParseAddr(f[1])
	if err != nil {
		return fail("Неверный адрес туннеля " + f[1])
	}
	cport, _ := strconv.Atoi(f[0])
	if mode == "tun" || router {
		return tunRun(&st, fail, cl, cport, tip, strings.Split(firstNonEmpty(f[2], "1.1.1.1"), ","), o, pl, ph, start, placeless)
	}
	// DoT/DoH: the proxy asks that server; the stack keeps the server's DNS, for a DoH URL's own host
	spec, rdns := pl.DNS, ""
	if v, err := checkDNS(spec); err == nil {
		spec = v
	}
	dnsList := strings.Split(firstNonEmpty(f[2], "1.1.1.1"), ",")
	switch {
	case spec == "default":
	case strings.HasPrefix(spec, "tls://") || strings.HasPrefix(spec, "https://"):
		rdns = spec
	default:
		dnsList = strings.Split(spec, ",")
	}
	var dns []netip.Addr
	for _, d := range dnsList {
		if a, err := netip.ParseAddr(strings.TrimSpace(d)); err == nil {
			dns = append(dns, a)
		}
	}
	stackDial, err := openStack(tip, dns, envInt("MTU", o.MTU), cport)
	if err != nil {
		return fail(err.Error())
	}
	ls, err := net.Listen("tcp", fmt.Sprintf("127.0.0.1:%d", port))
	if err != nil {
		return fail(fmt.Sprintf("Порт %d: %v", port, err))
	}
	dial := func(ctx context.Context, host string, port uint16) (net.Conn, error) {
		return stackDial(ctx, "tcp", net.JoinHostPort(host, strconv.Itoa(int(port))))
	}
	st.Phase, st.TIP = "up", tip.String()
	if rdns != "" {
		r := newResolver(rdns, stackDial)
		go r.warm()
		dial = r.dial
		st.DNS = []string{rdns}
	} else {
		for _, a := range dns {
			st.DNS = append(st.DNS, a.String())
		}
	}
	go serveSocks(ls, dial)
	writeState(st)
	select {
	case <-cl.exited:
	case <-placeless:
		cl.stop()
		ls.Close()
		return fail("Сервер не принял " + thisDevice)
	}
	ls.Close()
	return fail("Клиент завершился")
}

type clientRun struct {
	found   chan [3]string // client port, tunnel IP, DNS
	exited  chan struct{}
	refused chan struct{} // the other version's server refused this client (otherRefusal)
	denied  chan struct{} // any other refusal (FATAL_AUTH): another device, a wrong or expired password
	// «С сервера» got no calls (reServerGone; gone stays set for start); the 2.6 core asked for a VK token
	// (VK_TOKEN_NEEDED). Said once each.
	serverGone, tokenNeeded chan struct{}
	gone                    atomic.Bool
	refusal, token          atomic.Bool // «С сервера» refused the password; the 2.6 core asked for a VK token
	log                     int64       // where this client's part of the log begins
	proc                    *os.Process
	stdin                   io.WriteCloser
}

// note: what turnedAway goes by. A stream that is let in ends an earlier refusal or call for a token (one stream asked while the
// others carried, or the network was away after a sleep): a client that ends hours later did not end on it
func (cl *clientRun) note(l string, noPlace bool) {
	switch {
	case strings.Contains(l, "[READY]"):
		cl.refusal.Store(false)
		cl.token.Store(false)
	case noPlace || strings.Contains(l, "отказ denied"):
		cl.refusal.Store(true)
	case strings.Contains(l, "VK_TOKEN_NEEDED"):
		cl.token.Store(true)
	}
}

// turnedAway: it ended on what a new start cannot change: VK refused the saved sign-in or wants something of its owner, or the
// server refused the password
func (cl *clientRun) turnedAway() bool {
	b, _ := readFile(logPath)
	if cl.log <= int64(len(b)) {
		b = b[cl.log:]
	}
	_, err := loadToken()
	return cl.refusal.Load() || cl.token.Load() && err == nil || vkHint(string(b)) != ""
}

// stop: as the app stops it — STOP on its stdin makes it leave its VK call and release its TURN relays (a killed one
// leaves both to VK's timeouts, held against the account); killed after 5 s
func (cl *clientRun) stop() {
	if cl == nil || cl.exited == nil {
		return
	}
	io.WriteString(cl.stdin, "STOP\n")
	select {
	case <-cl.exited:
	case <-time.After(5 * time.Second):
		cl.proc.Kill()
		<-cl.exited
	}
}

func fileExists(p string) bool {
	_, err := os.Stat(p)
	return err == nil
}

func clientFor(line string) string {
	switch line {
	case "2.5":
		return "client-2.6.1" + exe
	case "2.0":
		return "client-2.0.0" + exe
	}
	return "client-2.1.9" + exe
}

// otherRefusal: what a client logs when the server of the other readable version refuses it — the 2.1.9 client at a
// 2.0 server, the 2.0.0 client at a 2.1 server
var otherRefusal = map[string]string{"2.1": "доступ запрещён (invalid_worker)", "2.0": "доступ запрещён (protocol_mismatch)"}

// startClient: the client, held so that it goes when this process goes (holdClient), its output into the log, watched for the
// UDP port it listens on and the tunnel IP, for refusal (when not empty), «С сервера» getting no calls and the 2.6
// core's call for a VK token. boot (the VK token, or «С сервера»'s empty logins) goes in as the first line on its stdin,
// through a pipe — never in an argument; the pipe stays open for STOP (stop).
// commands follow on that stdin; line, when given, takes the core's events out of the log (tracker.line).
func startClient(path string, args, environ []string, boot string, commands <-chan string, line func(string) bool, refusal string) (*clientRun, error) {
	logf, err := os.OpenFile(logPath, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o600)
	if err != nil {
		return nil, err
	}
	cmd := exec.Command(path, args...)
	cmd.Env = append(os.Environ(), environ...)
	started, err := holdClient(cmd)
	if err != nil {
		return nil, err
	}
	pr, pw := io.Pipe()
	cmd.Stdout, cmd.Stderr = pw, pw
	stdin, err := cmd.StdinPipe()
	if err != nil {
		return nil, err
	}
	if err := cmd.Start(); err != nil {
		return nil, fmt.Errorf("Не удалось запустить %s: %v", filepath.Base(path), err)
	}
	started()
	cl := &clientRun{found: make(chan [3]string, 1), exited: make(chan struct{}), refused: make(chan struct{}, 1), denied: make(chan struct{}, 1),
		serverGone: make(chan struct{}, 1), tokenNeeded: make(chan struct{}, 1), proc: cmd.Process, stdin: stdin}
	if i, err := logf.Stat(); err == nil {
		cl.log = i.Size()
	}
	go func() {
		io.WriteString(stdin, boot)
		for {
			select {
			case l := <-commands:
				io.WriteString(stdin, l+"\n")
			case <-cl.exited:
				return
			}
		}
	}()
	go func() {
		cmd.Wait()
		fmt.Fprintf(pw, "клиент завершился, код %d\n", cmd.ProcessState.ExitCode())
		pw.Close()
		close(cl.exited)
	}()
	go func() {
		var cport string
		given := ""
		deniedSent, goneSent, needSent, pwRefused := false, false, false, false
		eachLine(pr, func(l string) {
			if line != nil && line(l) {
				return
			}
			logf.WriteString(l + "\n")
			noPlace := line != nil && refusedDevice(l) != "" // the tracker's to say: no other way, and not the password
			if m := rePort.FindStringSubmatch(l); m != nil && cport == "" {
				cport = m[1]
			}
			// a server started again can give another address to a client that ran on: said each time it changes
			if m := reTIP.FindStringSubmatch(l); m != nil && m[1]+m[2] != given && cport != "" {
				given = m[1] + m[2]
				select {
				case <-cl.found: // the last one, which nobody took
				default:
				}
				cl.found <- [3]string{cport, m[1], m[2]}
			}
			if refusal != "" && strings.Contains(l, refusal) {
				refusal = ""
				cl.refused <- struct{}{}
			} else if strings.Contains(l, "FATAL_AUTH") && !deniedSent && !noPlace { // the switch, if it comes, resets the daemon's timer
				deniedSent = true
				cl.denied <- struct{}{}
			}
			// «С сервера» refused the password itself («отказ denied»): no way to the server works, and the 2.6 app stops
			// too — no fallback; the client ends, and up shows why
			cl.note(l, noPlace)
			if noPlace || strings.Contains(l, "отказ denied") {
				pwRefused = true
			}
			if !goneSent && !pwRefused && reServerGone.MatchString(l) {
				goneSent = true
				cl.gone.Store(true)
				cl.serverGone <- struct{}{}
			}
			if !needSent && strings.Contains(l, "VK_TOKEN_NEEDED") {
				needSent = true
				cl.tokenNeeded <- struct{}{}
			}
		})
	}()
	return cl, nil
}
