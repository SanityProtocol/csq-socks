// csq-socks for Windows: one csqtt client on this machine, exposed as a SOCKS5 proxy on 127.0.0.1:PORT (default 1089).
// How: the client runs in its UDP mode (no --tun-uds: one raw IP packet per datagram on a 127.0.0.1 port), and a
// userspace TCP/IP stack in this program is the other end of that port — so only what you point at the proxy uses the
// tunnel; the machine's own routing is untouched, and no admin rights or driver are needed.
//
//	csq-socks set          — paste a csqtt:// link (2.0/2.1 plain, or 2.5/2.6 sealed); saved to data\conn.json next to this
//	                         program (paths.go: everything csq-socks keeps is in its folder)
//	csq-socks set -token   — paste your VK token, or the whole address the VK sign-in ended on (README: how to get it),
//	                         at the prompt or through a pipe — never as an argument, which shell history keeps; saved to
//	                         data\vk.json. A link's VK hashes are not used: see the ways below.
//	csq-socks set -mtu N -dns X -port N -streams N
//	                       — settings, kept in settings.json beside it (a new link keeps them); with a link saved, no paste.
//	                         -dns: default (the server's DNS), an IP or IP,IP, tls://IP[:PORT][#NAME] (DoT),
//	                         https://URL (DoH). -X default, or -reset for all.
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
//	for the tunnel (240; VK pauses 30–60 s on a flood), DEVID device id (the one in data\device, random per install): a
//	2.0/2.1 server binds the password to it, and its client shows it to VK as the call's device.
//
// 2.0/2.1 and 2.5/2.6 do not talk to each other: the link's form picks the client (client-2.6.0.exe for a sealed
// link — the csqtt 2.6.0 core, which sends the ICE checks a 2.6 server's «Защита от сканеров» needs and talks to 2.5.x
// servers too; for a readable one client-2.1.9.exe, or client-2.0.0.exe once a 2.0 server refused it — next to this
// program). The ways a run gets its VK calls: conn.firstWay (link.go); «С сервера» that gets none goes on as the 2.6
// core's own call, as the 2.6 app's run does. The connection lives in a background csq-socks process ("csq-socks
// daemon"), which holds the client in a job object: the client goes when it goes.
package main

import (
	"bufio"
	"context"
	"crypto/rand"
	_ "embed"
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
	"syscall"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
	"golang.zx2c4.com/wireguard/tun/netstack"
)

const version = "1.2.0"

// helpText: the full guide, in Russian (csq-socks help)
//
//go:embed help.txt
var helpText string

type state struct {
	Pid    int      `json:"pid"`
	Port   int      `json:"port"`
	Mode   string   `json:"mode"`
	Phase  string   `json:"phase"` // connecting | up | failed
	Detail string   `json:"detail,omitempty"`
	TIP    string   `json:"tunnel_ip,omitempty"`
	DNS    []string `json:"dns,omitempty"`
	Phys   string   `json:"physical,omitempty"` // tun: the network the client's own traffic leaves by
	Way    string   `json:"way,omitempty"`      // how the run gets its VK calls: server | own | account (conn.firstWay)
	Need   string   `json:"need,omitempty"`     // failed: "token" — the 2.6 core asked for a VK token (VK_TOKEN_NEEDED)
}

func main() {
	setPaths()
	migrate()
	args := os.Args[1:]
	if len(args) == 0 {
		args = []string{""}
	}
	var err error
	switch args[0] {
	case "set":
		err = setLink(args[1:])
	case "up":
		if len(args) > 1 {
			os.Setenv("PORT", args[1])
		}
		err = connect("socks")
	case "tun":
		if !elevated() {
			err = fmt.Errorf("csq-socks tun запускается из терминала администратора («Запуск от имени администратора» или sudo в Windows).")
		} else {
			err = connect("tun")
		}
	case "status":
		status()
	case "down":
		if s, ok := readState(); (killSwitchOn() || ok && s.Mode == "tun") && !elevated() {
			err = fmt.Errorf("После tun csq-socks down запускается из терминала администратора: он снимает блокировку.")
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
		fmt.Println("Команды: csq-socks up [ПОРТ] | tun | status | down | set | set -token | set -mtu N -dns X -port N -streams N | set -reset")
		fmt.Println("Справка: .\\csq-socks help")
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
		return fmt.Errorf("Войдите в VK, но сначала снимите блокировку прошлого tun: csq-socks down, затем csq-socks tun.")
	}
	windows.FlushConsoleInputBuffer(windows.Handle(os.Stdin.Fd())) // keys pressed while up waited do not answer it
	fmt.Println()
	fmt.Println("Войдите в VK.")
	if err := askVK(); err != nil {
		return err
	}
	fmt.Println()
	return up(mode)
}

func console() bool {
	var mode uint32
	return windows.GetConsoleMode(windows.Handle(os.Stdin.Fd()), &mode) == nil
}

// askLink: the link; a wrong paste is explained and asked again, an empty line gives up
func askLink() error {
	fmt.Println("Нужна ссылка csqtt:// на сервер — её выдаёт администратор сервера.")
	fmt.Println("Вставьте ссылку и нажмите Enter:")
	for {
		line, _ := stdin.ReadString('\n') // a last line without its newline counts too
		if strings.TrimSpace(line) == "" {
			return fmt.Errorf("Ссылка не вставлена — ничего не сохранено.")
		}
		c, err := parseLink(line)
		if err != nil {
			fmt.Println(err)
			fmt.Println("Вставьте ссылку ещё раз (пустая строка — выйти):")
			continue
		}
		device()
		if err := saveConn(c); err != nil {
			return err
		}
		fmt.Printf("Ссылка сохранена: сервер csqtt %s, %s:%s.\n", c.lineName(), c.Host, c.Port)
		return nil
	}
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
		text, _ := readHidden()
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
		if err := writeFile(vkPath, append(b, '\n')); err != nil {
			return err
		}
		fmt.Printf("Вход в VK сохранён: аккаунт %s.\n", tok.account())
		return nil
	}
}

// writeFile: through a temporary file and a rename, so a process ending midway never leaves a file cut short
func writeFile(path string, b []byte) error {
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, b, 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, path)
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

// readHidden: one line from the console with its echo off (a token is a key to the whole VK account); piped, as it is
func readHidden() (string, error) {
	h := windows.Handle(os.Stdin.Fd())
	var mode uint32
	if windows.GetConsoleMode(h, &mode) == nil {
		windows.SetConsoleMode(h, mode&^windows.ENABLE_ECHO_INPUT)
		defer func() {
			windows.SetConsoleMode(h, mode)
			fmt.Println()
		}()
	}
	return stdin.ReadString('\n')
}

// device: this install's device id, random, made once (1.0.x passed "csq-socks" for everyone, and a 2.0/2.1 server
// lets only one password hold an id). Its own file, not settings.json, which -reset clears.
func device() string {
	if b, err := os.ReadFile(devPath); err == nil {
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
		os.WriteFile(devPath, []byte(id+"\n"), 0o600)
	}
	return id
}

func loadToken() (vkToken, error) {
	var v vkToken
	b, err := os.ReadFile(vkPath)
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
	return writeFile(cfgPath, append(b, '\n'))
}

func loadConn() (conn, error) {
	var c conn
	b, err := os.ReadFile(cfgPath)
	if err != nil || len(b) == 0 {
		return c, fmt.Errorf("Нет ссылки на сервер: csq-socks set.")
	}
	return c, json.Unmarshal(b, &c)
}

func readState() (state, bool) {
	var s state
	b, err := os.ReadFile(filepath.Join(run, "state.json"))
	if err != nil || json.Unmarshal(b, &s) != nil {
		return s, false
	}
	return s, true
}

func writeState(s state) {
	b, _ := json.Marshal(s)
	tmp := filepath.Join(run, "state.json.tmp")
	if os.WriteFile(tmp, b, 0o600) != nil {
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

// alive: the pid still runs this very program (a reused pid is someone else's)
func alive(pid int) bool {
	if pid <= 0 {
		return false
	}
	h, err := windows.OpenProcess(windows.PROCESS_QUERY_LIMITED_INFORMATION, false, uint32(pid))
	if err != nil {
		return false
	}
	defer windows.CloseHandle(h)
	var code uint32
	if windows.GetExitCodeProcess(h, &code) != nil || code != 259 { // STILL_ACTIVE
		return false
	}
	buf := make([]uint16, windows.MAX_PATH)
	n := uint32(len(buf))
	if windows.QueryFullProcessImageName(h, 0, &buf[0], &n) != nil {
		return false
	}
	// by the exe's name, not its path: a second copy of csq-socks.exe must still see this one
	self, _ := os.Executable()
	return strings.EqualFold(filepath.Base(windows.UTF16ToString(buf[:n])), filepath.Base(self))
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
		return fmt.Errorf("Уже подключено (%s): сначала csq-socks down.", s.Mode)
	}
	port := envInt("PORT", loadOpts().eff().Port)
	if _, err := checkDNS(env("DNS", loadOpts().eff().DNS)); err != nil {
		return err
	}
	// an earlier tun's kill switch, still blocking: tun takes it over (it stays on while tun connects again), and a
	// tun that fails leaves it on; up cannot run under it
	ks := killSwitchOn()
	if ks && mode != "tun" {
		return fmt.Errorf("Блокировка прошлого csq-socks tun всё ещё включена и не пропускает трафик: сначала выполните csq-socks down из терминала администратора.")
	}
	if mode != "tun" {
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
	stopDaemon()
	if err := ensureData(); err != nil {
		return err
	}
	os.WriteFile(logPath, nil, 0o600)
	self, _ := os.Executable()
	cmd := exec.Command(self, "daemon", mode, strconv.Itoa(port))
	cmd.Dir = exeDir
	// its own process, no console, out of the job a terminal or an ssh session puts this one in
	flags := uint32(windows.DETACHED_PROCESS | windows.CREATE_NEW_PROCESS_GROUP)
	cmd.SysProcAttr = &syscall.SysProcAttr{CreationFlags: flags | windows.CREATE_BREAKAWAY_FROM_JOB}
	if err := cmd.Start(); err != nil {
		cmd = exec.Command(self, "daemon", mode, strconv.Itoa(port))
		cmd.Dir = exeDir
		cmd.SysProcAttr = &syscall.SysProcAttr{CreationFlags: flags}
		if err := cmd.Start(); err != nil {
			return err
		}
	}
	pid := cmd.Process.Pid
	cmd.Process.Release()
	peer := net.JoinHostPort(c.Host, c.Port)
	sayWay(peer, c, c.firstWay(), tok)
	switchNote := func() { // the daemon found the other readable version, or «С сервера» got no calls
		if n, err := loadConn(); err == nil && n.Line != c.Line {
			fmt.Printf("Это сервер csqtt %s: запущен его клиент (для этой ссылки запомнено).\n", n.Line)
		}
		// what the daemon did, not what the log says: a password the server refused is no fallback
		if s, ok := readState(); ok && s.Pid == pid && c.firstWay() == "server" && s.Way == "own" {
			why := "сервер их не дал"
			if b, err := os.ReadFile(logPath); err == nil {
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
		if ok && s.Pid == pid && s.Phase == "up" && mode == "tun" {
			switchNote()
			fmt.Printf("Подключено, весь трафик идёт через туннель: %s %s, DNS %s; сеть %s.\n", adapter, s.TIP, strings.Join(s.DNS, ","), s.Phys)
			fmt.Printf("Внешний IP: %s\n", exitIPDirect())
			return nil
		}
		if ok && s.Pid == pid && s.Phase == "up" {
			switchNote()
			fmt.Printf("Подключено: туннель %s, DNS %s. Прокси SOCKS5 — 127.0.0.1:%d (указывайте socks5h, чтобы и имена шли через туннель).\n",
				s.TIP, strings.Join(s.DNS, ","), s.Port)
			return nil
		}
		if (ok && s.Pid == pid && s.Phase == "failed") || !alive(pid) {
			switchNote()
			// the 2.6 core asked for a VK token: with a sign-in saved, VK refused it; with none, VK did not let the guest in
			if ok && s.Pid == pid && s.Need == "token" {
				giveUp(mode, ks)
				if tok.Token != "" {
					fmt.Println("VK не принял вход: из аккаунта вышли на всех устройствах, сменили пароль или убрали доступ.")
					return notConnected(true)
				}
				why := ""
				if b, err := os.ReadFile(logPath); err == nil {
					if m := reGuestWhy.FindStringSubmatch(string(b)); m != nil {
						why = " (" + strings.TrimSpace(m[1]) + ")"
					}
				}
				fmt.Printf("Без входа (гостем VK Teams) звонок не получился%s: нужен вход в VK.\n", why)
				return errVKNeeded
			}
			fmt.Println(sentence(firstNonEmpty(s.Detail, "Соединение прервалось")) + " Последние строки лога клиента:")
			logTail(20)
			refused := printVKHint()
			giveUp(mode, ks)
			return notConnected(refused)
		}
	}
	switchNote()
	fmt.Printf("Туннель не поднялся за %d с. Последние строки лога клиента:\n", wait)
	logTail(20)
	refused := printVKHint()
	if b, err := os.ReadFile(logPath); err == nil && noReply(string(b)) {
		fmt.Println("Сервер ни разу не ответил. Нечитаемая ссылка (csqtt 2.5/2.6) работает только с сервером 2.5 или 2.6, читаемая\n" +
			"(2.0/2.1) — только с 2.0 или 2.1. Если версия сервера другая, возьмите его новую ссылку: csq-socks set.")
	}
	giveUp(mode, ks)
	return notConnected(refused)
}

// sayWay: how this run gets its calls, said at the start and again at «С сервера»'s fallback
func sayWay(peer string, c conn, way string, tok vkToken) {
	switch way {
	case "server":
		fmt.Printf("Подключение к %s (csqtt %s) через звонки VK сервера («С сервера»): входить в VK не нужно.\n", peer, c.shown())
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

// printVKHint: what the log says to do; true when VK refused the saved sign-in (API 5, or 18: deleted or banned)
func printVKHint() bool {
	b, err := os.ReadFile(logPath)
	if err != nil {
		return false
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
		os.Remove(vkPath)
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

func firstNonEmpty(a, b string) string {
	if a != "" {
		return a
	}
	return b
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
	if ok && s.Mode == "tun" && alive(s.Pid) {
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
			fmt.Printf("Внешний IP: %s\n", exitIPDirect())
		}
	} else if killSwitchOn() {
		fmt.Println("Клиент: не запущен")
		fmt.Println("Блокировка: включена — трафик закрыт до csq-socks down (из терминала администратора)")
	} else if !ok || !alive(s.Pid) {
		fmt.Println("Клиент: не запущен")
		fmt.Println("Прокси: не запущен")
	} else if s.Phase != "up" {
		fmt.Println("Клиент: " + phaseRU(s.Phase))
	} else {
		fmt.Printf("Клиент: работает, туннель %s\n", s.TIP)
		fmt.Printf("Прокси: 127.0.0.1:%d\n", s.Port)
	}
	if !(ok && s.Mode == "tun" && alive(s.Pid)) {
		fmt.Println("Настройки: " + loadOpts().String())
	}
	if ok && alive(s.Pid) {
		log, _ := os.ReadFile(logPath)
		switch s.Way {
		case "server":
			fmt.Println("Звонки VK: с сервера")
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
	if ok && s.Mode != "tun" && alive(s.Pid) && s.Phase == "up" {
		fmt.Printf("Внешний IP через прокси: %s\n", exitIP(s.Port))
	}
	fmt.Println("Файлы: " + dataDir)
	if _, err := os.Stat(logPath); err == nil {
		fmt.Println("Последние строки лога клиента:")
		logTail(5)
		if !ok || !alive(s.Pid) || s.Phase == "blocked" || s.Phase == "failed" {
			printVKHint()
		}
	}
}

func exitIP(port int) string {
	pu, _ := url.Parse(fmt.Sprintf("socks5://127.0.0.1:%d", port)) // Go sends the name to the proxy either way
	hc := &http.Client{Timeout: 15 * time.Second, Transport: &http.Transport{Proxy: http.ProxyURL(pu)}}
	req, _ := http.NewRequest("GET", "https://ifconfig.me", nil)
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
	b, _ := os.ReadFile(logPath)
	var keep []string
	for _, l := range strings.Split(strings.TrimRight(string(b), "\r\n"), "\n") {
		if l != "" && !strings.Contains(l, "СТАТИСТИКА") {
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
		legacyCleanup()
		liftKillSwitch()
	}
}

func stopDaemon() {
	if legacyRun != "" { // a connection 1.0.1 started
		if b, err := os.ReadFile(filepath.Join(legacyRun, "state.json")); err == nil {
			var s state
			if json.Unmarshal(b, &s) == nil && alive(s.Pid) {
				killPid(s.Pid)
			}
			os.RemoveAll(legacyRun)
		}
	}
	if s, ok := readState(); ok && alive(s.Pid) {
		// first as the app stops its client (it leaves its VK call, releases its relays), then for sure
		if ev, err := windows.OpenEvent(windows.EVENT_MODIFY_STATE, false, windows.StringToUTF16Ptr(stopEventName(s.Pid))); err == nil {
			windows.SetEvent(ev)
			windows.CloseHandle(ev)
			for i := 0; i < 28 && alive(s.Pid); i++ {
				time.Sleep(250 * time.Millisecond)
			}
		}
		killPid(s.Pid)
	}
	os.Remove(filepath.Join(run, "state.json"))
}

func stopEventName(pid int) string {
	return fmt.Sprintf(`Local\csq-socks-stop-%d`, pid)
}

func killPid(pid int) {
	if h, err := windows.OpenProcess(windows.PROCESS_TERMINATE|windows.SYNCHRONIZE, false, uint32(pid)); err == nil {
		windows.TerminateProcess(h, 0) // the job object takes the client with it, the adapter goes with us
		windows.WaitForSingleObject(h, 5000)
		windows.CloseHandle(h)
	}
}

// killOnClose: a job whose last handle closing (this process ending, however it ends) kills every process in it
func killOnClose() (windows.Handle, error) {
	job, err := windows.CreateJobObject(nil, nil)
	if err != nil {
		return 0, err
	}
	info := windows.JOBOBJECT_EXTENDED_LIMIT_INFORMATION{}
	info.BasicLimitInformation.LimitFlags = windows.JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE
	_, err = windows.SetInformationJobObject(job, windows.JobObjectExtendedLimitInformation,
		uintptr(unsafe.Pointer(&info)), uint32(unsafe.Sizeof(info)))
	return job, err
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
	writeState(st)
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
	way := c.firstWay()
	o := loadOpts().eff()
	devID := device()
	// csq-socks down sets this event: the client then stops as the app stops it (clientRun.stop), and this process ends
	var current atomic.Pointer[clientRun]
	if ev, err := windows.CreateEvent(nil, 1, 0, windows.StringToUTF16Ptr(stopEventName(os.Getpid()))); err == nil {
		go func() {
			windows.WaitForSingleObject(ev, windows.INFINITE)
			current.Load().stop()
			os.Exit(0)
		}()
	}
	var clientPath string // tun too: the kill switch lets this exe through, run elevated
	var ph physical
	switched := false
	start := func(bind netip.Addr) (*clientRun, error) {
		client := clientFor(c.Line)
		clientPath = filepath.Join(exeDir, client)
		// «С сервера» got no calls (out of reach, or its own refusal): this run goes on as the 2.6 core's own call, as the
		// 2.6 app's run does — also when tun starts the client again on another network; the next up asks the server again
		if prev := current.Load(); prev != nil && prev.gone.Load() {
			way = "own"
		}
		st.Way = way
		writeState(st)
		// the first line on its stdin (startClient): «С сервера» — an empty TURN_LOGINS_BOOTSTRAP: (no logins kept: the
		// server gives them); its own call — the VK token, or an empty one under «Авто» with no sign-in saved. No
		// CSQTT_DEVICE_KEY: csq-socks is the password's one legacy device on a 2.6 server, which no device limit refuses.
		a := []string{"--peer", net.JoinHostPort(c.Host, c.Port)}
		boot := tok.bootLine()
		switch way {
		case "server":
			a = append(a, "--vk-hash-mode", "server", "--vk-auth-mode", "server")
			boot = "TURN_LOGINS_BOOTSTRAP:\n"
		case "own":
			a = append(a, "--vk-hash-mode", "auto_js", "--vk-auth-mode", "auto_js", "--vk-identity", "auto")
		default:
			a = append(a, "--vk-hash-mode", "auto_js", "--vk-auth-mode", "auto_js", "--password", c.Password, "--device-id", env("DEVID", devID))
		}
		// a new generation each start, as the app does: the server then replaces the last run's streams at once
		salt := make([]byte, 8)
		rand.Read(salt)
		a = append(a, "-n", env("N", strconv.Itoa(o.Streams)), "--listen", "127.0.0.1:0",
			"--gen", strconv.FormatInt(time.Now().UnixMilli(), 10), "--salt", hex.EncodeToString(salt))
		if bind.IsValid() { // tun: its own traffic leaves by the physical network
			a = append(a, "--bind-ip", bind.String())
		}
		refusal := ""
		if !switched {
			refusal = otherRefusal[c.Line]
		}
		cl, err := startClient(clientPath, a, c.Password, boot, refusal)
		if err == nil {
			current.Store(cl)
		}
		return cl, err
	}
	if mode == "tun" {
		legacyCleanup()
		if ph, err = physicalNet(); err != nil {
			return fail(err.Error())
		}
	}
	cl, err := start(ph.ip)
	if err != nil {
		return fail(err.Error())
	}
	var f [3]string
	var deniedFor <-chan time.Time // a refusal the server keeps giving: after 20 s, no use waiting out WAIT
wait:
	for {
		select {
		case f = <-cl.found:
			break wait
		case <-cl.serverGone: // «С сервера» got no calls: start goes on as its own call
			cl.stop()
			deniedFor = nil
			if cl, err = start(ph.ip); err != nil {
				return fail(err.Error())
			}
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
			if cl, err = start(ph.ip); err != nil {
				return fail(err.Error())
			}
		}
	}
	tip, err := netip.ParseAddr(f[1])
	if err != nil {
		return fail("Неверный адрес туннеля " + f[1])
	}
	cport, _ := strconv.Atoi(f[0])
	if mode == "tun" {
		return tunRun(&st, fail, cl, clientPath, cport, tip, strings.Split(firstNonEmpty(f[2], "1.1.1.1"), ","), o, ph, start)
	}
	// DoT/DoH: the proxy asks that server; the stack keeps the server's DNS, for a DoH URL's own host
	spec, rdns := env("DNS", o.DNS), ""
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
	dev, tnet, err := netstack.CreateNetTUN([]netip.Addr{tip}, dns, envInt("MTU", o.MTU))
	if err != nil {
		return fail("Сетевой стек: " + err.Error())
	}
	uc, err := net.DialUDP("udp", nil, &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: cport})
	if err != nil {
		return fail("Порт клиента: " + err.Error())
	}
	uc.SetReadBuffer(1 << 20)
	uc.SetWriteBuffer(1 << 20)
	go func() { // stack → client
		bufs, sizes := [][]byte{make([]byte, 65535)}, []int{0}
		for {
			n, err := dev.Read(bufs, sizes, 0)
			if err != nil {
				return
			}
			for i := 0; i < n; i++ {
				uc.Write(bufs[i][:sizes[i]])
			}
		}
	}()
	go func() { // client → stack
		buf := make([]byte, 65535)
		for {
			n, err := uc.Read(buf)
			if err != nil {
				if ne, ok := err.(net.Error); ok && ne.Timeout() {
					continue
				}
				// the client not listening yet answers ICMP port unreachable, which Windows reports here
				time.Sleep(50 * time.Millisecond)
				continue
			}
			dev.Write([][]byte{buf[:n]}, 0)
		}
	}()
	ls, err := net.Listen("tcp", fmt.Sprintf("127.0.0.1:%d", port))
	if err != nil {
		return fail(fmt.Sprintf("Порт %d: %v", port, err))
	}
	dial := func(ctx context.Context, host string, port uint16) (net.Conn, error) {
		return tnet.DialContext(ctx, "tcp", net.JoinHostPort(host, strconv.Itoa(int(port))))
	}
	st.Phase, st.TIP = "up", tip.String()
	if rdns != "" {
		r := newResolver(rdns, tnet.DialContext)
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
	<-cl.exited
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
	proc                    *os.Process
	stdin                   io.WriteCloser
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

// clientExes: every client this folder holds, for the kill switch
func clientExes() []string {
	var out []string
	for _, n := range []string{"client-2.6.0.exe", "client-2.1.9.exe", "client-2.0.0.exe"} {
		if p := filepath.Join(exeDir, n); fileExists(p) {
			out = append(out, p)
		}
	}
	return out
}

func fileExists(p string) bool {
	_, err := os.Stat(p)
	return err == nil
}

func clientFor(line string) string {
	switch line {
	case "2.5":
		return "client-2.6.0.exe"
	case "2.0":
		return "client-2.0.0.exe"
	}
	return "client-2.1.9.exe"
}

// otherRefusal: what a client logs when the server of the other readable version refuses it — the 2.1.9 client at a
// 2.0 server, the 2.0.0 client at a 2.1 server
var otherRefusal = map[string]string{"2.1": "доступ запрещён (invalid_worker)", "2.0": "доступ запрещён (protocol_mismatch)"}

// startClient: the client in the job (it goes when this process goes), its output into the log, watched for the
// UDP port it listens on and the tunnel IP, for refusal (when not empty), «С сервера» getting no calls and the 2.6
// core's call for a VK token. boot (the VK token, or «С сервера»'s empty logins) goes in as the first line on its stdin,
// through a pipe — never in an argument; the pipe stays open for STOP (stop).
func startClient(path string, args []string, password string, boot string, refusal string) (*clientRun, error) {
	logf, err := os.OpenFile(logPath, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o600)
	if err != nil {
		return nil, err
	}
	job, err := killOnClose()
	if err != nil {
		return nil, fmt.Errorf("Объект задания: %v", err)
	}
	cmd := exec.Command(path, args...)
	cmd.Env = append(os.Environ(), "CSQTT_PASSWORD="+password)
	cmd.SysProcAttr = &syscall.SysProcAttr{CreationFlags: windows.CREATE_NO_WINDOW}
	pr, pw := io.Pipe()
	cmd.Stdout, cmd.Stderr = pw, pw
	stdin, err := cmd.StdinPipe()
	if err != nil {
		return nil, err
	}
	if err := cmd.Start(); err != nil {
		return nil, fmt.Errorf("Не удалось запустить %s: %v", filepath.Base(path), err)
	}
	go io.WriteString(stdin, boot)
	if h, err := windows.OpenProcess(windows.PROCESS_SET_QUOTA|windows.PROCESS_TERMINATE, false, uint32(cmd.Process.Pid)); err == nil {
		windows.AssignProcessToJobObject(job, h)
		windows.CloseHandle(h)
	}
	cl := &clientRun{found: make(chan [3]string, 1), exited: make(chan struct{}), refused: make(chan struct{}, 1), denied: make(chan struct{}, 1),
		serverGone: make(chan struct{}, 1), tokenNeeded: make(chan struct{}, 1), proc: cmd.Process, stdin: stdin}
	go func() {
		cmd.Wait()
		fmt.Fprintf(pw, "клиент завершился, код %d\n", cmd.ProcessState.ExitCode())
		pw.Close()
		close(cl.exited)
	}()
	go func() {
		var cport string
		sc := bufio.NewScanner(pr)
		sc.Buffer(make([]byte, 1<<16), 1<<20)
		sent, deniedSent, goneSent, needSent, pwRefused := false, false, false, false, false
		for sc.Scan() {
			l := sc.Text()
			logf.WriteString(l + "\n")
			if m := rePort.FindStringSubmatch(l); m != nil && cport == "" {
				cport = m[1]
			}
			if m := reTIP.FindStringSubmatch(l); m != nil && !sent && cport != "" {
				cl.found <- [3]string{cport, m[1], m[2]}
				sent = true
			}
			if refusal != "" && strings.Contains(l, refusal) {
				refusal = ""
				cl.refused <- struct{}{}
			} else if strings.Contains(l, "FATAL_AUTH") && !deniedSent { // the switch, if it comes, resets the daemon's timer
				deniedSent = true
				cl.denied <- struct{}{}
			}
			// «С сервера» refused the password itself («отказ denied»): no way to the server works, and the 2.6 app stops
			// too — no fallback; the client ends, and up shows why
			if strings.Contains(l, "отказ denied") {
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
		}
	}()
	return cl, nil
}
