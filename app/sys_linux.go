package main

// csq-socks for a home router with OpenWrt. (A PC with Linux has its own program, ../csq-socks.) procd runs the daemon and starts it at
// power-on (/etc/init.d/csq-socks); the interface and the home's way are in tun_linux.go and home_linux.go.

import (
	_ "embed"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"strconv"
	"strings"
	"sync/atomic"
	"syscall"
	"time"

	"golang.org/x/sys/unix"
)

// helpText: the full guide, in Russian (csq-socks help)
//
//go:embed help_router.txt
var helpText string

const (
	exe    = ""
	router = true

	thisDevice = "этот роутер"

	commandsLine = "Команды: csq-socks tun | up | status | log | down | set | set -token | set -fallback direct|block -networks on|off -mtu N -dns X -streams N -calls X -routes X | set -reset | uninstall"

	helpHint       = "Справка: csq-socks help"
	tunNeedsAdmin  = "csq-socks запускается на роутере от имени root."
	downNeedsAdmin = tunNeedsAdmin
	signInBlocked  = "Нужен вход в VK, а интернет дома закрыт (-fallback block). Откройте страницу VK через мобильный интернет: csq-socks set -token.\nИли верните дому обычный интернет: csq-socks down."
	upBlocked      = "Интернет дома закрыт (-fallback block): сначала csq-socks down, он откроет дому обычный интернет."
	nowBlocked     = ""
	blockedTill    = ""
)

func elevated() bool { return os.Geteuid() == 0 }

func console() bool {
	_, err := unix.IoctlGetTermios(int(os.Stdin.Fd()), unix.TCGETS)
	return err == nil
}

// dropTyped: keys pressed before now answer no question
func dropTyped() { unix.IoctlSetInt(int(os.Stdin.Fd()), unix.TCFLSH, unix.TCIFLUSH) }

// typing: the terminal made ready for a line, hidden: not showing it; until the function it gives back. nil: nothing to do
func typing(hidden bool) func() {
	fd := int(os.Stdin.Fd())
	old, err := unix.IoctlGetTermios(fd, unix.TCGETS)
	if err != nil || !hidden {
		return nil
	}
	quiet := *old
	quiet.Lflag &^= unix.ECHO
	// Ctrl-C while it waits: the terminal must be as it was
	c := make(chan os.Signal, 1)
	signal.Notify(c, os.Interrupt, syscall.SIGTERM)
	back := func() { unix.IoctlSetTermios(fd, unix.TCSETS, old) }
	go func() {
		if _, ok := <-c; ok {
			back()
			fmt.Println()
			os.Exit(130)
		}
	}()
	unix.IoctlSetTermios(fd, unix.TCSETS, &quiet)
	return func() {
		signal.Stop(c)
		close(c)
		back()
	}
}

// alive: the pid still runs this very program (a reused pid is someone else's)
func alive(pid int) bool {
	if pid <= 0 {
		return false
	}
	b, err := os.ReadFile(fmt.Sprintf("/proc/%d/cmdline", pid))
	a := strings.Split(string(b), "\x00")
	return err == nil && len(a) > 1 && filepath.Base(a[0]) == "csq-socks" && a[1] == "daemon"
}

func killPid(pid int) {
	if alive(pid) {
		syscall.Kill(pid, syscall.SIGKILL)
		for i := 0; i < 20 && alive(pid); i++ {
			time.Sleep(100 * time.Millisecond)
		}
	}
}

// startDetached: the service, now and at every power-on; its process is the daemon
func startDetached(_ string, args ...string) (int, error) {
	mode := "up"
	if args[1] == "tun" {
		mode = "tun"
	}
	shut := killSwitchOn() // a home that is shut stays so while tun connects
	if !shut {
		if err := saveMode(mode + " new"); err != nil {
			return 0, err
		}
	}
	for _, do := range []string{"enable", "start"} {
		if _, err := command(service, do); err != nil {
			if !shut {
				stopOld()
			}
			return 0, err
		}
	}
	for i := 0; i < 50; i++ {
		if pid := servicePid(); alive(pid) {
			return pid, nil
		}
		time.Sleep(100 * time.Millisecond)
	}
	if !shut {
		stopOld()
	}
	return 0, errors.New("Служба csq-socks не запустилась: посмотрите logread -e csq-socks.")
}

func servicePid() int {
	out, err := exec.Command("ubus", "call", "service", "list", `{"name":"csq-socks"}`).Output()
	if err != nil {
		return 0
	}
	var l map[string]struct {
		Instances map[string]struct{ Pid int }
	}
	json.Unmarshal(out, &l)
	for _, i := range l["csq-socks"].Instances {
		if i.Pid > 0 {
			return i.Pid
		}
	}
	return 0
}

// onStop: stop runs once askStop, or procd, asks this process
func onStop(stop func()) {
	c := make(chan os.Signal, 1)
	signal.Notify(c, syscall.SIGTERM, syscall.SIGINT)
	go func() {
		<-c
		leave() // first: the home is back on the provider's internet at once
		stop()
	}()
}

func askStop(pid int) bool { return syscall.Kill(pid, syscall.SIGTERM) == nil }

// stopOld: the service, now and at power-on; procd asks the daemon to stop
func stopOld() {
	if _, err := os.Stat(service); err == nil {
		command(service, "disable")
		command(service, "stop")
		os.Remove(modePath)
		awaitStop() // it takes its rules out first
		dropTun()
	}
}

func awaitStop() {
	for i := 0; i < 40 && servicePid() > 0; i++ {
		time.Sleep(250 * time.Millisecond)
	}
}

// killSwitchOn: the home is shut by -fallback block, also with csq-socks stopped
func killSwitchOn() bool {
	mode, worked := readMode()
	return mode == "tun" && worked && loadOpts().Fallback == "block" && nftThere()
}

// stopShut: a tun typed over a shut home that did not connect: the service rests, the home stays shut
func stopShut() bool {
	command(service, "stop")
	awaitStop()
	return true
}

// liftKillSwitch: what down does last, the daemon gone: everything of ours out of the way
func liftKillSwitch() {
	lift()
	say(shutNets())
	dropTun()
}

// lastTry: why the try before this one did not connect
func lastTry() (why, need string) {
	if os.Getenv("CSQ_TRY") == "" {
		return "", ""
	}
	s, _ := readState()
	return s.Detail, s.Need
}

// setNow: -fallback direct opens a home that is shut also with csq-socks stopped, and -networks off shuts its networks
func setNow() {
	if !loadOpts().Networks { // at once, also while the service only waits for its server
		say(shutNets())
	}
	if mode, _ := readMode(); mode == "tun" && loadOpts().Fallback != "block" && nftThere() && servicePid() == 0 {
		lift()
		fmt.Println("Дом снова в обычном интернете провайдера.")
	}
}

// coreID: the client's user, a number nothing on the router has: it needs the network and no right
const coreID = 28989

// holdClient: the client looks every 2 s whether its parent is still there, and stops as asked when it is not: nothing to do here
func holdClient(cmd *exec.Cmd) (func(), error) {
	cmd.SysProcAttr = &syscall.SysProcAttr{Credential: &syscall.Credential{Uid: coreID, Gid: coreID}}
	cmd.Dir = "/"
	return func() {}, nil
}

// mayRun: ownCommand has seen to it
func mayRun(string) error { return nil }

// ownCommand: what only a router has; false: a command all systems share
func ownCommand(args []string) (bool, error) {
	if !elevated() {
		return true, errors.New(tunNeedsAdmin)
	}
	switch args[0] {
	case "service": // the init script's
		mode, _ := readMode()
		if mode == "" {
			return true, errors.New("csq-socks выключен: включают его csq-socks up или csq-socks tun.")
		}
		self, _ := os.Executable()
		return true, syscall.Exec(self, []string{"csq-socks", "daemon", map[string]string{"tun": "tun"}[mode] + map[string]string{"up": "socks"}[mode], "0"}, os.Environ())
	case "shut": // the init script's too, before the router goes on to its network
		if alive(servicePid()) {
			return true, nil // it runs, and the home is its
		}
		_, err := shutAtStart()
		return true, err
	case "daemon":
		return true, serve(args[1:])
	case "uninstall":
		return true, uninstall()
	}
	return false, nil
}

// reread: the owner changed the network or the firewall, or an interface came or went (the init script's reload)
var reread = make(chan os.Signal, 1)

// tries: how long after a try that did not connect the next one comes. VK is asked for a call each time, so they thin out.
var tries = []time.Duration{10 * time.Second, 30 * time.Second, time.Minute, 2 * time.Minute, 5 * time.Minute, 10 * time.Minute}

// shutAtStart: with -fallback block the home is shut before there is a network it could go out by
func shutAtStart() (*home, error) {
	h := &home{index: keepTun(loadOpts().eff().MTU), names: readLan()}
	mode, worked := readMode()
	shut := mode == "tun" && worked && loadOpts().Fallback == "block"
	h.guard = shut && os.Getenv("CSQ_TRY") == "" // a later try finds the network long started
	h.ready.Store(!h.guard)
	if shut && len(h.names) > 0 {
		return h, h.put(wayBlocked)
	}
	return h, nil
}

// seldom: VK or the server said no: asked again, but not soon
var seldom atomic.Bool

// serve: the daemon, again and again until it is stopped. A run without a way through ends in the same process begun anew: procd sees
// one that runs, and the link, the settings, the server's address and its calls are all read again.
func serve(args []string) error {
	n, _ := strconv.Atoi(os.Getenv("CSQ_TRY"))
	if err := ensureData(); err != nil {
		return err
	}
	stopNow := make(chan os.Signal, 1)
	signal.Notify(stopNow, syscall.SIGTERM, syscall.SIGINT)
	wait := func(d time.Duration) {
		select {
		case <-stopNow:
			leave()
			os.Exit(0)
		case <-time.After(d):
		}
	}
	signal.Notify(reread, syscall.SIGHUP)
	h, err := shutAtStart()
	say(err)
	h.resets = endOffloaded
	theHome.Store(h)
	say(watchRules(h.again))
	st := state{Pid: os.Getpid(), Mode: args[0], Phase: "connecting"}
	if old, ok := readState(); ok && os.Getenv("CSQ_TRY") != "" {
		st.Detail, st.Need = old.Detail, old.Need
	}
	writeState(st)
	h.hold() // a daemon that was killed left its rules, too
	go func() {
		for ; ; time.Sleep(time.Minute) {
			cutLog()
		}
	}()
	// at power-on this runs before the network is there
	_, worked := readMode()
	for began, said := time.Now(), false; ; wait(300 * time.Millisecond) {
		_, noNet := physicalNet()
		if clockSet() && h.ready.Load() && (noNet == nil || !worked) { // a command that was typed is told so by daemon
			break
		}
		if !said && noNet != nil && time.Since(began) > 30*time.Second {
			said = true
			say(noNet)
			st.Detail = noNet.Error()
			writeState(st)
		}
	}
	signal.Stop(stopNow)
	if f, err := os.OpenFile(logPath, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o600); err == nil {
		fmt.Fprintln(f, tryLine, time.Now().Format("02.01.2006 15:04:05 -07:00"))
		f.Close()
	}
	err = daemon(args)
	signal.Notify(stopNow, syscall.SIGTERM, syscall.SIGINT)
	if connected.Load() {
		n = 0
	}
	if seldom.Load() {
		n = len(tries)
	}
	next := tries[min(n, len(tries)-1)]
	fmt.Printf("%v; следующая попытка через %v\n", err, next)
	if n++; connected.Load() && !seldom.Load() {
		n = 0
	}
	// the provider's line came back, or gave another address: at once
	was, _ := physicalNet()
	for till := time.Now().Add(next); time.Now().Before(till); wait(min(5*time.Second, time.Until(till))) {
		if p, err := physicalNet(); err == nil && !p.same(was) {
			n = 0
			break
		}
	}
	self, _ := os.Executable()
	signal.Ignore(syscall.SIGHUP) // as the init script starts us: a reload in between ends nothing
	os.Setenv("CSQ_TRY", strconv.Itoa(n))
	return syscall.Exec(self, append([]string{"csq-socks", "daemon"}, args...), os.Environ())
}

// clockSet: a router without a clock wakes in the past, where no certificate is good and a server with «Защита от сканеров» does not
// answer. ntpd says when it knows the time (clockHot); 3 minutes after power-on it is tried without.
func clockSet() bool {
	var i unix.Sysinfo_t
	return fileExists(clockPath) || unix.Sysinfo(&i) != nil || i.Uptime >= 180
}

// systemLines, reportMore, reportDirs, reportSaid: a router's own part of csq-socks log
func systemLines() []string {
	model, _ := os.ReadFile("/tmp/sysinfo/model")
	l := append(linuxName(), "Роутер: "+strings.TrimSpace(string(model)))
	mem, _ := os.ReadFile("/proc/meminfo")
	for _, m := range strings.Split(string(mem), "\n") {
		if strings.HasPrefix(m, "MemTotal:") || strings.HasPrefix(m, "MemAvailable:") {
			l = append(l, strings.Join(strings.Fields(m), " "))
		}
	}
	return l
}

func reportMore() map[string]string {
	out, _ := exec.Command("logread", "-e", "csq-socks").Output()
	return map[string]string{"Журнал роутера, строки csq-socks": wholeLog(out)}
}

func reportDirs() []string { return []string{"/tmp"} }

func reportSaid(name string) {
	fmt.Println("Файл в памяти роутера и пропадёт при его перезагрузке. Забрать его на компьютер (вместо 192.168.1.1 — адрес роутера):\n  scp -O root@192.168.1.1:" + name + " .")
}

func say(err error) {
	if err != nil {
		fmt.Println(err)
	}
}

func uninstall() error {
	down()
	if err := unconfigure(); err != nil {
		return err
	}
	for _, f := range []string{service, keepFile, clockHot, ifaceHot, libDir, dataDir, run, program} {
		if err := os.RemoveAll(f); err != nil {
			return err
		}
	}
	fmt.Println("csq-socks удалён: настройки роутера, ссылка и вход в VK тоже.")
	return nil
}
