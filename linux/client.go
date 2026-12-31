package main

// csq-socks (the script) on Linux asks this program for everything a csqtt 2.6.1 server's owner decides, by the same code as the
// Windows daemon (../app/controls.go, notices.go):
//
//	csqs-socks plan CFG             how the next run connects, a line each: way= owners= dns= rested= lan= need=
//	csqs-socks say CFG RUN WHAT     what the user reads: up | status | stop | need | way | lan | set FLAG…; exit: "no" when a site would not say
//	                                the tunnel's address
//	csqs-socks stuck CFG WHY        no run can start on the way the owner fixed (sign-in | links): the user's own acts
//	csqs-socks client …             the 2.6.1 core's parent for one run (runClient)
//	csqs-socks log VER CFG RUN LOG  the file of csq-socks log (report.go); what status prints comes on stdin
//
// CFG: the user's ~/.config/csq-socks; RUN: a directory of the user's for this run's facts.json.

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"syscall"
	"time"
)

var optPath string // opts.go's

type files struct{ cfg, run string }

func (f files) owner() string   { return filepath.Join(f.cfg, "owner.json") }
func (f files) notices() string { return filepath.Join(f.cfg, "messages.json") }
func (f files) facts() string   { return filepath.Join(f.run, "facts.json") }

func (f files) load() (c conn, s settings, o owner, tok vkToken) {
	optPath = filepath.Join(f.cfg, "settings.json")
	read := func(name string, v any) {
		if b, err := os.ReadFile(filepath.Join(f.cfg, name)); err == nil {
			json.Unmarshal(b, v)
		}
	}
	read("conn.json", &c)
	read("vk.json", &tok)
	return c, loadOpts().eff(), loadOwnerFor(f.owner(), c, tok.Token != ""), tok
}

func (f files) readFacts() (v facts) {
	if b, err := os.ReadFile(f.facts()); err == nil {
		json.Unmarshal(b, &v)
	}
	return v
}

func envStreams() int {
	n, _ := strconv.Atoi(os.Getenv("N"))
	return n
}

func command(args []string) error {
	usage := errors.New("usage: csqs-socks plan CFG | say CFG RUN WHAT | stuck CFG WHY | client … | log VER CFG RUN LOG")
	if len(args) < 2 {
		return usage
	}
	f := files{cfg: args[1]}
	switch args[0] {
	case "plan":
		c, s, o, tok := f.load()
		p := makePlan(c, s, o, envStreams(), os.Getenv("DNS"), tok.Token != "", "")
		rested := ""
		if p.PlainDNS {
			rested = firstNonEmpty(os.Getenv("DNS"), s.DNS)
		}
		fmt.Printf("way=%s\nowners=%t\ndns=%s\nrested=%s\nlan=%t\nneed=%s\n", p.Way, p.OwnersWay, p.DNS, rested, p.LAN, p.Need)
		return nil
	case "stuck":
		if len(args) != 3 || args[2] != stuckSignIn && args[2] != stuckLinks {
			return usage
		}
		c, _, _, _ := f.load()
		o := loadOwner(f.owner(), c)
		o.Stuck = args[2]
		return saveOwner(f.owner(), o)
	case "say":
		if len(args) < 4 {
			return usage
		}
		f.run = args[2]
		return f.say(args[3], args[4:])
	case "client":
		return runClient(args[1:])
	case "log":
		if len(args) != 5 {
			return usage
		}
		f = files{cfg: args[2], run: args[3]}
		status, err := io.ReadAll(os.Stdin)
		if err != nil {
			return err
		}
		more := map[string]string{}
		for name, title := range map[string]string{"socks.log": "Прокси", "tunfd.log": "Интерфейс туннеля"} {
			if b, err := os.ReadFile(filepath.Join(filepath.Dir(args[4]), name)); err == nil {
				more[title] = wholeLog(b)
			}
		}
		home, _ := os.UserHomeDir()
		_, err = saveReport(args[1], f.cfg, f.readFacts(), append(linuxName(), runtime.GOARCH), string(status), []string{args[4], lastLog(args[4])}, more, []string{".", home, os.TempDir()})
		return err
	}
	return usage
}

func (f files) say(what string, args []string) error {
	c, s, o, tok := f.load()
	if c.Line != "2.5" {
		return nil
	}
	out := []string{}
	switch what {
	case "up":
		v := heardFacts(f.readFacts)
		_, _, o, _ = f.load()
		out = append(reportLines(s, o, v, true), showNotices(f.notices(), c, false, time.Now())...)
	case "status":
		out = append(reportLines(s, o, f.readFacts(), len(args) > 0 && args[0] == "live"), showNotices(f.notices(), c, true, time.Now())...)
	case "stop":
		if t := f.readFacts().stopText(); t != "" {
			out = append(out, t)
		}
	case "need":
		p := makePlan(c, s, o, envStreams(), os.Getenv("DNS"), tok.Token != "", "")
		if p.Need != "" {
			out = append(out, needLine(p))
		}
	case "way":
		if o.Calls != "" && s.Calls == "" {
			out = append(out, otherWayLine(o))
		}
	case "lan":
		out = append(out, lanLine)
	case "exit":
		if !f.readFacts().exitShown() {
			out = append(out, "no")
		}
	case "set":
		out = setLines(o, f.readFacts(), args)
	default:
		return errors.New("csqs-socks say: " + what)
	}
	for _, l := range out {
		fmt.Println(l)
	}
	return nil
}

// networkDNS: the DNS servers of the network this computer is in, looked up before tun gives the system its own
func networkDNS() []string {
	b, _ := os.ReadFile("/etc/resolv.conf")
	list := nameservers(string(b))
	if len(list) > 0 && !strings.HasPrefix(list[0], "127.") {
		return list
	}
	// systemd-resolved's own address: it knows those of each interface
	say := func(name string, args ...string) string {
		ctx, end := context.WithTimeout(context.Background(), 3*time.Second)
		defer end()
		out, _ := exec.CommandContext(ctx, name, args...).Output()
		return string(out)
	}
	_, route, _ := strings.Cut(say("ip", "-4", "route", "show", "default", "table", "main"), " dev ")
	if iface, _, _ := strings.Cut(route, " "); iface != "" {
		if of := linkDNS(say("resolvectl", "dns", iface)); len(of) > 0 {
			return of
		}
	}
	return list // a DNS program of this computer's own, and what the file names beside it
}

// runClient: csqs-socks client CFG RUN WAY BIN CORE_UID CORE_GID UID GID ARG… — starts the 2.6.1 core BIN as CORE_UID (the user; in
// tun the system user csqs), then gives up root for the user's own rights, so the files it writes are the user's. It holds
// the core's stdin (a core that reports events stops when it closes), reads its output, writes what is no event to its own (the
// log), and stays its parent: the core stops when its parent goes. The password and the VK token go in the environment and
// stdin, never in an argument.
func runClient(args []string) error {
	if len(args) < 8 {
		return errors.New("usage: csqs-socks client CFG RUN WAY BIN CORE_UID CORE_GID UID GID ARG…")
	}
	runtime.LockOSThread() // Pdeathsig follows the thread that started the core
	f := files{cfg: args[0], run: args[1]}
	var id [4]int
	for i := range id {
		n, err := strconv.Atoi(args[4+i])
		if err != nil {
			return err
		}
		id[i] = n
	}
	c, s, o, tok := f.load()
	key, err := os.ReadFile(filepath.Join(f.cfg, "device-key"))
	if err != nil {
		return err
	}
	p := makePlan(c, s, o, envStreams(), os.Getenv("DNS"), tok.Token != "", args[2])
	rested := ""
	if p.PlainDNS {
		rested = firstNonEmpty(os.Getenv("DNS"), s.DNS)
	}
	cmd := exec.Command(args[3], append(append(p.args(), p.dnsArgs(networkDNS)...), args[8:]...)...)
	cmd.Env = append(append(os.Environ(), "CSQTT_PASSWORD="+c.Password), p.env(strings.TrimSpace(string(key)))...)
	cmd.SysProcAttr = &syscall.SysProcAttr{Pdeathsig: syscall.SIGKILL}
	root := os.Getuid() == 0
	if root {
		cmd.SysProcAttr.Credential = &syscall.Credential{Uid: uint32(id[0]), Gid: uint32(id[1])}
	}
	stdin, err := cmd.StdinPipe()
	if err != nil {
		return err
	}
	out, err := cmd.StdoutPipe()
	if err != nil {
		return err
	}
	cmd.Stderr = cmd.Stdout // one pipe: the lines stay in their order
	if err := cmd.Start(); err != nil {
		return err
	}
	if root {
		if err := errors.Join(syscall.Setgroups(nil), syscall.Setgid(id[3]), syscall.Setuid(id[2])); err != nil {
			return err
		}
	}
	say := func(l string) { fmt.Println(l) }
	send := make(chan string, 64)
	go func() {
		io.WriteString(stdin, p.boot(tok))
		for l := range send {
			io.WriteString(stdin, l+"\n")
		}
	}()
	stop := make(chan struct{}, 1)
	t := newTracker(f.owner(), f.notices(), c, say, func(v facts) {
		b, _ := json.Marshal(v)
		if err := replaceFile(f.facts(), append(b, '\n')); err != nil {
			say("[csq-socks] " + err.Error())
		}
		if v.Stop != "" {
			select {
			case stop <- struct{}{}:
			default:
			}
		}
	})
	t.process(func(l string) { send <- l }, o, p.DNS, rested)
	go t.follow()
	go func() {
		<-stop
		send <- "STOP"
		time.Sleep(5 * time.Second)
		say("клиент остановлен: сервер отказал")
		os.Exit(1) // the core goes with this process
	}()
	eachLine(out, func(l string) {
		if !t.line(l) {
			say(l)
		}
	})
	cmd.Wait()
	say(fmt.Sprintf("клиент завершился, код %d", cmd.ProcessState.ExitCode()))
	return nil
}
