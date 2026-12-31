package main

// What the common part (main.go, tun.go) asks of the system, on macOS; tun_darwin.go holds the rest of it.
//
// The user's files are in ~/.config/csq-socks, as on Linux. tun runs as root (sudo) for the user who typed it: it reads and writes them
// with that user's rights only (asOwner), and its own state and log are in /var/run/csq-socks, which only root writes and a restart of
// the Mac empties.

import (
	_ "embed"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"os/signal"
	"os/user"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"syscall"
	"time"

	"golang.org/x/sys/unix"
)

// helpText: the full guide, in Russian (csq-socks help)
//
//go:embed help-macos.txt
var helpText string

const (
	exe    = ""
	tunDir = "/var/run/csq-socks"

	helpHint       = "Справка: csq-socks help"
	clientAgain    = true // tun: a client that ended is started again
	tunNeedsAdmin  = "csq-socks tun запускается через sudo: sudo csq-socks tun"
	tunNeedsUser   = "Запустите из своей учётной записи, не из оболочки root: sudo csq-socks tun"
	upNotAsRoot    = "csq-socks up запускается без sudo: csq-socks up"
	downNeedsAdmin = "После tun отключение тоже через sudo, он снимает блокировку: sudo csq-socks down"
	signInBlocked  = "Войдите в VK, но сначала снимите блокировку прошлого tun: sudo csq-socks down, затем sudo csq-socks tun."
	upBlocked      = "Блокировка прошлого csq-socks tun всё ещё включена и не пропускает трафик: сначала выполните sudo csq-socks down."
	nowBlocked     = "Блокировка: включена — трафик закрыт до sudo csq-socks down (или до перезагрузки)"
	blockedTill    = "трафик заблокирован до sudo csq-socks down"
)

// whose the files are, and whom the client runs as when this process is root: the user behind sudo
var ownerUID, ownerGID = os.Getuid(), os.Getgid()

func elevated() bool { return os.Geteuid() == 0 }

func systemLines() []string {
	v, _ := unix.Sysctl("kern.osproductversion")
	return []string{"macOS " + v + ", " + runtime.GOARCH}
}

func setPaths() {
	self, _ := os.Executable()
	if p, err := filepath.EvalSymlinks(self); err == nil {
		self = p
	}
	exeDir = filepath.Dir(self)
	home, _ := os.UserHomeDir()
	if elevated() {
		if id := os.Getenv("SUDO_UID"); id != "" {
			if u, err := user.LookupId(id); err == nil {
				home = u.HomeDir
				ownerUID, _ = strconv.Atoi(u.Uid)
				ownerGID, _ = strconv.Atoi(u.Gid)
			}
		}
	}
	dataDir = filepath.Join(home, ".config", "csq-socks")
	placeFiles()
	if elevated() {
		// the log and the facts, for status without sudo
		given = func(path string) {
			if filepath.Dir(path) == tunDir {
				os.Lchown(path, ownerUID, ownerGID)
			}
		}
		if ownerUID != 0 {
			asOwner = asUser
		}
		theirs = func(f *os.File) { f.Chown(ownerUID, ownerGID) }
	}
	otherRun = tunDir
	if tunFiles() {
		run, otherRun = tunDir, dataDir
		logPath, factsPath = filepath.Join(run, "client.log"), filepath.Join(run, "facts.json")
	}
}

// asUser: what is done to a file under the user's home, done with the user's rights: the folders are theirs, and may lead anywhere.
// The rights are the thread's (settid), and it ends with the goroutine that locked it.
func asUser(path string, do func()) error {
	if !strings.HasPrefix(path, filepath.Dir(dataDir)) {
		do()
		return nil
	}
	c := make(chan error)
	go func() {
		runtime.LockOSThread()
		if _, _, e := syscall.Syscall(syscall.SYS_SETTID, uintptr(ownerUID), uintptr(ownerGID), 0); e != 0 {
			c <- fmt.Errorf("нет доступа к %s: %v", path, e)
			return
		}
		do()
		c <- nil
	}()
	return <-c
}

// mayRun: up is the user's, tun is root's for a user: the client never runs as root
func mayRun(mode string) error {
	switch {
	case mode != "tun" && elevated():
		return errors.New(upNotAsRoot)
	case mode == "tun" && !elevated():
		return errors.New(tunNeedsAdmin)
	case mode == "tun" && ownerUID == 0:
		return errors.New(tunNeedsUser)
	}
	return nil
}

// tunFiles: whether this command is about a tun: one that runs or blocks, or the one it starts
func tunFiles() bool {
	arg := func(i int) string {
		if i < len(os.Args) {
			return os.Args[i]
		}
		return ""
	}
	if arg(1) == "daemon" {
		return arg(2) == "tun"
	}
	s, ok := stateIn(tunDir)
	return ok && alive(s.Pid) || killSwitchOn() || arg(1) == "tun" || (arg(1) == "status" || arg(1) == "log") && tunLast()
}

// tunLast: what ran last was a tun, one that failed: status shows its log
func tunLast() bool {
	t, err := os.Stat(filepath.Join(tunDir, "client.log"))
	u, uerr := os.Stat(logPath)
	return err == nil && (uerr != nil || t.ModTime().After(u.ModTime()))
}

// ensureData makes the folders on first use, the user's closed to everyone else
func ensureData() error {
	for _, d := range []string{filepath.Dir(dataDir), dataDir} {
		var err error
		if e := asOwner(d, func() { err = os.Mkdir(d, 0o700) }); e != nil {
			err = e
		}
		if err != nil && !os.IsExist(err) {
			return fmt.Errorf("csq-socks хранит файлы в %s и не может создать эту папку: %v", dataDir, err)
		}
	}
	if run != dataDir {
		if err := os.Mkdir(run, 0o755); err != nil && !os.IsExist(err) {
			return err
		}
	}
	return nil
}

// stopOld: tun ends the user's up; Windows' own past, the rest of these: nothing here
func stopOld() {
	if run != dataDir {
		stopIn(dataDir)
	}
}
func migrate() {}
func liftOld() {}

func console() bool {
	_, err := unix.IoctlGetTermios(int(os.Stdin.Fd()), unix.TIOCGETA)
	return err == nil
}

// dropTyped: keys pressed before now answer no question
func dropTyped() {
	unix.IoctlSetPointerInt(int(os.Stdin.Fd()), unix.TIOCFLUSH, 1) // FREAD
}

// typing: the terminal made ready for a line, hidden: not showing it; until the function it gives back. nil: no terminal.
// macOS takes at most 1024 characters of a line it edits itself, and a link or a VK address can be longer: it is read unedited
// (askLine takes a Backspace out).
func typing(hidden bool) func() {
	fd := int(os.Stdin.Fd())
	was, err := unix.IoctlGetTermios(fd, unix.TIOCGETA)
	if err != nil {
		return nil
	}
	now := *was
	now.Lflag &^= unix.ICANON
	if hidden {
		now.Lflag &^= unix.ECHO
	}
	now.Cc[unix.VMIN], now.Cc[unix.VTIME] = 1, 0
	// Ctrl-C while it waits: the terminal must be as it was
	c := make(chan os.Signal, 1)
	signal.Notify(c, os.Interrupt, syscall.SIGTERM)
	back := func() { unix.IoctlSetTermios(fd, unix.TIOCSETA, was) }
	go func() {
		if _, ok := <-c; ok {
			back()
			fmt.Println()
			os.Exit(130)
		}
	}()
	unix.IoctlSetTermios(fd, unix.TIOCSETA, &now)
	return func() {
		signal.Stop(c)
		close(c)
		back()
	}
}

// alive: the pid runs this very program (a reused pid is someone else's), and has not ended waiting for its parent to notice
func alive(pid int) bool {
	if pid <= 0 {
		return false
	}
	p, err := unix.SysctlKinfoProc("kern.proc.pid", pid)
	if err != nil || p.Proc.P_pid != int32(pid) || p.Proc.P_stat == 5 { // SZOMB
		return false
	}
	self, _ := os.Executable()
	name := filepath.Base(self)
	return unix.ByteSliceToString(p.Proc.P_comm[:]) == name[:min(len(name), 16)]
}

// startDetached: its own session: a closed terminal does not end it
func startDetached(self string, args ...string) (int, error) {
	cmd := exec.Command(self, args...)
	cmd.Dir = "/"
	cmd.SysProcAttr = &syscall.SysProcAttr{Setsid: true}
	if err := cmd.Start(); err != nil {
		return 0, err
	}
	pid := cmd.Process.Pid
	cmd.Process.Release()
	return pid, nil
}

// onStop: stop runs once askStop asks this process
func onStop(stop func()) {
	c := make(chan os.Signal, 1)
	signal.Notify(c, syscall.SIGTERM)
	go func() {
		<-c
		stop()
	}()
}

// askStop: false when pid cannot be asked
func askStop(pid int) bool { return syscall.Kill(pid, syscall.SIGTERM) == nil }

func killPid(pid int) {
	if !alive(pid) {
		return
	}
	syscall.Kill(pid, syscall.SIGKILL) // the client sees its parent gone, the interface goes with us
	for i := 0; i < 50 && alive(pid); i++ {
		time.Sleep(100 * time.Millisecond)
	}
}

// holdClient: the client ends by itself when its parent is gone (it looks every 2 s, and its stdin closes). A run as root starts it as
// the user, in the group tun's rules let out.
func holdClient(cmd *exec.Cmd) (func(), error) {
	// a terminal's 256 open files are few for direct routes, one or two a connection. Go raised its own limit at the start; set by
	// hand, the same number passes on to what it starts
	var l syscall.Rlimit
	if syscall.Getrlimit(syscall.RLIMIT_NOFILE, &l) == nil {
		syscall.Setrlimit(syscall.RLIMIT_NOFILE, &l)
	}
	if elevated() {
		cmd.SysProcAttr = &syscall.SysProcAttr{Credential: &syscall.Credential{Uid: uint32(ownerUID), Gid: coreGroup}}
	}
	return func() {}, nil
}
