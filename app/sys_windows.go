package main

// What the common part (main.go, tun.go) asks of the system, on Windows; tun_windows.go and paths_windows.go hold the rest of it.

import (
	_ "embed"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"syscall"
	"unsafe"

	"golang.org/x/sys/windows"
)

// helpText: the full guide, in Russian (csq-socks help)
//
//go:embed help.txt
var helpText string

const (
	exe = ".exe"

	helpHint       = "Справка: .\\csq-socks help"
	clientAgain    = false // tun: a client that ended is started again on another network only
	tunNeedsAdmin  = "csq-socks tun запускается из терминала администратора («Запуск от имени администратора» или sudo в Windows)."
	downNeedsAdmin = "После tun csq-socks down запускается из терминала администратора: он снимает блокировку."
	signInBlocked  = "Войдите в VK, но сначала снимите блокировку прошлого tun: csq-socks down, затем csq-socks tun."
	upBlocked      = "Блокировка прошлого csq-socks tun всё ещё включена и не пропускает трафик: сначала выполните csq-socks down из терминала администратора."
	nowBlocked     = "Блокировка: включена — трафик закрыт до csq-socks down (из терминала администратора)"
	blockedTill    = "трафик заблокирован до csq-socks down"
)

func systemLines() []string {
	v := windows.RtlGetVersion()
	return []string{fmt.Sprintf("Windows %d.%d.%d, %s", v.MajorVersion, v.MinorVersion, v.BuildNumber, runtime.GOARCH)}
}

func elevated() bool {
	return windows.GetCurrentProcessToken().IsElevated()
}

func console() bool {
	var mode uint32
	return windows.GetConsoleMode(windows.Handle(os.Stdin.Fd()), &mode) == nil
}

// dropTyped: keys pressed before now answer no question
func dropTyped() {
	windows.FlushConsoleInputBuffer(windows.Handle(os.Stdin.Fd()))
}

// typing: the console made ready for a line, hidden: not showing it; until the function it gives back. nil: nothing to do
func typing(hidden bool) func() {
	h := windows.Handle(os.Stdin.Fd())
	var mode uint32
	if !hidden || windows.GetConsoleMode(h, &mode) != nil {
		return nil
	}
	windows.SetConsoleMode(h, mode&^windows.ENABLE_ECHO_INPUT)
	return func() { windows.SetConsoleMode(h, mode) }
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

// startDetached: its own process, no console, out of the job a terminal or an ssh session puts this one in
func startDetached(self string, args ...string) (int, error) {
	flags := uint32(windows.DETACHED_PROCESS | windows.CREATE_NEW_PROCESS_GROUP)
	cmd := exec.Command(self, args...)
	cmd.Dir = exeDir
	cmd.SysProcAttr = &syscall.SysProcAttr{CreationFlags: flags | windows.CREATE_BREAKAWAY_FROM_JOB}
	if err := cmd.Start(); err != nil {
		cmd = exec.Command(self, args...)
		cmd.Dir = exeDir
		cmd.SysProcAttr = &syscall.SysProcAttr{CreationFlags: flags}
		if err := cmd.Start(); err != nil {
			return 0, err
		}
	}
	pid := cmd.Process.Pid
	cmd.Process.Release()
	return pid, nil
}

func stopEventName(pid int) string {
	return fmt.Sprintf(`Local\csq-socks-stop-%d`, pid)
}

// onStop: stop runs once askStop asks this process
func onStop(stop func()) {
	if ev, err := windows.CreateEvent(nil, 1, 0, windows.StringToUTF16Ptr(stopEventName(os.Getpid()))); err == nil {
		go func() {
			windows.WaitForSingleObject(ev, windows.INFINITE)
			stop()
		}()
	}
}

// askStop: false when pid cannot be asked
func askStop(pid int) bool {
	ev, err := windows.OpenEvent(windows.EVENT_MODIFY_STATE, false, windows.StringToUTF16Ptr(stopEventName(pid)))
	if err != nil {
		return false
	}
	windows.SetEvent(ev)
	windows.CloseHandle(ev)
	return true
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

// holdClient: before cmd starts, and the function it gives back right after: cmd goes when this process goes
func holdClient(cmd *exec.Cmd) (func(), error) {
	job, err := killOnClose()
	if err != nil {
		return nil, fmt.Errorf("Объект задания: %v", err)
	}
	cmd.SysProcAttr = &syscall.SysProcAttr{CreationFlags: windows.CREATE_NO_WINDOW}
	return func() {
		if h, err := windows.OpenProcess(windows.PROCESS_SET_QUOTA|windows.PROCESS_TERMINATE, false, uint32(cmd.Process.Pid)); err == nil {
			windows.AssignProcessToJobObject(job, h)
			windows.CloseHandle(h)
		}
	}, nil
}

// mayRun: whether this command may connect that way, as the user it runs as
func mayRun(mode string) error {
	if mode == "tun" && !elevated() {
		return errors.New(tunNeedsAdmin)
	}
	return nil
}
