#!/usr/bin/env python3
# TUN-fd helper for csq-socks (from the csqtt sidecar kit). Opens /dev/net/tun (IFF_TUN|IFF_NO_PI), assigns the
# TUNCONF address, brings the device up, connects to the client's abstract UDS (--tun-uds) and hands it the
# fd via SCM_RIGHTS, then exits: the client's received fd is the same open file, which keeps the device and its
# addresses alive, and every bundled client (2.0.0, 2.1.9, 2.5.3) holds it for its whole run.
# --hold (csq-socks tun): instead of exiting it becomes `sleep infinity` holding the fd, so the device stays up and
# carrying when the client is gone — its routes and per-link DNS stay with it, and traffic goes nowhere until down.
#   usage: tunfd.py [--hold] <uds_abstract_name> <tun_ifname> <addr/cidr> [extra_addr/32 ...]
import array, fcntl, os, socket, struct, subprocess, sys, time

TUNSETIFF = 0x400454CA
IFF_TUN = 0x0001
IFF_NO_PI = 0x1000

hold = sys.argv[1:2] == ["--hold"]
args = sys.argv[2:] if hold else sys.argv[1:]
uds, ifname, addr = args[0], args[1], args[2]
extras = args[3:]

tun = os.open("/dev/net/tun", os.O_RDWR)
ifr = struct.pack("16sH", ifname.encode(), IFF_TUN | IFF_NO_PI)
fcntl.ioctl(tun, TUNSETIFF, ifr)

subprocess.check_call(["ip", "addr", "add", addr, "dev", ifname])
for e in extras:
    subprocess.check_call(["ip", "addr", "add", e, "dev", ifname])
subprocess.check_call(["ip", "link", "set", ifname, "up"])

# Connect to the client's abstract UDS listener and send the fd. Retry: the client may not have bound yet.
s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
deadline = time.time() + 15
while True:
    try:
        s.connect("\0" + uds)
        break
    except (FileNotFoundError, ConnectionRefusedError, OSError):
        if time.time() > deadline:
            print("tunfd: could not connect to UDS", uds, file=sys.stderr)
            sys.exit(1)
        time.sleep(0.2)

s.sendmsg([b"\x01"], [(socket.SOL_SOCKET, socket.SCM_RIGHTS, array.array("i", [tun]))])
s.settimeout(5)   # 2.1.9 and 2.5.3 answer one byte, 2.0.0 just closes: either ends the wait
try:
    ack = s.recv(1)
    print("tunfd: sent fd for", ifname, addr, "ack=", ack, flush=True)
except OSError:
    print("tunfd: sent fd (no ack read)", flush=True)

if hold:   # the same open file as the client's: the interpreter goes, the fd stays (RSS about 1.5 MB instead of 11)
    s.close()
    os.set_inheritable(tun, True)
    os.execvp("sleep", ["sleep", "infinity"])
