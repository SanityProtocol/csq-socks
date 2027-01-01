# csq-socks

[Русский](README.md) | **English**

Connect a Linux, Windows or macOS machine to a **csqtt** server (2.0.x, 2.1.x, 2.5.x or 2.6.x) from the command line: a **SOCKS5
proxy** for the programs you choose, or a **tunnel for all traffic**.

Linux x86_64, glibc 2.34+ (Ubuntu 22.04+, Debian 12+), root (sudo); Windows 10/11 x64; or macOS 13+, Apple silicon or
Intel.

There is also a **version for a home router with OpenWrt**: the whole home goes through the tunnel, with nothing to install on TVs and consoles.

A 2.5 or 2.6 server needs no sign-in: csq-socks makes its own call as a guest, or takes the server's calls when the server
hands them out; a sign-in is asked for only when the guest is not let in. The routes, calls, streams, DNS and device limit that a 2.6.1
server's owner sets are followed and shown. Details: `csq-socks help`.

If the server's owner sends some sites past the tunnel, Russian ones for example, they open directly, from your ordinary address. To
turn this off: `csq-socks set -routes off`. Routes the owner has locked cannot be turned off.

## Linux

Install and update (`csq-socks down` first when updating a connected one):

```bash
curl -fsSL https://github.com/SanityProtocol/csq-socks/releases/latest/download/csq-socks.tar.gz | tar xz -C /tmp && sudo /tmp/csq-socks/install.sh
```

```bash
csq-socks up        # SOCKS5 proxy on 127.0.0.1:1089
csq-socks tun       # or: all traffic through the tunnel
csq-socks status    # connected or not
csq-socks log       # a file without your data, for whoever helps you
csq-socks down      # disconnect
csq-socks help      # the full guide (in Russian)
```

The first time, `up` or `tun` asks for everything a connection needs and shows the steps on the screen.
Remove: `sudo /opt/csq-socks/install.sh uninstall`.

## Windows

Download `csq-socks-windows.zip` from [Releases](https://github.com/SanityProtocol/csq-socks/releases), unpack it
anywhere and run it from a terminal in that folder — nothing to install:

```powershell
.\csq-socks up      # SOCKS5 proxy on 127.0.0.1:1089
.\csq-socks tun     # or: all traffic through the tunnel (from an admin terminal)
.\csq-socks status
.\csq-socks log     # a file without your data, for whoever helps you
.\csq-socks down
.\csq-socks help    # the full guide (in Russian)
```

Update: `.\csq-socks down`, then unpack the new archive into the same folder, over the old one — what is saved stays.
Remove: `.\csq-socks down`, then delete the folder.

## macOS

Install and update, in Terminal (`sudo csq-socks down` first when updating a connected one); it asks for your Mac's password:

```bash
d=$(mktemp -d) && curl -fsSL https://github.com/SanityProtocol/csq-socks/releases/latest/download/csq-socks-macos-$(uname -m).tar.gz | tar xz -C "$d" && sudo "$d/csq-socks-macos/install.sh"
```

```bash
csq-socks up          # SOCKS5 proxy on 127.0.0.1:1089
sudo csq-socks tun    # or: all traffic through the tunnel
csq-socks status      # connected or not
csq-socks log         # a file without your data, for whoever helps you
csq-socks down        # disconnect (after tun: sudo csq-socks down)
csq-socks help        # the full guide (in Russian)
```

Install it with this line rather than through a browser: macOS does not open an unsigned program a browser downloaded.
Remove: `sudo /opt/csq-socks/install.sh uninstall`.

## OpenWrt router

It needs OpenWrt 22.03 or newer, an ARM (arm64, ARMv7 with VFP, or Cortex-A7) or x86-64 processor,
20 MB of free space, 128 MB of memory and a csqtt 2.5 or 2.6 server. MIPS routers are not supported.

Install and update, on the router over SSH:

```sh
wget -O /tmp/csq.sh https://github.com/SanityProtocol/csq-socks/releases/latest/download/csq-socks-openwrt.sh && sh /tmp/csq.sh
```

```sh
csq-socks tun         # the whole home through the tunnel
csq-socks up          # or: only the interface csqtt0, for Podkop, PBR or sing-box
csq-socks status      # working or not
csq-socks log         # a file without your data, for whoever helps you
csq-socks down        # disconnect
csq-socks help        # the full guide (in Russian)
csq-socks uninstall   # remove
```

The tunnel comes back by itself after the router restarts. While the tunnel is down the home uses the provider's ordinary internet;
`csq-socks set -fallback block` leaves it without internet instead.

You can also reach a computer, camera or network drive at home from elsewhere, through the same server. This needs csqtt 2.6.1 or newer
run by swgPanel: the server's owner names your home network in the panel, and you allow it on the router with
`csq-socks set -networks on`. The home stays closed until you do; `csq-socks set -networks off` closes it again.

## Licence

The csq-socks scripts are MIT (`LICENSE`). The three csqtt clients in the release archives are amurcanov's csqtt (client
2.6.1 from SanityProtocol's fork, with its changes), under the PolyForm Noncommercial License — non-commercial use only
(`NOTICE`, `LICENSE-csqtt`); the licences of what the clients are built with are in `LICENSE-clients.txt`. They are not in git:
`release.sh` builds the archives from this repository plus the binaries, checked against `CLIENTS.sha256`. On Windows,
`csq-socks.exe` contains Go, gVisor and wireguard-go among others: their licences are in `LICENSE-csq-socks-exe.txt`; on macOS
`csq-socks` does too: `LICENSE-csq-socks.txt`.
On Linux the proxy `csqs-socks` is built with Go, whose licence is in `LICENSE-csqs-socks.txt`.
On a router all the licence texts are in `/usr/libexec/csq-socks`.
