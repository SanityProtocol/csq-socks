# csq-socks

[Русский](README.md) | **English**

Connect a Linux or Windows machine to a **csqtt** server (2.0.x, 2.1.x, 2.5.x or 2.6.x) from the command line: a **SOCKS5
proxy** for the programs you choose, or a **tunnel for all traffic**.

Linux x86_64, glibc 2.34+ (Ubuntu 22.04+, Debian 12+), root (sudo); or Windows 10/11 x64.

A 2.5 or 2.6 server needs no sign-in: csq-socks makes its own call as a guest, or takes the server's calls when the server
hands them out; a sign-in is asked for only when the guest is not let in. Details: `csq-socks help`.

## Linux

Install and update (`csq-socks down` first when updating a connected one):

```bash
curl -fsSL https://github.com/SanityProtocol/csq-socks/releases/latest/download/csq-socks.tar.gz | tar xz -C /tmp && sudo /tmp/csq-socks/install.sh
```

```bash
csq-socks up        # SOCKS5 proxy on 127.0.0.1:1089
csq-socks tun       # or: all traffic through the tunnel
csq-socks status    # connected or not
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
.\csq-socks down
.\csq-socks help    # the full guide (in Russian)
```

Update: `.\csq-socks down`, then unpack the new archive into the same folder, over the old one — what is saved stays.
Remove: `.\csq-socks down`, then delete the folder.

## Licence

The csq-socks scripts are MIT (`LICENSE`). The three csqtt clients in the release archives are amurcanov's csqtt (client
2.6.0 from SanityProtocol's fork, with its changes), under the PolyForm Noncommercial License — non-commercial use only
(`NOTICE`, `LICENSE-csqtt`); the licences of what the clients are built with are in `LICENSE-clients.txt`. They are not in git:
`release.sh` builds the archives from this repository plus the binaries, checked against `CLIENTS.sha256`. On Windows,
`csq-socks.exe` contains Go, gVisor and wireguard-go among others: their licences are in `LICENSE-csq-socks-exe.txt`.
On Linux the proxy `csqs-socks` is built with Go, whose licence is in `LICENSE-csqs-socks.txt`.
