#!/bin/bash
# Build the release archives: dist/csq-socks.tar.gz (Linux) and dist/csq-socks-windows.zip, this repository's files
# plus what is not in git — client-2.0.0, client-2.1.9, client-2.6.0, their .exe and wintun.dll next to this
# script, matching CLIENTS.sha256 — and windows/csq-socks.exe and linux/csqs-socks, built here (Go in docker).
set -eu
cd "$(dirname "$0")"
sha256sum -c --quiet CLIENTS.sha256 || { echo "the client binaries are missing or do not match CLIENTS.sha256"; exit 1; }
# csq-socks.exe is built from vendored modules with source/gvisor-tcp-undo.patch applied to gVisor's TCP (the patch must
# apply exactly: git apply takes no fuzz); windows/vendor is removed again whether the build passes or not. Beside it,
# windows/LICENSE-csq-socks-exe.txt collects the licences of everything compiled into the exe: Go itself and each vendored
# module (a module without a LICENSE or COPYING file stops the build).
# linux/csqs-socks (up's SOCKS server on Linux) is linux/main.go with windows/socks.go and windows/resolve.go, static
# (CGO_ENABLED=0) and the standard library only — the build stops if `go version -m` names any module — so its licence,
# linux/LICENSE-csqs-socks.txt, is Go's.
rm -rf windows/vendor windows/csq-socks.exe windows/LICENSE-csq-socks-exe.txt linux/csqs-socks linux/LICENSE-csqs-socks.txt
docker run --rm -v "$PWD/windows:/w" -v "$PWD/linux:/l" -v "$PWD/source/gvisor-tcp-undo.patch:/gvisor.patch:ro" -v "$HOME/.cache/csq-socks-go:/gomod" \
  -e GOMODCACHE=/gomod -e GOPATH=/tmp/gopath -e GOCACHE=/gomod/.buildcache -e GOOS=windows -e GOARCH=amd64 -e CGO_ENABLED=0 \
  -w /w -u "$(id -u):$(id -g)" -e HOME=/tmp golang:1.27.1-bookworm sh -ec '
    trap "rm -rf /w/vendor" EXIT
    go mod vendor
    (cd vendor/gvisor.dev/gvisor && git apply -p1 /gvisor.patch)
    grep -q "func (s \*sender) saveUndo" vendor/gvisor.dev/gvisor/pkg/tcpip/transport/tcp/snd.go
    go build -mod=vendor -trimpath -ldflags="-s -w" -o csq-socks.exe .
    {
      echo "csq-socks.exe is built with Go and the Go modules below; each one'"'"'s licence follows."
      echo "gvisor.dev/gvisor is changed by source/gvisor-tcp-undo.patch (see NOTICE)."
      g=$(go env GOROOT); echo; echo "==== Go $(go env GOVERSION) (standard library and runtime): LICENSE and PATENTS"; echo
      cat "$g/LICENSE"; echo; cat "$g/PATENTS"
      for m in $(sed -n "s/^# \([^ ]*\) \([^ ]*\)$/\1@\2/p" vendor/modules.txt); do
        d=vendor/${m%@*}; f=$(ls "$d/LICENSE" "$d/COPYING" 2>/dev/null | head -1)
        [ -n "$f" ] || { echo "no licence file for $m" >&2; exit 1; }
        echo; echo "==== $m: ${f##*/}"; echo; cat "$f"
      done
    } > LICENSE-csq-socks-exe.txt
    mkdir /tmp/linux && cp /l/main.go /l/go.mod socks.go resolve.go /tmp/linux/
    (cd /tmp/linux && GOOS=linux go build -trimpath -ldflags="-s -w" -o /l/csqs-socks .)
    if go version -m /l/csqs-socks | grep -q "^[[:space:]]*dep[[:space:]]"; then echo "csqs-socks links a module" >&2; exit 1; fi
    {
      echo "csqs-socks is built with Go and its standard library only; Go'"'"'s licence follows."
      g=$(go env GOROOT); echo; echo "==== Go $(go env GOVERSION) (standard library and runtime): LICENSE and PATENTS"; echo
      cat "$g/LICENSE"; echo; cat "$g/PATENTS"
    } > /l/LICENSE-csqs-socks.txt'
grep -q "const version = \"$(cat VERSION)\"" windows/main.go || { echo "windows/main.go's version is not $(cat VERSION)"; exit 1; }
# LICENSE-clients.txt (./clients-licences.sh) must list the client NOTICE names: the same rust-client tree
t=$(grep -o 'rust-client (tree [0-9a-f]*' NOTICE | grep -o '[0-9a-f]*$') || { echo "NOTICE names no rust-client tree"; exit 1; }
grep -q "rust-client tree $t" LICENSE-clients.txt 2>/dev/null || { echo "LICENSE-clients.txt is missing or not made from rust-client tree $t (NOTICE): run ./clients-licences.sh"; exit 1; }
files=(csq-socks install.sh link.py tunfd.py linux/csqs-socks linux/LICENSE-csqs-socks.txt help.txt client-2.6.0 client-2.1.9 client-2.0.0
       README.md README.en.md LICENSE LICENSE-csqtt LICENSE-clients.txt NOTICE VERSION CLIENTS.sha256 source/client-2.0.0.patch)
rm -rf dist; mkdir -p dist/csq-socks/source
for f in "${files[@]}"; do cp -p "$f" "dist/csq-socks/${f#linux/}"; done
(cd dist/csq-socks && sha256sum $(printf '%s\n' "${files[@]}" | sed 's|^linux/||') > SHA256SUMS)
tar czf dist/csq-socks.tar.gz -C dist --owner=0 --group=0 --sort=name csq-socks
win=(windows/csq-socks.exe windows/LICENSE-csq-socks-exe.txt client-2.6.0.exe client-2.1.9.exe client-2.0.0.exe wintun.dll README.md README.en.md
     LICENSE LICENSE-csqtt LICENSE-clients.txt LICENSE-wintun.txt NOTICE VERSION CLIENTS.sha256 source/client-2.6.0-windows-bind-ip.patch
     source/client-2.1.9-windows-bind-ip.patch source/client-2.0.0.patch source/client-2.0.0-windows-bind-ip.patch source/gvisor-tcp-undo.patch)
mkdir -p dist/csq-socks-windows/source
for f in "${win[@]}"; do cp -p "$f" "dist/csq-socks-windows/${f#windows/}"; done
(cd dist/csq-socks-windows && sha256sum $(printf '%s\n' "${win[@]}" | sed 's|^windows/||') > SHA256SUMS)
(cd dist && rm -f csq-socks-windows.zip && python3 -I -c 'import os, sys, zipfile
z = zipfile.ZipFile(sys.argv[1], "w", zipfile.ZIP_DEFLATED)
for d, _, fs in sorted(os.walk("csq-socks-windows")):
    for f in sorted(fs): z.write(os.path.join(d, f))' csq-socks-windows.zip)
(cd dist && sha256sum csq-socks.tar.gz > csq-socks.tar.gz.sha256 && sha256sum csq-socks-windows.zip > csq-socks-windows.zip.sha256)
echo "csq-socks $(cat VERSION): dist/csq-socks.tar.gz, dist/csq-socks-windows.zip"; cat dist/*.sha256
