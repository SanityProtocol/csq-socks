#!/bin/bash
# Build the release archives: dist/csq-socks.tar.gz (Linux), dist/csq-socks-windows.zip and dist/csq-socks-macos-arm64.tar.gz and
# -x86_64.tar.gz, this repository's files plus what is not in git — client-2.0.0, client-2.1.9, client-2.6.1, their .exe,
# -macos-arm64 and -macos-x86_64, and wintun.dll next to this script, matching CLIENTS.sha256 — and app/csq-socks.exe, app's
# programs for macOS and linux/csqs-socks, built here (Go in docker; its linker signs the Apple silicon program ad hoc).
# For routers openwrt/pack.sh adds dist/csq-socks-openwrt.sh, the installer, and the archives it downloads, with
# client-2.6.1-openwrt-amd64, -arm64, -armv7 and -armv7sf.
set -eu
cd "$(dirname "$0")"
sha256sum -c --quiet CLIENTS.sha256 || { echo "the client binaries are missing or do not match CLIENTS.sha256"; exit 1; }
# csq-socks names the network's DNS to every 2.6.1 client: one built before csqtt 8f20eceb stops at the option it does not know, and «С сервера» never starts
new=$(awk '$2 ~ /^client-2\.6\.1/ {print $2}' CLIENTS.sha256); [ -n "$new" ] || { echo "CLIENTS.sha256 names no client-2.6.1"; exit 1; }
for f in $new; do grep -aq network-dns "$f" || { echo "$f does not know --network-dns: it is older than csq-socks needs"; exit 1; }; done
# csq-socks.exe and macOS' csq-socks are built from vendored modules with source/gvisor-tcp-undo.patch applied to gVisor's TCP (the patch must
# apply exactly: git apply takes no fuzz); app/vendor is removed again whether the build passes or not. Beside it,
# app/LICENSE-csq-socks-exe.txt collects the licences of everything compiled into the exe: Go itself and each vendored
# module (a module without a LICENSE or COPYING file stops the build).
# linux/csqs-socks (up's SOCKS server on Linux, and the 2.6.1 core's parent) is linux/*.go with the files of app/ that
# both systems share (the cp below), static (CGO_ENABLED=0) and the standard library only — the build stops if
# `go version -m` names any module — so its licence, linux/LICENSE-csqs-socks.txt, is Go's.
rm -rf app/vendor app/csq-socks.exe app/csq-socks-macos-* app/LICENSE-csq-socks-exe.txt linux/csqs-socks linux/LICENSE-csqs-socks.txt
docker run --rm -v "$PWD/app:/w" -v "$PWD/linux:/l" -v "$PWD/source/gvisor-tcp-undo.patch:/gvisor.patch:ro" -v "$HOME/.cache/csq-socks-go:/gomod" \
  -e GOMODCACHE=/gomod -e GOPATH=/tmp/gopath -e GOCACHE=/gomod/.buildcache -e GOOS=windows -e GOARCH=amd64 -e CGO_ENABLED=0 \
  -w /w -u "$(id -u):$(id -g)" -e HOME=/tmp golang:1.27.1-bookworm sh -ec '
    trap "rm -rf /w/vendor" EXIT
    go mod vendor
    (cd vendor/gvisor.dev/gvisor && git apply -p1 /gvisor.patch)
    grep -q "func (s \*sender) saveUndo" vendor/gvisor.dev/gvisor/pkg/tcpip/transport/tcp/snd.go
    go build -mod=vendor -trimpath -ldflags="-s -w" -o csq-socks.exe .
    GOOS=darwin GOARCH=arm64 go build -mod=vendor -trimpath -ldflags="-s -w" -o csq-socks-macos-arm64 .
    GOOS=darwin GOARCH=amd64 go build -mod=vendor -trimpath -ldflags="-s -w" -o csq-socks-macos-x86_64 .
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
    mkdir /tmp/linux && cp /l/*.go /l/go.mod socks.go resolve.go opts.go link.go controls.go notices.go report.go /tmp/linux/
    (cd /tmp/linux && GOOS=linux go build -trimpath -ldflags="-s -w" -o /l/csqs-socks .)
    if go version -m /l/csqs-socks | grep -q "^[[:space:]]*dep[[:space:]]"; then echo "csqs-socks links a module" >&2; exit 1; fi
    {
      echo "csqs-socks is built with Go and its standard library only; Go'"'"'s licence follows."
      g=$(go env GOROOT); echo; echo "==== Go $(go env GOVERSION) (standard library and runtime): LICENSE and PATENTS"; echo
      cat "$g/LICENSE"; echo; cat "$g/PATENTS"
    } > /l/LICENSE-csqs-socks.txt'
grep -q "const version = \"$(cat VERSION)\"" app/main.go || { echo "app/main.go's version is not $(cat VERSION)"; exit 1; }
# LICENSE-clients.txt (./clients-licences.sh) must list the client NOTICE names: the same rust-client tree
t=$(grep -o 'rust-client (tree [0-9a-f]*' NOTICE | grep -o '[0-9a-f]*$') || { echo "NOTICE names no rust-client tree"; exit 1; }
grep -q "rust-client tree $t" LICENSE-clients.txt 2>/dev/null || { echo "LICENSE-clients.txt is missing or not made from rust-client tree $t (NOTICE): run ./clients-licences.sh"; exit 1; }
files=(csq-socks install.sh link.py tunfd.py linux/csqs-socks linux/LICENSE-csqs-socks.txt help.txt client-2.6.1 client-2.1.9 client-2.0.0
       README.md README.en.md LICENSE LICENSE-csqtt LICENSE-clients.txt NOTICE VERSION CLIENTS.sha256 source/client-2.0.0.patch)
rm -rf dist; mkdir -p dist/csq-socks/source
for f in "${files[@]}"; do cp -p "$f" "dist/csq-socks/${f#linux/}"; done
(cd dist/csq-socks && sha256sum $(printf '%s\n' "${files[@]}" | sed 's|^linux/||') > SHA256SUMS)
tar czf dist/csq-socks.tar.gz -C dist --owner=0 --group=0 --sort=name csq-socks
win=(app/csq-socks.exe app/LICENSE-csq-socks-exe.txt client-2.6.1.exe client-2.1.9.exe client-2.0.0.exe wintun.dll README.md README.en.md
     LICENSE LICENSE-csqtt LICENSE-clients.txt LICENSE-wintun.txt NOTICE VERSION CLIENTS.sha256 source/client-2.6.1-windows-bind-ip.patch
     source/client-2.1.9-windows-bind-ip.patch source/client-2.0.0.patch source/client-2.0.0-windows-bind-ip.patch source/gvisor-tcp-undo.patch)
mkdir -p dist/csq-socks-windows/source
for f in "${win[@]}"; do cp -p "$f" "dist/csq-socks-windows/${f#app/}"; done
(cd dist/csq-socks-windows && sha256sum $(printf '%s\n' "${win[@]}" | sed 's|^app/||') > SHA256SUMS)
(cd dist && rm -f csq-socks-windows.zip && python3 -I -c 'import os, sys, zipfile
z = zipfile.ZipFile(sys.argv[1], "w", zipfile.ZIP_DEFLATED)
for d, _, fs in sorted(os.walk("csq-socks-windows")):
    for f in sorted(fs): z.write(os.path.join(d, f))' csq-socks-windows.zip)
mac=(install-macos.sh README.md README.en.md LICENSE LICENSE-csqtt LICENSE-clients.txt NOTICE VERSION source/client-2.6.1-macos.patch
     source/client-2.1.9-macos.patch source/client-2.0.0.patch source/client-2.0.0-macos.patch source/gvisor-tcp-undo.patch)
for a in arm64 x86_64; do
  m=dist/macos-$a/csq-socks-macos; mkdir -p $m/source
  for f in "${mac[@]}"; do cp -p "$f" "$m/$f"; done; mv $m/install-macos.sh $m/install.sh
  cp -p app/csq-socks-macos-$a $m/csq-socks; sed '1s/.*/csq-socks is built with Go and the Go modules below (all but wireguard-windows and wintun); each one'"'"'s licence follows./' app/LICENSE-csq-socks-exe.txt > $m/LICENSE-csq-socks.txt
  for v in 2.6.1 2.1.9 2.0.0; do cp -p client-$v-macos-$a $m/client-$v; done
  (cd $m && find . -type f ! -name SHA256SUMS | sed 's|^\./||' | LC_ALL=C sort | xargs sha256sum > SHA256SUMS)
  tar czf dist/csq-socks-macos-$a.tar.gz -C dist/macos-$a --owner=0 --group=0 --sort=name csq-socks-macos
  (cd dist && sha256sum csq-socks-macos-$a.tar.gz > csq-socks-macos-$a.tar.gz.sha256)
done
(cd dist && sha256sum csq-socks.tar.gz > csq-socks.tar.gz.sha256 && sha256sum csq-socks-windows.zip > csq-socks-windows.zip.sha256)
openwrt/pack.sh
echo "csq-socks $(cat VERSION): dist/csq-socks.tar.gz, dist/csq-socks-windows.zip, dist/csq-socks-macos-{arm64,x86_64}.tar.gz, dist/csq-socks-openwrt*"; cat dist/*.sha256
