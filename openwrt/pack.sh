#!/bin/bash
# The router's part of a release, called by ../release.sh: dist/csq-socks-openwrt-{amd64,arm64,armv7,armv7sf}.tar.gz and dist/csq-socks-openwrt.sh,
# which holds their sums. The cores (static, built by the csqtt repository's own server image: musl) lie beside release.sh as
# client-2.6.1-openwrt-<chip> and are in CLIENTS.sha256; armv7sf is a Cortex-A7 without an FPU. csq-socks is built here from app/; besides Go it links golang.org/x/sys alone.
set -euo pipefail
cd "$(dirname "$0")/.."
V=$(cat VERSION); D=dist/openwrt; rm -rf $D; mkdir -p $D
docker run --rm -v "$PWD/app:/w:ro" -v "$PWD/$D:/d" -v "$HOME/.cache/csq-socks-go:/gomod" -e GOMODCACHE=/gomod -e GOPATH=/tmp/gopath -e GOCACHE=/gomod/.buildcache \
  -e GOOS=linux -e CGO_ENABLED=0 -w /w -u "$(id -u):$(id -g)" -e HOME=/tmp golang:1.27.1-bookworm sh -ec '
    for a in amd64 arm64 armv7 armv7sf; do
      v=7; [ $a != armv7sf ] || v=7,softfloat
      GOARCH=${a%v7*} GOARM=$v go build -trimpath -ldflags="-s -w" -o /d/csq-socks-$a .
      [ "$(go version -m /d/csq-socks-$a | awk "\$1 == \"dep\" {print \$2}" | tr "\n" " ")" = "golang.org/x/sys " ] || { echo "csq-socks for routers links another module" >&2; exit 1; }
    done
    g=$(go env GOROOT); s=$(go list -m -f "{{.Dir}}" golang.org/x/sys)
    { echo "csq-socks is built with Go and golang.org/x/sys; their licences:"
      echo; echo "==== Go $(go env GOVERSION) (standard library and runtime): LICENSE and PATENTS"; echo; cat "$g/LICENSE"; echo; cat "$g/PATENTS"
      echo; echo "==== golang.org/x/sys: LICENSE"; echo; cat "$s/LICENSE"; } > /d/LICENSE-go.txt'
cp openwrt/install.sh dist/csq-socks-openwrt.sh; sed -i "s/@VERSION@/$V/" dist/csq-socks-openwrt.sh
for a in amd64 arm64 armv7 armv7sf; do
  T=$D/$a/csq-socks; mkdir -p $T
  cp $D/csq-socks-$a $T/csq-socks; cp "${CORES:-.}/client-2.6.1-openwrt-$a" $T/client-2.6.1; chmod 755 $T/*
  cp openwrt/csq-socks.init openwrt/csq-socks.run openwrt/ntp-csq-socks openwrt/iface-csq-socks openwrt/keep NOTICE LICENSE LICENSE-csqtt $T/
  { cat LICENSE-clients.txt; printf '\n======== musl, linked into client-2.6.1 for routers: COPYRIGHT\n\n'; cat openwrt/LICENSE-musl.txt; echo; cat $D/LICENSE-go.txt; } | gzip -9n > $T/LICENSES.gz
  tar c -C $D/$a --owner=0 --group=0 --sort=name --mtime="@${SOURCE_DATE_EPOCH:-0}" csq-socks | gzip -9n > dist/csq-socks-openwrt-$a.tar.gz
  sed -i "s/@SUM_$a@/$(sha256sum dist/csq-socks-openwrt-$a.tar.gz | cut -d' ' -f1)/" dist/csq-socks-openwrt.sh
done
rm -rf $D
if grep -n '@[A-Z]' dist/csq-socks-openwrt.sh; then exit 1; fi
ls -l dist/csq-socks-openwrt*
