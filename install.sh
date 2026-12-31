#!/bin/bash
# csq-socks installer: copies this folder (the unpacked release archive) to /opt/csq-socks and puts csq-socks on the PATH.
#   sudo ./install.sh             install, or update in place
#   sudo ./install.sh uninstall   disconnect and remove everything it installed, and the saved link and VK token of the user running it
set -eu
SRC=$(cd "$(dirname "$0")" && pwd); DST=/opt/csq-socks
[ "$(id -u)" = 0 ] || exec sudo "$0" "$@"

if [ "${1:-}" = uninstall ]; then
  [ -x $DST/csq-socks ] && $DST/csq-socks down >/dev/null 2>&1 || true
  rm -rf $DST /usr/local/lib/csq-socks /run/csq-socks; rm -f /usr/local/bin/csq-socks
  id csqs >/dev/null 2>&1 && userdel csqs || true
  h=$(getent passwd "${SUDO_USER:-root}" | cut -d: -f6); [ -n "$h" ] && rm -rf "$h/.config/csq-socks"
  echo "csq-socks удалён — вместе со ссылкой, входом в VK и настройками в $h/.config/csq-socks."; exit 0
fi

[ "$(uname -s)/$(uname -m)" = Linux/x86_64 ] || { echo "csq-socks работает в Linux на x86_64."; exit 1; }
g=$(getconf GNU_LIBC_VERSION 2>/dev/null | awk '{print $2}')
[ -n "$g" ] && [ "$(printf '%s\n2.34\n' "$g" | sort -V | head -1)" = 2.34 ] \
  || { echo "csq-socks нужен glibc 2.34 или новее (Ubuntu 22.04+, Debian 12+), а здесь ${g:-его нет}."; exit 1; }
(cd "$SRC" && sha256sum -c --quiet SHA256SUMS) || { echo "Файл не совпадает с SHA256SUMS: скачайте архив заново."; exit 1; }
need(){ miss="" soft=""; for t in python3 ip ss setpriv curl useradd; do command -v $t >/dev/null || miss="$miss $t"; done
  python3 -c 'import cryptography' 2>/dev/null || soft="$soft python3-cryptography"   # only a 2.5 (sealed) link needs it
  command -v nft >/dev/null || soft="$soft nftables"; }                               # only tun needs it
need
if [ -n "$miss$soft" ] && command -v apt-get >/dev/null; then
  echo "Устанавливаю:$miss$soft"
  { apt-get update -qq && DEBIAN_FRONTEND=noninteractive apt-get install -y -qq python3 python3-cryptography iproute2 util-linux curl passwd nftables; } >/dev/null 2>&1 || true
  need
fi
[ -z "$miss" ] || { echo "Не хватает:$miss. Установите python3 iproute2 util-linux curl и повторите."; exit 1; }
case $soft in *python3-cryptography*) echo "Нет python3-cryptography (pip или менеджер пакетов): читаемые ссылки (2.0/2.1) работают, нечитаемым (2.5/2.6) он нужен.";; esac
case $soft in *nftables*) echo "Нет nftables: csq-socks up работает, а csq-socks tun он нужен.";; esac

install -d -m 755 $DST $DST/source
install -m 755 "$SRC"/install.sh "$SRC"/csq-socks "$SRC"/link.py "$SRC"/tunfd.py "$SRC"/csqs-socks "$SRC"/client-2.6.1 "$SRC"/client-2.1.9 "$SRC"/client-2.0.0 $DST/
install -m 644 "$SRC"/help.txt "$SRC"/README.md "$SRC"/README.en.md "$SRC"/LICENSE "$SRC"/LICENSE-csqtt "$SRC"/LICENSE-clients.txt "$SRC"/LICENSE-csqs-socks.txt "$SRC"/NOTICE "$SRC"/VERSION "$SRC"/CLIENTS.sha256 "$SRC"/SHA256SUMS $DST/
install -m 644 "$SRC"/source/* $DST/source/
for old in client-2.5.1 client-2.5.2 client-2.5.3 client-2.6.0; do   # the clients of 1.0, 1.0.1, 1.0.2–1.1.3 and 1.2.0, now client-2.6.1
  rm -f $DST/$old $DST/source/$old.patch $DST/source/$old-windows-bind-ip.patch /usr/local/lib/csq-socks/$old
done
rm -f $DST/socks5.py   # the Python SOCKS server of 1.1.2 and before, now csqs-socks
ln -sf $DST/csq-socks /usr/local/bin/csq-socks
echo "csq-socks $(cat "$SRC/VERSION") установлен в $DST."
echo "Дальше: csq-socks up  — прокси SOCKS5 на 127.0.0.1:1089, или csq-socks tun — весь трафик через туннель."
echo "В первый раз они попросят всё, что нужно для подключения. Справка: csq-socks help"
