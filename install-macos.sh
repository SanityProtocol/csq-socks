#!/bin/bash
# csq-socks installer for macOS: copies this folder (the unpacked release archive) to /opt/csq-socks and puts csq-socks on the PATH.
#   sudo ./install.sh             install, or update in place
#   sudo ./install.sh uninstall   disconnect and remove everything it installed, and the saved link, VK sign-in and settings of the user running it
set -eu
PATH=/usr/bin:/bin:/usr/sbin:/sbin
SRC=$(cd "$(dirname "$0")" && pwd -P); DST=/opt/csq-socks
[ "$(id -u)" = 0 ] || exec sudo "$0" "$@"

if [ "${1:-}" = uninstall ]; then
  cd /
  [ ! -x $DST/csq-socks ] || $DST/csq-socks down >/dev/null || { echo "Не удалось отключить csq-socks, ничего не удалено."; exit 1; }
  rm -rf $DST /var/run/csq-socks; rm -f /usr/local/bin/csq-socks
  h=$(sudo -H -u "#${SUDO_UID:-0}" sh -c 'rm -rf "${HOME:?}/.config/csq-socks"; echo "$HOME"')
  echo "csq-socks удалён — вместе со ссылкой, входом в VK и настройками в $h/.config/csq-socks."; exit 0
fi

[ "$(uname -s)" = Darwin ] || { echo "Это архив для macOS."; exit 1; }
[ "$(sw_vers -productVersion | cut -d. -f1)" -ge 13 ] || { echo "csq-socks нужен macOS 13 или новее, а здесь $(sw_vers -productVersion)."; exit 1; }
(cd "$SRC" && shasum -a 256 -c --quiet SHA256SUMS >/dev/null) || { echo "Файл не совпадает с SHA256SUMS: скачайте архив заново."; exit 1; }
"$SRC/csq-socks" version >/dev/null 2>&1 || { echo "Этот архив не для процессора этого Mac: повторите строку установки со страницы csq-socks."; exit 1; }
# the program of a connection that runs is not swapped under it
if [ -x $DST/csq-socks ] && ps -axo command | grep -q '^/[^ ]*/csq-socks daemon '; then echo "csq-socks подключён: сначала csq-socks down (после tun — sudo csq-socks down)."; exit 1; fi

# a new folder, put in place whole: macOS stops a signed program whose file is written over
rm -rf $DST.new; mkdir -p $DST.new /usr/local/bin
(cd "$SRC" && cp -R csq-socks client-2.6.1 client-2.1.9 client-2.0.0 install.sh README.md README.en.md LICENSE LICENSE-csqtt LICENSE-clients.txt LICENSE-csq-socks.txt \
  NOTICE VERSION SHA256SUMS source $DST.new/)
chown -R root:wheel $DST.new; chmod -R u=rwX,go=rX $DST.new
rm -rf $DST; mv $DST.new $DST
ln -sf $DST/csq-socks /usr/local/bin/csq-socks
echo "csq-socks $(cat "$SRC/VERSION") установлен в $DST."
echo "Дальше: csq-socks up — прокси SOCKS5 на 127.0.0.1:1089, или sudo csq-socks tun — весь трафик через туннель."
echo "В первый раз они попросят всё, что нужно для подключения. Справка: csq-socks help"
