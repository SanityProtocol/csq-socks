#!/bin/sh
# csq-socks for a home router with OpenWrt 22.03 or newer: installs it, or updates it in place. Run on the router, over SSH.
#   sh csq-socks-openwrt.sh
# Removing it: csq-socks uninstall
# The release script writes the version and the archives' sums below; the archives are beside this script in the release.
VERSION=@VERSION@
SUM_amd64=@SUM_amd64@
SUM_arm64=@SUM_arm64@
SUM_armv7=@SUM_armv7@
SUM_armv7sf=@SUM_armv7sf@
BASE=${CSQ_BASE:-https://github.com/SanityProtocol/csq-socks/releases/download/v$VERSION}
LIB=/usr/libexec/csq-socks
umask 022

say() { echo "$*"; }
die() { echo "$*" >&2; echo "Ничего не изменено." >&2; rm -f "$TAR"; exit 1; }
TAR=/tmp/csq-socks-$$.tar.gz

# everything is looked at before anything is changed
[ "$(id -u)" = 0 ] || die "Запустите от имени root."
[ -r /etc/openwrt_release ] || die "Это не OpenWrt."
. /etc/openwrt_release
case $DISTRIB_ARCH in
x86_64) A=amd64 ;;
aarch64_*) A=arm64 ;;
arm_cortex-a*_neon* | arm_cortex-a*_vfp*) A=armv7 ;;
# a Cortex-A7 without any FPU (Xiaomi BE5000)
arm_cortex-a7) A=armv7sf ;;
mips*) die "Процессор этого роутера ($DISTRIB_ARCH) не подходит: клиента csqtt для MIPS нет. Нужен роутер с ARM или x86." ;;
*) die "Процессор этого роутера ($DISTRIB_ARCH) не подходит: csq-socks работает на arm64, на ARMv7 с VFP, на Cortex-A7 и на x86-64." ;;
esac
command -v fw4 >/dev/null && command -v nft >/dev/null || die "Нужен OpenWrt 22.03 или новее (firewall4), а здесь $DISTRIB_RELEASE."
command -v uci >/dev/null && command -v procd >/dev/null && command -v ubus >/dev/null || die "Не хватает частей OpenWrt: uci, procd или ubus."
mem=$(sed -n 's/^MemTotal: *\([0-9]*\).*/\1/p' /proc/meminfo)
[ "$mem" -ge 100000 ] || die "Мало памяти: $((mem / 1024)) МБ, а нужно 128 МБ или больше."
free=$(df -k /usr | awk 'NR > 1 { v = $(NF - 2) } END { print v }')
old=$(du -k $LIB /usr/bin/csq-socks 2>/dev/null | awk '{ s += $1 } END { print s + 0 }')
need=$((20 * 1024))
[ $((free + old)) -ge $need ] || die "Мало места на роутере: свободно $((free / 1024)) МБ, а нужно $((need / 1024)) МБ."

say "Скачиваю csq-socks $VERSION ($A)…"
wget -q -O "$TAR" "$BASE/csq-socks-openwrt-$A.tar.gz" || die "Не удалось скачать $BASE/csq-socks-openwrt-$A.tar.gz"
eval "sum=\$SUM_$A"
[ "$(sha256sum "$TAR" | cut -d' ' -f1)" = "$sum" ] || die "Скачанный архив не совпал с контрольной суммой: повторите."

if [ ! -c /dev/net/tun ]; then
	say "Устанавливаю kmod-tun из репозитория OpenWrt…"
	if command -v apk >/dev/null; then
		out=$(apk update 2>&1; apk add kmod-tun 2>&1)
	else
		out=$(opkg update 2>&1; opkg install kmod-tun 2>&1)
	fi
	[ -c /dev/net/tun ] || modprobe tun 2>/dev/null
	[ -c /dev/net/tun ] || { echo "$out" | tail -5 >&2; die "Не удалось установить пакет kmod-tun: он нужен для туннеля. Поставьте его в LuCI (Система → Пакеты) и повторите."; }
fi

# a server whose certificate was good a moment ago: the clock is right (csq-socks waits for that after power-on)
mkdir -p -m 700 /tmp/csq-socks && : > /tmp/csq-socks/clock

mode=$(cat /etc/csq-socks/mode 2>/dev/null)
[ -x /etc/init.d/csq-socks ] && /etc/init.d/csq-socks stop 2>/dev/null
for i in 1 2 3 4 5 6 7 8 9 10; do pidof csq-socks client-2.6.1 >/dev/null || break; sleep 1; done
rm -rf $LIB /usr/bin/csq-socks
mkdir -p $LIB /etc/hotplug.d/ntp /etc/hotplug.d/iface /lib/upgrade/keep.d
put() { # one file straight from the archive to its place: unpacked in memory first it would take 17 MB of it
	tar xzOf "$TAR" "csq-socks/$1" > "$2" && chmod "$3" "$2" || { echo "Не удалось записать $2: место на роутере кончилось? csq-socks сейчас не установлен; ссылка и настройки остались." >&2; [ -z "$mode" ] || { open; echo "Дом сейчас в обычном интернете провайдера." >&2; }; rm -f "$TAR"; exit 1; }
}
open() { # with -fallback block a stopped csq-socks leaves the home shut: without the program the home gets its ordinary internet back
	nft delete table inet csq_socks 2>/dev/null
	ip link del csqtt0 2>/dev/null
	for f in -4 -6; do for p in 30990 30991 31000 31001; do while ip $f rule del pref $p 2>/dev/null; do :; done; done; done
}
put client-2.6.1 $LIB/client-2.6.1 755
put csq-socks /usr/bin/csq-socks 755
put csq-socks.run $LIB/csq-socks 755
put csq-socks.init /etc/init.d/csq-socks 755
put ntp-csq-socks /etc/hotplug.d/ntp/90-csq-socks 644
put iface-csq-socks /etc/hotplug.d/iface/90-csq-socks 644
put keep /lib/upgrade/keep.d/csq-socks 644
for f in NOTICE LICENSE LICENSE-csqtt LICENSES.gz; do put $f $LIB/$f 644; done
rm -f "$TAR"
sync

say "csq-socks $VERSION установлен."
if [ -n "$mode" ]; then
	/etc/init.d/csq-socks enable
	/etc/init.d/csq-socks start
	say "Подключаюсь, как до обновления. Проверить: csq-socks status"
else
	say "Дальше:"
	say "  csq-socks tun   — весь дом через туннель"
	say "  csq-socks up    — только интерфейс csqtt0, для Podkop, PBR или sing-box"
	say "В первый раз они попросят ссылку csqtt://. Справка: csq-socks help"
fi
