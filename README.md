# csq-socks

**Русский** | [English](README.en.md)

Подключение компьютера с Linux, Windows или macOS к серверу **csqtt** (2.0.x, 2.1.x, 2.5.x или 2.6.x) из командной строки:
**прокси SOCKS5** для выбранных программ или **туннель для всего трафика**.

Linux x86_64, glibc 2.34+ (Ubuntu 22.04+, Debian 12+), права root (sudo); Windows 10/11 x64; или macOS 13 и новее на Apple silicon
или Intel.

Есть и **версия для домашнего роутера с OpenWrt**: через туннель идёт весь дом, на телевизор и приставки ничего ставить не нужно.

Для сервера 2.5 или 2.6 входить никуда не нужно: csq-socks сам создаёт звонок как гость или берёт звонки у сервера, если
тот их раздаёт; вход нужен, только если гостя не пустили. Маршруты, звонки, потоки, DNS и число устройств, которые задал владелец
сервера 2.6.1, csq-socks соблюдает и показывает. Подробно — в `csq-socks help`.

Если владелец сервера направил часть сайтов мимо туннеля, например российские, они открываются напрямую, с вашего обычного адреса.
Отключить: `csq-socks set -routes off`. Маршруты, которые владелец закрепил, отключить нельзя.

## Linux

Установка и обновление (перед обновлением — `csq-socks down`, если подключено):

```bash
curl -fsSL https://github.com/SanityProtocol/csq-socks/releases/latest/download/csq-socks.tar.gz | tar xz -C /tmp && sudo /tmp/csq-socks/install.sh
```

```bash
csq-socks up        # прокси SOCKS5 на 127.0.0.1:1089
csq-socks tun       # или: весь трафик через туннель
csq-socks status    # подключено или нет
csq-socks log       # файл без ваших данных для того, кто помогает
csq-socks down      # отключиться
csq-socks help      # полная справка
```

В первый раз `up` или `tun` попросит всё, что нужно для подключения, и покажет шаги на экране.
Удаление: `sudo /opt/csq-socks/install.sh uninstall`.

## Windows

Скачайте `csq-socks-windows.zip` из [Releases](https://github.com/SanityProtocol/csq-socks/releases), распакуйте в любую
папку и запускайте из терминала в этой папке — устанавливать ничего не нужно:

```powershell
.\csq-socks up      # прокси SOCKS5 на 127.0.0.1:1089
.\csq-socks tun     # или: весь трафик через туннель (из терминала администратора)
.\csq-socks status
.\csq-socks log     # файл без ваших данных для того, кто помогает
.\csq-socks down
.\csq-socks help    # полная справка
```

Обновление: `.\csq-socks down`, затем распакуйте новый архив в ту же папку поверх старого — сохранённое остаётся.
Удаление: `.\csq-socks down`, затем удалите папку.

## macOS

Установка и обновление — в Терминале (перед обновлением — `sudo csq-socks down`, если подключено); спросит пароль от вашего Mac:

```bash
d=$(mktemp -d) && curl -fsSL https://github.com/SanityProtocol/csq-socks/releases/latest/download/csq-socks-macos-$(uname -m).tar.gz | tar xz -C "$d" && sudo "$d/csq-socks-macos/install.sh"
```

```bash
csq-socks up          # прокси SOCKS5 на 127.0.0.1:1089
sudo csq-socks tun    # или: весь трафик через туннель
csq-socks status      # подключено или нет
csq-socks log         # файл без ваших данных для того, кто помогает
csq-socks down        # отключиться (после tun — sudo csq-socks down)
csq-socks help        # полная справка
```

Ставьте этой строкой, а не через браузер: программу без подписи Apple, скачанную браузером, macOS не откроет.
Удаление: `sudo /opt/csq-socks/install.sh uninstall`.

## Роутер с OpenWrt

Нужны OpenWrt 22.03 или новее, процессор ARM (arm64, ARMv7 с VFP или Cortex-A7) или x86-64,
20 МБ свободного места, 128 МБ памяти и сервер csqtt 2.5 или 2.6. Роутеры с MIPS не подходят.

Установка и обновление — на роутере, по SSH:

```sh
wget -O /tmp/csq.sh https://github.com/SanityProtocol/csq-socks/releases/latest/download/csq-socks-openwrt.sh && sh /tmp/csq.sh
```

```sh
csq-socks tun         # весь дом через туннель
csq-socks up          # или: только интерфейс csqtt0 — для Podkop, PBR или sing-box
csq-socks status      # работает или нет
csq-socks log         # файл без ваших данных для того, кто помогает
csq-socks down        # отключиться
csq-socks help        # полная справка
csq-socks uninstall   # удалить
```

После перезагрузки роутера туннель поднимается сам. Когда туннель не работает, дом выходит через обычный интернет провайдера; чтобы
вместо этого интернета не было, — `csq-socks set -fallback block`.

К домашнему компьютеру, камере или сетевому диску можно подключаться и издалека, через тот же сервер. Нужен csqtt 2.6.1 или новее под
управлением swgPanel: владелец сервера указывает в панели вашу домашнюю сеть, а вы разрешаете доступ на роутере —
`csq-socks set -networks on`. Без вашего разрешения дом закрыт; закрыть снова — `csq-socks set -networks off`.

## Лицензия

Скрипты csq-socks — под лицензией MIT (`LICENSE`). Три клиента csqtt в архивах релиза — csqtt amurcanov (клиент 2.6.1 —
из форка SanityProtocol, с его изменениями) — распространяются под PolyForm Noncommercial License — только для
некоммерческого использования (`NOTICE`, `LICENSE-csqtt`); лицензии того, из чего собраны клиенты, — в
`LICENSE-clients.txt`. В git их нет: `release.sh` собирает архивы из этого репозитория и бинарных файлов, сверяя их
с `CLIENTS.sha256`. На Windows в `csq-socks.exe` собраны, среди прочего, Go, gVisor и wireguard-go: их лицензии — в
`LICENSE-csq-socks-exe.txt`; в macOS в `csq-socks` тоже — `LICENSE-csq-socks.txt`. В Linux прокси `csqs-socks` собран на Go, его лицензия — в `LICENSE-csqs-socks.txt`.
На роутере все тексты лицензий лежат в `/usr/libexec/csq-socks`.
