# csq-socks

**Русский** | [English](README.en.md)

Подключение компьютера с Linux или Windows к серверу **csqtt** (2.0.x, 2.1.x, 2.5.x или 2.6.x) из командной строки:
**прокси SOCKS5** для выбранных программ или **туннель для всего трафика**.

Linux x86_64, glibc 2.34+ (Ubuntu 22.04+, Debian 12+), права root (sudo); или Windows 10/11 x64.

Для сервера 2.5 или 2.6 входить никуда не нужно: csq-socks сам создаёт звонок как гость или берёт звонки у сервера, если
тот их раздаёт; вход нужен, только если гостя не пустили. Подробно — в `csq-socks help`.

## Linux

Установка и обновление (перед обновлением — `csq-socks down`, если подключено):

```bash
curl -fsSL https://github.com/SanityProtocol/csq-socks/releases/latest/download/csq-socks.tar.gz | tar xz -C /tmp && sudo /tmp/csq-socks/install.sh
```

```bash
csq-socks up        # прокси SOCKS5 на 127.0.0.1:1089
csq-socks tun       # или: весь трафик через туннель
csq-socks status    # подключено или нет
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
.\csq-socks down
.\csq-socks help    # полная справка
```

Обновление: `.\csq-socks down`, затем распакуйте новый архив в ту же папку поверх старого — сохранённое остаётся.
Удаление: `.\csq-socks down`, затем удалите папку.

## Лицензия

Скрипты csq-socks — под лицензией MIT (`LICENSE`). Три клиента csqtt в архивах релиза — csqtt amurcanov (клиент 2.6.0 —
из форка SanityProtocol, с его изменениями) — распространяются под PolyForm Noncommercial License — только для
некоммерческого использования (`NOTICE`, `LICENSE-csqtt`); лицензии того, из чего собраны клиенты, — в
`LICENSE-clients.txt`. В git их нет: `release.sh` собирает архивы из этого репозитория и бинарных файлов, сверяя их
с `CLIENTS.sha256`. На Windows в `csq-socks.exe` собраны, среди прочего, Go, gVisor и wireguard-go: их лицензии — в
`LICENSE-csq-socks-exe.txt`. В Linux прокси `csqs-socks` собран на Go, его лицензия — в `LICENSE-csqs-socks.txt`.
