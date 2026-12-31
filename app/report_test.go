package main

import (
	"encoding/json"
	"fmt"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"
)

// secrets: a value of every kind that must not be in the file of csq-socks log
var secrets = map[string]string{
	"password": "Pa+ss/w0rd=q", "host": "gate.ivanov-dacha.net", "token": "vk1.a.Zx9_secretToken-0123456789abcdefghijklmnop", "user id": "271828182",
	"device": "9f3a1c0b77de4455", "device key": "00112233445566778899aabbccddeeff",
	"call": "Qm3xW8vR2tLk0pZs9NfYb1Ha7Dc", "teams": "k7JpQ2mX9sVt4LrB", "dion": "kqz-mtr-wpa",
	"site": "bank-client.example.org", "rs site": "novine.rs", "idn site": "мойбанк.рф", "home net": "192.168.77.31", "home v6": "fd12:3456:789a::31", "home range": "192.168.78.0", "users": "10.66.68.0",
	"exit": "203.0.113.77", "server v6": "2a01:4f8:c17:b0f::2", "tunnel": "10.66.66.7",
	"old password": "OldSecret77", "old call": "zZ8yY7xX6wW5vV4uU3tT2sS1", "other account": "314159265", "mail": "ivan.petrov@example.com", "mac": "3c:52:82:aa:0b:1f",
	"dns id": "a1b2c3", "dns name": "ivan-phone.dns.example.net", "old room": "wxy-klm-nop", "old host": "%D0%B4%D0%B0%D1%87%D0%B0.%D1%80%D1%84", "message": "Оплатите до пятницы", "guest": "Мария Кузнецова", "captcha": "session_0a1b2c3d4e5f",
}

func reportOf(t *testing.T, status, log, before string) string {
	t.Helper()
	cfg, dir, logs := t.TempDir(), t.TempDir(), t.TempDir()
	put := func(name string, v any) {
		b, _ := json.Marshal(v)
		os.WriteFile(filepath.Join(cfg, name), b, 0o600)
	}
	s := secrets
	put("conn.json", conn{Line: "2.5", Host: s["host"], Port: "56000", Password: s["password"]})
	put("vk.json", vkToken{Token: s["token"], UserID: s["user id"]})
	put("owner.json", owner{Hashes: []string{s["call"]}, Teams: []string{"https://calls.myteam.mail.ru/join/" + s["teams"]}, Dion: []string{"https://dion.vc/event/" + s["dion"]}})
	os.WriteFile(filepath.Join(cfg, "device"), []byte(s["device"]+"\n"), 0o600)
	os.WriteFile(filepath.Join(cfg, "device-key"), []byte(s["device key"]+"\n"), 0o600)
	now, old := filepath.Join(logs, "client.log"), lastLog(filepath.Join(logs, "client.log"))
	os.WriteFile(now, []byte(log), 0o600)
	os.WriteFile(old, []byte(before), 0o600)
	os.Chtimes(old, time.Now(), time.Now().Add(-time.Hour))
	f := facts{Rule: &rule{Domains: []string{s["site"], s["rs site"], s["idn site"]}, IPs: []string{"198.51.100.0/24"}}}
	name, err := saveReport("1.3.0", cfg, f, []string{"Fedora Linux 41", "Linux 6.11.10-300.fc41.x86_64", "Linux 6.6.87.2-microsoft-standard-WSL2"}, status, []string{now, old}, nil, []string{filepath.Join(dir, "not there"), dir})
	if err != nil {
		t.Fatal(err)
	}
	if filepath.Dir(name) != dir {
		t.Error(name)
	}
	b, err := os.ReadFile(name)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

func TestReport(t *testing.T) {
	s := secrets
	status := []string{
		"Клиент: работает, туннель " + s["tunnel"],
		"Режим: весь трафик через туннель (csqstun), блокировка включена; сеть Wi-Fi " + s["home net"],
		"Настройки: -mtu 1500 · -dns https://dns.example.net/" + s["dns id"] + " · -port 1089",
		"Настройки: -dns tls://203.0.113.9:853#" + s["dns name"],
		"VK: аккаунт " + s["user id"],
		"Внешний IP: " + s["exit"],
		"Прокси: 127.0.0.1:1089",
		"Домашние сети: пользователям сервера, которым разрешил его владелец, открыта " + s["home range"] + "/24.",
		"Домашние сети: закрыты: адреса пользователей сервера (" + s["users"] + "/24) совпадают с сетью этого роутера " + s["home range"] + "/24.",
	}
	log := []string{
		"2026-12-24T15:24:05.123 [КЛИЕНТ] Слушаю: 127.0.0.1:0 (порт 40123) | Пир: " + s["host"] + ":56000",
		"[КЛИЕНТ] Id устройства: 7c1d9e02…",
		"[КЛИЕНТ] Tunnel IP: " + s["tunnel"] + "/32 | DNS: 1.1.1.1",
		"[DNS] Ни один из DNS-серверов и системный резолвер не дали ответа для " + strings.ToUpper(s["host"]) + ".",
		"[DNS-РОУТИНГ] Прямой домен: www." + s["site"] + " -> 198.51.100.4",
		"[SNI-РОУТИНГ] Прямой домен: " + s["idn site"] + " -> 198.51.100.5",
		"[SNI-РОУТИНГ] Прямой домен: " + s["rs site"] + " -> 198.51.100.4",
		"dial " + s["rs site"] + ":443: таймаут",
		"[STDIN] UPDATE_DOMAINS|enabled=1;template=0;whitelist=0;domains=" + s["site"] + "," + s["idn site"] + ",ru;ip_enabled=1;ip_whitelist=0;ips=198.51.100.0/24",
		"[КРЕД #1] Запрос (звонок: " + s["call"][:8] + "...)",
		"GET https://vk.com/call/join/" + s["call"] + " → 404",
		"GET https%3A%2F%2Fvk.com%2Fcall%2Fjoin%2F" + s["old call"],
		"ссылка https://calls.myteam.mail.ru/join/" + s["teams"] + ", https://dion.vc/event/" + s["dion"] + ".",
		"[STREAM 1] [VKCalls] Identity - Name: " + s["guest"] + " | device_id=" + s["device"] + " | Fingerprint: Chrome",
		"[STREAM 1] [VKCalls] step2 OK, user_id=" + s["other account"] + ", secret (32 chars)",
		"access_token=" + s["token"] + "&user_id=" + s["user id"],
		`ответ {"error":{"error_code":5,"error_msg":"User authorization failed"},"session_key":"` + s["captcha"] + `","first_name":"` + s["guest"] + `"}`,
		`ответ {\"token\":\"` + s["captcha"] + `\",\"hashes\":[\"` + s["old call"] + `\"]}`,
		"пароль: " + s["old password"] + "; password=" + url.QueryEscape(s["password"]) + " и " + s["password"],
		"csqtt://connect?v=2&host=" + s["host"] + "&password=" + s["old password"],
		"[TURN] Подключение к " + s["exit"] + ":3478 и [" + s["server v6"] + "]:3478, relay " + s["home v6"] + ": отказ",
		"[ФАТАЛ] [DION] нет ответа (HTTP-запрос: error sending request for url (https://api.dion.vc/conference/v1/events/slug/" + s["old room"] + "): client error (Connect))",
		"wss://api.dion.vc/ws/" + s["old room"] + "?token=" + s["captcha"],
		"[DNS] Ни один из DNS-серверов и системный резолвер не дали ответа для " + s["old host"] + ".",
		"письмо на " + s["mail"] + ", MAC " + s["mac"] + ", ключ " + s["device key"],
		"C:\\Users\\Иван Петров\\csq-socks, /home/ivanpetrov/.config и /Users/ivanpetrov/x",
		"[ФАТАЛ] API 14: Captcha needed (https://id.vk.ru/not_robot_captcha?session_token=" + s["captcha"] + ")",
		"",
	}
	got := reportOf(t, strings.Join(status, "\n"), strings.Join(log, "\r\n"), "[TURN] Подключение к "+s["exit"]+":3478\n")
	low := strings.ToLower(got)
	secret := map[string]string{"part of a call": s["call"][:8], "part of an id": "7c1d9e02", "person": "ivanpetrov", "person 2": "Иван Петров", "own exit": "198.51.100"}
	for k, v := range s {
		secret[k] = v
	}
	for k, v := range secret {
		for _, f := range []string{v, url.QueryEscape(v)} {
			if strings.Contains(low, strings.ToLower(f)) {
				t.Errorf("%s is in the file", k)
			}
		}
	}
	// what helps stays
	for _, w := range []string{"csq-socks 1.3.0", "Linux 6.11.10-300.fc41.x86_64", "Linux 6.6.87.2-microsoft-standard-WSL2", "url (https://api.dion.vc/conference/v1/events/slug/[ссылка на звонок 4]): client error", "15:24:05.123", "127.0.0.1:0 (порт 40123) | Пир: [сервер]:56000", "DNS: 1.1.1.1", "для [сервер].", "error_code\":5", "User authorization failed", "[ФАТАЛ] API 14: Captcha needed (https://id.vk.ru/not_robot_captcha?[скрыто])",
		"ip_enabled=1", "GET https://vk.com/call/join/[ссылка на звонок 1] → 404", "secret (32 chars)", "-mtu 1500", "Прокси: 127.0.0.1:1089", "VK: аккаунт [аккаунт VK]", "(звонок: [ссылка на звонок 1]...)", ":3478", "Id устройства: [устройство"} {
		if !strings.Contains(got, w) {
			t.Errorf("not in the file: %s", w)
		}
	}
	// equal things, one stand-in: the exit address in status, in this log and in the one before
	m := regexp.MustCompile(`Внешний IP: (\[адрес \d+\])`).FindStringSubmatch(got)
	if m == nil || strings.Count(got, m[1]) != 3 || !strings.Contains(got, "запуск перед ним") {
		t.Errorf("%v\n%s", m, got)
	}
	if a := regexp.MustCompile(`домен: (\[.+?\]) -> (\[.+?\])`).FindAllStringSubmatch(got, -1); len(a) != 3 || a[0][2] != a[2][2] || a[0][2] == a[1][2] || a[0][1] == a[1][1] {
		t.Error(a)
	}
	if t.Failed() {
		t.Log(got)
	}
}

func TestReportNoSecretsRead(t *testing.T) {
	cfg := t.TempDir()
	os.WriteFile(filepath.Join(cfg, "conn.json"), []byte("{\"host\":"), 0o600)
	dir := t.TempDir()
	if name, err := saveReport("1", cfg, facts{}, nil, "", nil, nil, []string{dir}); err == nil {
		t.Error("made without knowing what to take out: " + name)
	}
	if e, _ := os.ReadDir(dir); len(e) > 0 {
		t.Error(e)
	}
}

func TestWholeLog(t *testing.T) {
	var b strings.Builder
	for i := 0; b.Len() < logHead+logLast+(1<<20); i++ {
		fmt.Fprintf(&b, "line %d\n", i)
	}
	last := strings.TrimRight(b.String(), "\n")
	last = last[strings.LastIndex(last, "\n")+1:]
	cut := wholeLog([]byte(b.String()))
	got := strings.Split(strings.TrimRight(cut, "\n"), "\n")
	for _, l := range got {
		if !strings.HasPrefix(l, "line ") && !strings.HasPrefix(l, "…") {
			t.Fatal("half a line: " + l)
		}
	}
	if got[0] != "line 0" || got[len(got)-1] != last || strings.Count(cut, "середина пропущена") != 1 || len(cut) > logHead+logLast+100 || len(cut) < logHead+logLast-100 {
		t.Error(got[0], got[len(got)-1], len(cut))
	}
	if s := wholeLog([]byte("a\nb\n")); s != "a\nb\n" {
		t.Error(s)
	}
}

func TestKeepLog(t *testing.T) {
	was := logPath
	defer func() { logPath = was }()
	logPath = filepath.Join(t.TempDir(), "client.log")
	start := func(text string) {
		keepLog()
		os.WriteFile(logPath, []byte(text), 0o600)
	}
	start("first")
	start("second")
	if b, _ := os.ReadFile(lastLog(logPath)); string(b) != "first" {
		t.Errorf("%q", b)
	}
	start("") // a start that wrote nothing does not push the log before it out
	start("third")
	if b, _ := os.ReadFile(lastLog(logPath)); string(b) != "second" {
		t.Errorf("%q", b)
	}
}
