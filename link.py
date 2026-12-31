#!/usr/bin/env python3
# csqtt link → connection JSON for csq-socks.
#   link.py parse      — read a csqtt:// link on stdin, print {line, host, port, password[, calls]} (the link's VK
#                        hashes, VK Teams and Dion links are not kept: the client makes its own call; calls = "server"
#                        when a 2.6 server hands out its own VK calls, «С сервера»)
#   link.py get FIELD  — read a JSON file on stdin (the connection, or vk.json), print one field
#   link.py opts FLAG… — read the settings JSON on stdin (may be empty), apply `csq-socks set` flags, print the result;
#                        csqs-socks (app/opts.go) reads the same file to plan a run
#   link.py opt NAME   — read the settings JSON on stdin, print that setting (its default when unset); `opt all` = one line
#   link.py setline L  — read the connection JSON on stdin, print it with line L (a readable link: 2.0 or 2.1)
#   link.py token      — read a pasted VK token on stdin, print {token, user_id} for vk.json; an expiring one is refused
#   link.py boot       — read vk.json on stdin, print the line the client takes on stdin: VK_JS_BOOTSTRAP:<base64 json>
# Two link forms (swg-panel turn-artifacts.js csqttArtifact, the 2.5 server's encrypt_csqtt_link):
#   2.0/2.1: csqtt://PASSWORD@HOST:PORT, or
#            csqtt://connect?v=2&host=&peer=&password=&hashes=a+b   ('+' joins hashes, a literal '+' is %2B) — the same
#            form from a 2.0 and a 2.1 server: parse says "2.1", and csq-socks up finds a 2.0 server by its refusal
#   2.5/2.6: csqtt://<base64url(iv12 ‖ AES-256-GCM(payload) ‖ tag)>, key SHA-256("csqtt-chiper-key"), payload = the 2.1 query;
#            a 2.6 server's adds calls=hashes|server, teams=, dion=, prov=, name= (csqtt rust-server make_client_link)
import base64, hashlib, ipaddress, json, re, sys
from urllib.parse import unquote, urlsplit

SEED = b"csqtt-chiper-key"   # sic — the csqtt authors' spelling

def unseal(blob):
    try:
        from cryptography.hazmat.primitives.ciphers.aead import AESGCM
    except ImportError:
        sys.exit("Для этой ссылки (csqtt 2.5/2.6) нужен python3-cryptography: sudo apt install python3-cryptography")
    try:
        raw = base64.urlsafe_b64decode(blob + "=" * (-len(blob) % 4))
    except ValueError:
        sys.exit("Это не ссылка csqtt: её не удаётся расшифровать.")
    try:
        return AESGCM(hashlib.sha256(SEED).digest()).decrypt(raw[:12], raw[12:], None).decode()
    except Exception:
        sys.exit("Это не ссылка csqtt: её не удаётся расшифровать.")

def parse(link):
    link = "".join(link.split())
    if not link.startswith("csqtt://"):
        sys.exit("Это не ссылка csqtt:// — такая ссылка начинается с csqtt://")
    body, line = link[len("csqtt://"):], "2.1"
    if "@" in body and not body.startswith("connect?"):
        # csqtt://PASSWORD@HOST:PORT — the short form the 2.0 and 2.1 apps read too (a sealed link has no @)
        pw, _, hp = body.rpartition("@")
        hp = hp.rstrip("/")
        if hp.startswith("["):
            host, _, rest = hp[1:].partition("]")
            port = rest[1:] if rest.startswith(":") else ""
        else:
            host, _, port = hp.rpartition(":")
        c = {"line": line, "host": unquote(host), "port": port, "password": unquote(pw)}
    else:
        if not body.startswith("connect?"):
            body, line = unseal(body), "2.5"
        q = {}
        for kv in body.split("?", 1)[-1].split("&"):
            k, _, v = kv.partition("=")
            q[k] = v
        c = {"line": line, "host": unquote(q.get("host", "")).strip("[]"), "port": q.get("peer", ""),
             "password": unquote(q.get("password", ""))}
        if line == "2.5" and q.get("calls") == "server":
            c["calls"] = "server"
    if not c["host"] or not c["port"].isdigit():
        sys.exit("В ссылке нет адреса или порта сервера.")
    if not c["password"]:
        sys.exit("В ссылке нет пароля.")
    if not reachable(c["host"]):
        sys.exit("Адрес сервера в ссылке, %s, внутренний (сеть сервера или туннель): ретрансляторы VK до него не дойдут."
                 " Возьмите ссылку в панели сервера, открытой по его внешнему адресу." % c["host"])
    return c

PRIVATE = [ipaddress.ip_network(n) for n in ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "fc00::/7")]

def reachable(host):
    if host.lower() == "localhost":
        return False
    try:
        a = ipaddress.ip_address(host)
    except ValueError:
        return True   # a name
    return not (a.is_loopback or a.is_unspecified or a.is_link_local or any(a in n for n in PRIVATE))

# csq-socks set -mtu N -dns X -port N -streams N -calls X -routes X (-X default = back to the default, -reset = all of them)
DEFAULTS = {"mtu": 1500, "dns": "default", "port": 1089, "streams": 10, "calls": "default", "routes": "server"}
RANGES = {"mtu": (576, 1500), "port": (1, 65535), "streams": (3, 100)}   # streams: the client clamps -n to 3..100
DNS_FORMS = ("default, адрес IPv4 (1.1.1.1 или 1.1.1.1,8.8.8.8), tls://IP[:ПОРТ][#ИМЯ] (DoT) или https://адрес (DoH)."
             " Туннель передаёт только IPv4")

def ip4(s):
    return str(ipaddress.IPv4Address(s))   # ValueError for IPv6 too

def check_dns(v):
    if v == "default":
        return v
    if v.startswith("https://"):
        h = urlsplit(v).hostname
        if h:
            try:
                if ipaddress.ip_address(h).version == 4:
                    return v
            except ValueError:
                return v   # a name
    elif v.startswith("tls://"):
        addr = v[len("tls://"):].partition("#")[0]
        host, port = addr, "853"
        if addr.startswith("["):
            host, _, rest = addr[1:].partition("]")
            port = rest[1:] if rest.startswith(":") else port
        elif addr.count(":") == 1:
            host, port = addr.split(":")
        try:
            ip4(host)
            if port.isdigit() and 0 < int(port) < 65536:
                return v
        except ValueError:
            pass
    else:
        try:
            return ",".join(ip4(a.strip()) for a in v.split(","))
        except ValueError:
            pass
    sys.exit("-dns принимает: " + DNS_FORMS + ".")

def opts(cur, args):
    i = 0
    while i < len(args):
        a = args[i].lstrip("-")
        if a == "reset":
            cur = {}; i += 1; continue
        k, eq, v = a.partition("=")
        if k not in DEFAULTS:
            sys.exit("Нет настройки -%s: csq-socks set принимает -mtu -dns -port -streams -calls -routes (или -reset)." % k)
        if not eq:
            if i + 1 >= len(args):
                sys.exit("Для -%s нужно значение." % k)
            i += 1; v = args[i]
        i += 1
        if v == "default" or k == "routes" and v == "server":
            cur.pop(k, None)
        elif k == "routes":
            if v != "off":
                sys.exit("-routes: server (действуют маршруты сервера) или off (не действуют).")
            cur[k] = v
        elif k == "dns":
            cur[k] = check_dns(v)
        elif k == "calls":
            if v not in ("own", "server", "links"):
                sys.exit("-calls: own (свой звонок), server (с сервера), links (по ссылкам) или default.")
            cur[k] = v
        else:
            lo, hi = RANGES[k]
            if not v.isdigit() or not lo <= int(v) <= hi:
                sys.exit("-%s: от %d до %d (или default)." % (k, lo, hi))
            cur[k] = int(v)
    return cur

def load(f):
    t = f.read().strip()
    return json.loads(t) if t else {}

# A VK token pasted by hand, as the csqtt app takes one (VkTokenParse): a vk1.a.… token, or the whole address the VK
# sign-in ends on (https://oauth.vk.ru/blank.html#access_token=…&expires_in=0&user_id=…). The client takes the token
# once at its start and never renews it, so a token that expires (expires_in > 0) is refused.
TOKEN = re.compile(r"^vk1\.a\.[A-Za-z0-9_.-]{20,}$")

def token(text):
    t = "".join(text.split())
    if TOKEN.match(t):
        return {"token": t, "user_id": ""}
    # VK ID's first answer to a fresh sign-in (…blank.html#payload={"type":"silent_token",…}): the same address opened
    # again in that browser gives the access_token (the csqtt app repeats the sign-in for it the same way)
    if "silent_token" in unquote(t) and "access_token=" not in t:
        sys.exit("VK выдал промежуточный адрес (silent_token), а нужен адрес с access_token. Откройте адрес из шага 1 ещё раз в том же браузере — во второй раз VK отдаст нужный.")
    q = {}
    for kv in t.partition("#")[2].split("&"):
        k, _, v = kv.partition("=")
        q[k] = unquote(v)
    if not TOKEN.match(q.get("access_token", "")):
        sys.exit("Это не адрес входа VK. Скопируйте весь адрес из адресной строки: он начинается с"
                 " https://oauth.vk.ru/blank.html#access_token=")
    try:
        expires = int(q.get("expires_in", "0"))
    except ValueError:
        expires = 0
    if expires > 0:
        sys.exit("У этого входа есть срок (expires_in=%d), а нужен бессрочный: войдите через адрес из шага 1 —"
                 " он даёт бессрочный, его адрес заканчивается на expires_in=0." % expires)
    return {"token": q["access_token"], "user_id": "".join(ch for ch in q.get("user_id", "") if ch.isdigit())}

def boot(v):
    return "VK_JS_BOOTSTRAP:" + base64.b64encode(json.dumps({"token": v["token"]}).encode()).decode()

if __name__ == "__main__":
    if sys.argv[1:2] == ["opts"]:
        print(json.dumps(opts(load(sys.stdin), sys.argv[2:])))
    elif len(sys.argv) == 3 and sys.argv[1] == "opt":
        o = {**DEFAULTS, **load(sys.stdin)}
        print(" · ".join("-%s %s" % kv for kv in o.items()) if sys.argv[2] == "all" else o[sys.argv[2]])
    elif sys.argv[1:] == ["parse"]:
        print(json.dumps(parse(sys.stdin.read())))
    elif len(sys.argv) == 3 and sys.argv[1] == "setline" and sys.argv[2] in ("2.0", "2.1"):
        print(json.dumps({**json.load(sys.stdin), "line": sys.argv[2]}))
    elif sys.argv[1:] == ["token"]:
        print(json.dumps(token(sys.stdin.read())))
    elif sys.argv[1:] == ["boot"]:
        print(boot(json.load(sys.stdin)))
    elif len(sys.argv) == 3 and sys.argv[1] == "get":
        v = json.load(sys.stdin).get(sys.argv[2], "")
        print(",".join(v) if isinstance(v, list) else v)
    else:
        sys.exit("usage: link.py parse | link.py get FIELD | link.py opts FLAG… | link.py opt NAME | link.py setline 2.0|2.1"
                 " | link.py token | link.py boot")
