package main

// csq-socks set -mtu N -dns X -port N -streams N -calls X -routes X (-X default = back to the default, -reset = all of them), as
// link.py opts on Linux. Kept in settings.json beside conn.json, so a new link keeps them. Linux compiles this file too
// (csqs-socks reads the settings a run is planned from); its optPath is in linux/client.go.

import (
	"encoding/json"
	"fmt"
	"net/netip"
	"net/url"
	"strconv"
	"strings"
)

type settings struct {
	MTU      int    `json:"mtu,omitempty"`
	DNS      string `json:"dns,omitempty"`
	Port     int    `json:"port,omitempty"`
	Streams  int    `json:"streams,omitempty"`
	Fallback string `json:"fallback,omitempty"` // a router's: block | "" (direct)
	Networks bool   `json:"networks,omitempty"` // a router's: the server's users may open the home networks its owner names
	Calls    string `json:"calls,omitempty"`    // own | server | links: how a 2.5/2.6 link gets its calls ("": as the link says)
	Routes   string `json:"routes,omitempty"`   // off: the server's routing rule is not followed, unless it is forced ("": it is)
}

const dnsForms = "default, адрес IPv4 (1.1.1.1 или 1.1.1.1,8.8.8.8), tls://IP[:ПОРТ][#ИМЯ] (DoT) или https://адрес (DoH). Туннель передаёт только IPv4"

func loadOpts() settings {
	var o settings
	if b, err := readFile(optPath); err == nil {
		json.Unmarshal(b, &o)
	}
	return o
}

// with the defaults filled in
func (o settings) eff() settings {
	if o.MTU == 0 {
		o.MTU = 1500
	}
	if o.DNS == "" {
		o.DNS = "default"
	}
	if o.Port == 0 {
		o.Port = 1089
	}
	if o.Streams == 0 {
		o.Streams = 10
	}
	return o
}

func (o settings) String() string {
	e := o.eff()
	if router {
		return fmt.Sprintf("-fallback %s · -mtu %d · -dns %s · -streams %d · -calls %s · -routes %s · -networks %s", firstNonEmpty(e.Fallback, "direct"), e.MTU, e.DNS, e.Streams, firstNonEmpty(e.Calls, "default"), firstNonEmpty(e.Routes, "server"), map[bool]string{true: "on", false: "off"}[e.Networks])
	}
	return fmt.Sprintf("-mtu %d · -dns %s · -port %d · -streams %d · -calls %s · -routes %s", e.MTU, e.DNS, e.Port, e.Streams, firstNonEmpty(e.Calls, "default"), firstNonEmpty(e.Routes, "server"))
}

func checkDNS(v string) (string, error) {
	if router && v != "default" {
		if ip, err := netip.ParseAddr(v); err != nil || !ip.Is4() || ip.IsPrivate() || ip.IsLoopback() {
			return "", fmt.Errorf("-dns на роутере: default или один адрес IPv4 в интернете (1.1.1.1). Имена и так спрашиваются внутри туннеля.\n" +
				"Свой DNS дома или DoH настройте в LuCI: csq-socks его не меняет.")
		}
	}
	switch {
	case v == "default":
		return v, nil
	case strings.HasPrefix(v, "https://"):
		if u, err := url.Parse(v); err == nil && u.Hostname() != "" {
			if ip, err := netip.ParseAddr(u.Hostname()); err != nil || ip.Is4() {
				return v, nil
			}
		}
	case strings.HasPrefix(v, "tls://"):
		if _, _, ok := dotAddr(v); ok {
			return v, nil
		}
	default:
		var ips []string
		for _, a := range strings.Split(v, ",") {
			ip, err := netip.ParseAddr(strings.TrimSpace(a))
			if err != nil || !ip.Is4() {
				return "", fmt.Errorf("-dns принимает: %s.", dnsForms)
			}
			ips = append(ips, ip.String())
		}
		return strings.Join(ips, ","), nil
	}
	return "", fmt.Errorf("-dns принимает: %s.", dnsForms)
}

func applyOpts(o settings, args []string) (settings, error) {
	ranges := map[string][2]int{"mtu": {576, 1500}, "port": {1, 65535}, "streams": {3, 100}} // streams: the client clamps -n to 3..100
	for i := 0; i < len(args); i++ {
		a := strings.TrimLeft(args[i], "-")
		if a == "reset" {
			o = settings{}
			continue
		}
		k, v, eq := strings.Cut(a, "=")
		if router && k == "port" {
			return o, fmt.Errorf("На роутере прокси нет, поэтому нет и -port.")
		}
		if _, known := ranges[k]; !known && k != "dns" && k != "calls" && k != "routes" && !(router && (k == "fallback" || k == "networks")) {
			return o, fmt.Errorf("Нет настройки -%s: csq-socks set принимает %s (или -reset).", k,
				map[bool]string{true: "-fallback -networks -mtu -dns -streams -calls -routes", false: "-mtu -dns -port -streams -calls -routes"}[router])
		}
		if !eq {
			if i+1 >= len(args) {
				return o, fmt.Errorf("Для -%s нужно значение.", k)
			}
			i++
			v = args[i]
		}
		if k == "fallback" {
			switch v {
			case "default", "direct":
				o.Fallback = ""
			case "block":
				o.Fallback = v
			default:
				return o, fmt.Errorf("-fallback: direct (без туннеля дом в обычном интернете) или block (без туннеля интернета дома нет).")
			}
			continue
		}
		if k == "networks" {
			switch v {
			case "on", "off", "default":
				o.Networks = v == "on"
			default:
				return o, fmt.Errorf("-networks: on (пользователям сервера открыты домашние сети, которые назвал его владелец) или off (закрыты).")
			}
			continue
		}
		if k == "routes" {
			switch v {
			case "default", "server":
				o.Routes = ""
			case "off":
				o.Routes = v
			default:
				return o, fmt.Errorf("-routes: server (действуют маршруты сервера) или off (не действуют).")
			}
			continue
		}
		if k == "calls" {
			switch v {
			case "default":
				o.Calls = ""
			case "own", "server", "links":
				o.Calls = v
			default:
				return o, fmt.Errorf("-calls: own (свой звонок), server (с сервера), links (по ссылкам) или default.")
			}
			continue
		}
		if k == "dns" {
			if v == "default" {
				o.DNS = ""
			} else if d, err := checkDNS(v); err != nil {
				return o, err
			} else {
				o.DNS = d
			}
			continue
		}
		n := 0
		if v != "default" {
			r := ranges[k]
			var err error
			if n, err = strconv.Atoi(v); err != nil || n < r[0] || n > r[1] {
				return o, fmt.Errorf("-%s: от %d до %d (или default).", k, r[0], r[1])
			}
		}
		switch k {
		case "mtu":
			o.MTU = n
		case "port":
			o.Port = n
		case "streams":
			o.Streams = n
		}
	}
	return o, nil
}

func firstNonEmpty(a, b string) string {
	if a != "" {
		return a
	}
	return b
}
