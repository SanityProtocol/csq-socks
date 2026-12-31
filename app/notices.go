package main

// The messages a csqttPanel or swg-panel owner writes to the holder of a link (csqtt 2.6: «Сообщения»). The 2.6.1 core reads them for a
// client that reads its events, and tells the server they arrived, so they must be shown: up and tun show the ones not
// shown yet, once each and again only after an edit; status shows every live one. Kept in messages.json.

import (
	"encoding/json"
	"fmt"
	"os"
	"strings"
	"time"
	"unicode"
)

const (
	noticeRunes = 1000 // the server's own limits
	noticeLines = 20
	noticesMax  = 20
	// the seconds left are counted again at every set: a smaller move is the same expiry, not a reason to write
	noticeSlack = 60
)

type notice struct {
	ID    string `json:"id"`
	Rev   int64  `json:"rev"`
	Text  string `json:"text"`
	At    int64  `json:"at,omitempty"` // written (s, the server's clock)
	Until int64  `json:"until"`        // goes (s, this clock: the server sends the seconds left)
	Shown bool   `json:"shown,omitempty"`
}

type notices struct {
	For  string   `json:"for"`
	List []notice `json:"list"`
}

func loadNotices(path string, c conn) notices {
	var n notices
	if b, err := readFile(path); err != nil || json.Unmarshal(b, &n) != nil || n.For != connKey(c) {
		return notices{For: connKey(c)}
	}
	return n
}

// takeNotices: the server's whole set, over the kept one; a message kept at the same edit keeps that it was shown
func takeNotices(path string, c conn, message string, now time.Time) {
	var m struct {
		Version int `json:"version"`
		Notices []struct {
			ID   string `json:"id"`
			Rev  int64  `json:"rev"`
			Text string `json:"text"`
			At   int64  `json:"created_at"`
			Left int64  `json:"expires_in"`
		} `json:"notices"`
	}
	if json.Unmarshal([]byte(message), &m) != nil || m.Version != 1 {
		return
	}
	old := loadNotices(path, c)
	n := notices{For: old.For}
	same := true
	for _, s := range m.Notices {
		text := cleanText(s.Text)
		if s.ID == "" || len(s.ID) > 32 || s.Rev <= 0 || s.Left <= 0 || text == "" || len(n.List) == noticesMax {
			continue
		}
		e := notice{ID: s.ID, Rev: s.Rev, Text: text, At: s.At, Until: now.Unix() + s.Left}
		kept := false
		for _, k := range old.List {
			if k.ID == e.ID && k.Rev == e.Rev {
				kept, e.Shown = true, k.Shown
				if d := e.Until - k.Until; d <= noticeSlack && d >= -noticeSlack {
					e.Until = k.Until
				}
				same = same && k == e
			}
		}
		same = same && kept
		n.List = append(n.List, e)
	}
	if same && len(n.List) == len(old.List) {
		return
	}
	b, _ := json.Marshal(n)
	replaceFile(path, append(b, '\n'))
}

// showNotices: the live messages as the screen shows them — all, or those not shown yet — and marks them shown
func showNotices(path string, c conn, all bool, now time.Time) []string {
	n := loadNotices(path, c)
	var out []string
	if forLog { // another person's words: that they are there is enough
		left := 0
		for _, e := range n.List {
			if e.Until > now.Unix() {
				left++
			}
		}
		if left > 0 {
			out = append(out, fmt.Sprintf("Сообщений владельца сервера: %d", left))
		}
		return out
	}
	marked := false
	for i, e := range n.List {
		if e.Until <= now.Unix() || e.Shown && !all {
			continue
		}
		head := "Сообщение владельца сервера"
		if e.At > 0 {
			head += time.Unix(e.At, 0).Format(" (02.01.2006 15:04)")
		}
		out = append(out, head+":")
		for _, l := range strings.Split(cleanText(e.Text), "\n") {
			out = append(out, "  "+l)
		}
		if !e.Shown {
			n.List[i].Shown, marked = true, true
		}
	}
	if marked {
		b, _ := json.Marshal(n)
		if err := replaceFile(path, append(b, '\n')); err != nil {
			fmt.Fprintln(os.Stderr, err)
		}
	}
	return out
}

// cleanText: another person's text for a terminal. Nothing that moves the cursor, colours, reverses or hides text gets through:
// of the control and format characters only the line break; and it is cut to the server's own length.
func cleanText(s string) string {
	s = strings.ReplaceAll(strings.ReplaceAll(s, "\r\n", "\n"), "\t", " ")
	var lines []string
	runes := 0
	for _, l := range strings.Split(s, "\n") {
		l = strings.TrimRight(strings.Map(func(r rune) rune {
			if r == 0xa0 {
				r = ' '
			}
			if runes >= noticeRunes || r == unicode.ReplacementChar || !unicode.IsPrint(r) {
				return -1
			}
			runes++
			return r
		}, l), " ")
		if l == "" && (len(lines) == 0 || lines[len(lines)-1] == "") {
			continue
		}
		lines = append(lines, l)
	}
	if len(lines) > noticeLines {
		lines = append(lines[:noticeLines:noticeLines], "…")
	}
	return strings.TrimSpace(strings.Join(lines, "\n"))
}
