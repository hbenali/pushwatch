package notify

import (
	"bufio"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/hbenali/pushwatch/internal/config"
	"github.com/hbenali/pushwatch/internal/event"
)

var sample = event.Event{Source: "test", Registry: "ghcr.io", Repository: "a/b<c>", Tag: "v1",
	Digest: "sha256:abc", PushedAt: time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC)}

func TestSlackDiscordWebhook(t *testing.T) {
	var body []byte
	var hdr http.Header
	ts := httptest.NewServer(http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
		body, _ = io.ReadAll(r.Body)
		hdr = r.Header.Clone()
	}))
	defer ts.Close()
	ctx := context.Background()

	n, _ := New(config.Notifier{Type: "slack", URL: ts.URL})
	if err := n.Send(ctx, sample); err != nil {
		t.Fatal(err)
	}
	var sl struct{ Text string }
	_ = json.Unmarshal(body, &sl)
	if !strings.Contains(sl.Text, "a/b&lt;c&gt;") {
		t.Fatalf("slack text must escape <>&: %s", body)
	}

	n, _ = New(config.Notifier{Type: "discord", URL: ts.URL})
	if err := n.Send(ctx, sample); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(body), `"allowed_mentions":{"parse":[]}`) {
		t.Fatalf("discord must disable mentions: %s", body)
	}

	n, _ = New(config.Notifier{Type: "webhook", URL: ts.URL, Secret: "s3cret", Headers: map[string]string{"X-Env": "prod"}})
	if err := n.Send(ctx, sample); err != nil {
		t.Fatal(err)
	}
	m := hmac.New(sha256.New, []byte("s3cret"))
	m.Write(body)
	if hdr.Get("X-Pushwatch-Signature") != "sha256="+hex.EncodeToString(m.Sum(nil)) || hdr.Get("X-Env") != "prod" {
		t.Fatalf("headers %v", hdr)
	}
	var e event.Event
	if json.Unmarshal(body, &e) != nil || e.Tag != "v1" {
		t.Fatalf("payload %s", body)
	}
}

func TestHTTPErrorHidesURL(t *testing.T) {
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { http.Error(w, "nope", 500) }))
	ts.Close() // connection refused; error text would contain the URL
	n, _ := New(config.Notifier{Type: "slack", URL: ts.URL + "/secret-path"})
	err := n.Send(context.Background(), sample)
	if err == nil || strings.Contains(err.Error(), "secret-path") {
		t.Fatalf("error must not leak the webhook URL: %v", err)
	}
}

// fakeSMTP accepts one message and returns the raw DATA.
func fakeSMTP(t *testing.T) (addr string, got chan string) {
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = l.Close() })
	got = make(chan string, 1)
	go func() {
		c, err := l.Accept()
		if err != nil {
			return
		}
		defer func() { _ = c.Close() }()
		r := bufio.NewReader(c)
		w := func(s string) { _, _ = c.Write([]byte(s + "\r\n")) }
		w("220 fake")
		var data strings.Builder
		inData := false
		for {
			line, err := r.ReadString('\n')
			if err != nil {
				return
			}
			line = strings.TrimRight(line, "\r\n")
			if inData {
				if line == "." {
					inData = false
					got <- data.String()
					w("250 ok")
					continue
				}
				data.WriteString(line + "\n")
				continue
			}
			switch cmd := strings.ToUpper(line); {
			case strings.HasPrefix(cmd, "EHLO"):
				w("250-fake")
				w("250 AUTH PLAIN")
			case strings.HasPrefix(cmd, "AUTH"):
				w("235 ok")
			case strings.HasPrefix(cmd, "DATA"):
				inData = true
				w("354 go")
			case strings.HasPrefix(cmd, "QUIT"):
				w("221 bye")
				return
			default:
				w("250 ok")
			}
		}
	}()
	return l.Addr().String(), got
}

func TestEmail(t *testing.T) {
	addr, got := fakeSMTP(t)
	host, port, _ := net.SplitHostPort(addr)
	var p int
	for _, ch := range port {
		p = p*10 + int(ch-'0')
	}
	n, err := New(config.Notifier{Type: "email", Host: host, Port: p, TLS: "none", Username: "u", Password: "p",
		From: "Push <push@example.com>", To: []string{"ops@example.com"}})
	if err != nil {
		t.Fatal(err)
	}
	e := sample
	e.Tag = "v1\r\nBcc: evil@example.com" // header injection attempt
	if err := n.Send(context.Background(), e); err != nil {
		t.Fatal(err)
	}
	msg := <-got
	if !strings.Contains(msg, "Subject:") || !strings.Contains(msg, "ops@example.com") || !strings.Contains(msg, "sha256:abc") {
		t.Fatalf("message:\n%s", msg)
	}
	headers, _, _ := strings.Cut(msg, "\n\n")
	for _, l := range strings.Split(headers, "\n") {
		if strings.HasPrefix(l, "Bcc:") {
			t.Fatalf("header injection:\n%s", msg)
		}
	}
}

func TestEmailStripsControlCharsFromEvent(t *testing.T) {
	addr, got := fakeSMTP(t)
	host, port, _ := net.SplitHostPort(addr)
	p := 0
	for _, ch := range port {
		p = p*10 + int(ch-'0')
	}
	n, _ := New(config.Notifier{Type: "email", Host: host, Port: p, TLS: "none",
		From: "push@example.com", To: []string{"ops@example.com"}})
	e := sample
	e.Actor = "bob\r\n.\r\nRCPT TO:<evil@example.com>"
	if err := n.Send(context.Background(), e); err != nil {
		t.Fatal(err)
	}
	msg := <-got
	if strings.Contains(msg, "\nRCPT TO:") || strings.Contains(msg, "bob\r") || !strings.Contains(msg, "Pushed by: bob.RCPT TO:<evil@example.com>") {
		t.Fatalf("control characters must be stripped from the body:\n%s", msg)
	}
}

// Regression: a notifier URL that redirects must not be followed; the
// notification (and any signature header) would be resent to another host.
func TestNotifiersDoNotFollowRedirects(t *testing.T) {
	var hits int
	target := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { hits++ }))
	defer target.Close()
	redir := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, target.URL, http.StatusTemporaryRedirect)
	}))
	defer redir.Close()
	for _, typ := range []string{"slack", "discord", "webhook"} {
		n, _ := New(config.Notifier{Type: typ, URL: redir.URL, Secret: "s"})
		if err := n.Send(context.Background(), sample); err == nil {
			t.Errorf("%s: a redirect must be an error", typ)
		}
	}
	if hits != 0 {
		t.Fatalf("the redirect target received %d requests", hits)
	}
}
