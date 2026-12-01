package notify

import (
	"context"
	"crypto/tls"
	"fmt"
	"mime"
	"mime/quotedprintable"
	"net"
	"net/mail"
	"net/smtp"
	"strconv"
	"strings"
	"text/template"
	"time"

	"github.com/hbenali/pushwatch/internal/config"
	"github.com/hbenali/pushwatch/internal/event"
)

type email struct {
	c   config.Notifier
	tpl *template.Template
}

func newEmail(c config.Notifier, tpl *template.Template) *email {
	if c.TLS == "" {
		c.TLS = "starttls"
	}
	if c.Port == 0 {
		switch c.TLS {
		case "tls":
			c.Port = 465
		case "none":
			c.Port = 25
		default:
			c.Port = 587
		}
	}
	return &email{c: c, tpl: tpl}
}

// oneLine strips anything that could break out of a header.
func oneLine(s string) string {
	return strings.Map(func(r rune) rune {
		if r == '\r' || r == '\n' || r < 0x20 {
			return ' '
		}
		return r
	}, s)
}

func (n *email) message(e event.Event, body string) []byte {
	from, _ := mail.ParseAddress(n.c.From)
	var to []string
	for _, a := range n.c.To {
		p, _ := mail.ParseAddress(a)
		to = append(to, p.String())
	}
	var b strings.Builder
	h := func(k, v string) { b.WriteString(k + ": " + v + "\r\n") }
	h("From", from.String())
	h("To", strings.Join(to, ", "))
	h("Subject", mime.QEncoding.Encode("utf-8", oneLine("[pushwatch] "+e.Ref())))
	h("Date", time.Now().Format(time.RFC1123Z))
	h("Message-ID", fmt.Sprintf("<%d.%d@pushwatch>", time.Now().UnixNano(), len(body)))
	h("MIME-Version", "1.0")
	h("Content-Type", `text/plain; charset="utf-8"`)
	h("Content-Transfer-Encoding", "quoted-printable")
	b.WriteString("\r\n")
	qp := quotedprintable.NewWriter(&b)
	_, _ = qp.Write([]byte(strings.ReplaceAll(body, "\n", "\r\n")))
	_ = qp.Close()
	return []byte(b.String())
}

func (n *email) Send(ctx context.Context, e event.Event) error {
	// Registry-controlled strings (tag, actor, URL, ...) must not carry
	// control characters into the message, whatever the template does.
	e = cleanEvent(e)
	body, err := render(n.tpl, e)
	if err != nil {
		return err
	}
	host := n.c.Host
	addr := net.JoinHostPort(host, strconv.Itoa(n.c.Port))
	tlsCfg := &tls.Config{ServerName: host, MinVersion: tls.VersionTLS12}

	d := net.Dialer{Timeout: 10 * time.Second}
	conn, err := d.DialContext(ctx, "tcp", addr)
	if err != nil {
		return err
	}
	_ = conn.SetDeadline(time.Now().Add(30 * time.Second))
	if n.c.TLS == "tls" {
		conn = tls.Client(conn, tlsCfg)
	}
	c, err := smtp.NewClient(conn, host)
	if err != nil {
		_ = conn.Close()
		return err
	}
	defer func() { _ = c.Close() }()
	if n.c.TLS == "starttls" {
		if err := c.StartTLS(tlsCfg); err != nil {
			return fmt.Errorf("starttls: %w", err)
		}
	}
	if n.c.Username != "" {
		// PlainAuth refuses to send credentials over an unencrypted
		// connection to anything but localhost.
		if err := c.Auth(smtp.PlainAuth("", n.c.Username, n.c.Password, host)); err != nil {
			return fmt.Errorf("auth: %w", err)
		}
	}
	from, _ := mail.ParseAddress(n.c.From)
	if err := c.Mail(from.Address); err != nil {
		return err
	}
	for _, a := range n.c.To {
		p, _ := mail.ParseAddress(a)
		if err := c.Rcpt(p.Address); err != nil {
			return err
		}
	}
	w, err := c.Data()
	if err != nil {
		return err
	}
	if _, err := w.Write(n.message(e, body)); err != nil {
		return err
	}
	if err := w.Close(); err != nil {
		return err
	}
	return c.Quit()
}

// cleanEvent returns e with control characters removed from every string.
func cleanEvent(e event.Event) event.Event {
	strip := func(s string) string {
		return strings.Map(func(r rune) rune {
			if r < 0x20 || r == 0x7f {
				return -1
			}
			return r
		}, s)
	}
	e.Source, e.Registry, e.Repository = strip(e.Source), strip(e.Registry), strip(e.Repository)
	e.Tag, e.Digest, e.Actor, e.URL = strip(e.Tag), strip(e.Digest), strip(e.Actor), strip(e.URL)
	return e
}
