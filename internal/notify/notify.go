// Package notify delivers push events to email, Slack, Discord or a webhook.
package notify

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strings"
	"text/template"
	"time"

	"github.com/hbenali/pushwatch/internal/config"
	"github.com/hbenali/pushwatch/internal/event"
)

// Notifier delivers one event.
type Notifier interface {
	Send(ctx context.Context, e event.Event) error
}

// DefaultTemplate is the message body when a notifier sets no template.
const DefaultTemplate = `New push: {{.Ref}}
{{if .Digest}}Digest: {{.Digest}}
{{end}}{{with .Details}}{{if .BadgeText}}Verification: {{.BadgeText}}
{{end}}{{range .Platforms}}  {{.Name}}  {{.Digest}}
{{end}}{{end}}{{if .Actor}}Pushed by: {{.Actor}}
{{end}}Time: {{.PushedAt.Format "2006-01-02 15:04:05 MST"}}
Source: {{.Source}}{{if .URL}}
{{.URL}}{{end}}`

// New builds the notifier for a config entry.
func New(c config.Notifier) (Notifier, error) {
	tpl, err := template.New("msg").Option("missingkey=error").Parse(orDefault(c.Template, DefaultTemplate))
	if err != nil {
		return nil, fmt.Errorf("template: %w", err)
	}
	// A webhook URL answering with a redirect is a misconfiguration or an
	// attack; following it would resend the notification elsewhere.
	client := &http.Client{Timeout: 15 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	switch c.Type {
	case "slack":
		return &chat{url: c.URL, tpl: tpl, client: client, kind: "slack"}, nil
	case "discord":
		return &chat{url: c.URL, tpl: tpl, client: client, kind: "discord"}, nil
	case "webhook":
		return &webhook{c: c, client: client}, nil
	case "email":
		return newEmail(c, tpl), nil
	}
	return nil, fmt.Errorf("unknown notifier type %q", c.Type)
}

func orDefault(s, d string) string {
	if s == "" {
		return d
	}
	return s
}

type view struct {
	event.Event
	Ref, Image string
}

func render(t *template.Template, e event.Event) (string, error) {
	var b bytes.Buffer
	if err := t.Execute(&b, view{Event: e, Ref: e.Ref(), Image: e.Image()}); err != nil {
		return "", err
	}
	return b.String(), nil
}

// post sends a JSON body and treats anything but 2xx as an error.
func post(ctx context.Context, c *http.Client, url string, body []byte, headers map[string]string) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, url, bytes.NewReader(body))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("User-Agent", "pushwatch")
	for k, v := range headers {
		req.Header.Set(k, v)
	}
	resp, err := c.Do(req) // #nosec G704 -- URL comes from operator config
	if err != nil {
		return fmt.Errorf("%s", redactURL(err.Error(), url))
	}
	defer func() { _ = resp.Body.Close() }()
	snippet, _ := io.ReadAll(io.LimitReader(resp.Body, 256))
	if resp.StatusCode < 200 || resp.StatusCode > 299 {
		return fmt.Errorf("HTTP %d: %s", resp.StatusCode, strings.TrimSpace(string(snippet)))
	}
	return nil
}

// redactURL keeps webhook URLs (which embed secrets) out of error messages.
func redactURL(msg, url string) string { return strings.ReplaceAll(msg, url, "<url>") }

type chat struct {
	url, kind string
	tpl       *template.Template
	client    *http.Client
}

func (n *chat) Send(ctx context.Context, e event.Event) error {
	text, err := render(n.tpl, e)
	if err != nil {
		return err
	}
	var payload any
	if n.kind == "slack" {
		// Slack mrkdwn: escape the three control characters.
		r := strings.NewReplacer("&", "&amp;", "<", "&lt;", ">", "&gt;")
		payload = map[string]any{"text": r.Replace(text)}
	} else {
		if len(text) > 1900 {
			text = text[:1900]
		}
		payload = map[string]any{
			"content":          text,
			"allowed_mentions": map[string]any{"parse": []string{}},
		}
	}
	b, err := json.Marshal(payload)
	if err != nil {
		return err
	}
	return post(ctx, n.client, n.url, b, nil)
}

type webhook struct {
	c      config.Notifier
	client *http.Client
}

func (n *webhook) Send(ctx context.Context, e event.Event) error {
	b, err := json.Marshal(e)
	if err != nil {
		return err
	}
	h := map[string]string{}
	for k, v := range n.c.Headers {
		h[k] = v
	}
	if n.c.Secret != "" {
		m := hmac.New(sha256.New, []byte(n.c.Secret))
		m.Write(b)
		h["X-Pushwatch-Signature"] = "sha256=" + hex.EncodeToString(m.Sum(nil))
	}
	return post(ctx, n.client, n.c.URL, b, h)
}
