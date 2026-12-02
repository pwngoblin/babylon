package notify

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"mime"
	"mime/quotedprintable"
	"net"
	"net/mail"
	"net/smtp"
	"os"
	"strconv"
	"strings"
	"time"
)

// Email is the optional SMTP section of notify.yaml. TLS is mandatory: with starttls (port 587, the default) the
// server must offer STARTTLS or nothing is sent; with implicit TLS (port 465) the connection is TLS from the start.
// The password is never in the file: password_env names the environment variable that holds it.
type Email struct {
	Host        string   `yaml:"host"`
	Port        int      `yaml:"port"`         // default 587 (starttls) or 465 (implicit)
	TLS         string   `yaml:"tls"`          // starttls (default) or implicit
	Username    string   `yaml:"username"`     // optional: no login when empty
	PasswordEnv string   `yaml:"password_env"` // environment variable holding the password
	From        string   `yaml:"from"`
	To          []string `yaml:"to"`
}

func (e *Email) enabled() bool { return e != nil && e.Host != "" }

func (e *Email) validate() error {
	if strings.ContainsAny(e.Host, " /\r\n") {
		return errors.New("email.host must be a host name")
	}
	switch e.TLS {
	case "":
		e.TLS = "starttls"
	case "starttls", "implicit":
	default:
		return errors.New("email.tls must be starttls or implicit (unencrypted mail is not supported)")
	}
	if e.Port == 0 {
		e.Port = 587
		if e.TLS == "implicit" {
			e.Port = 465
		}
	}
	if e.Port < 1 || e.Port > 65535 {
		return errors.New("email.port out of range")
	}
	if _, err := mail.ParseAddress(e.From); err != nil {
		return fmt.Errorf("email.from: %w", err)
	}
	if len(e.To) == 0 {
		return errors.New("email.to needs at least one recipient")
	}
	for _, t := range e.To {
		if _, err := mail.ParseAddress(t); err != nil {
			return fmt.Errorf("email.to %q: %w", t, err)
		}
	}
	if e.Username != "" && e.PasswordEnv == "" {
		return errors.New("email.username needs email.password_env (the name of the environment variable that holds the password)")
	}
	return nil
}

// smtpTLS builds the TLS config; tests replace it to trust a throwaway certificate.
var smtpTLS = func(host string) *tls.Config { return &tls.Config{ServerName: host, MinVersion: tls.VersionTLS12} }

// sendEmail delivers the message. Credentials and recipients never appear in returned errors beyond the host name.
func (e *Email) send(ctx context.Context, m *Message) error {
	pw := ""
	if e.Username != "" {
		if pw = os.Getenv(e.PasswordEnv); pw == "" {
			return fmt.Errorf("email: environment variable %s is empty", e.PasswordEnv)
		}
	}
	addr := net.JoinHostPort(e.Host, strconv.Itoa(e.Port))
	ctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	d := net.Dialer{}
	conn, err := d.DialContext(ctx, "tcp", addr)
	if err != nil {
		return fmt.Errorf("email: cannot connect to %s: %v", addr, err)
	}
	if dl, ok := ctx.Deadline(); ok {
		_ = conn.SetDeadline(dl)
	}
	if e.TLS == "implicit" {
		conn = tls.Client(conn, smtpTLS(e.Host))
	}
	c, err := smtp.NewClient(conn, e.Host)
	if err != nil {
		conn.Close()
		return fmt.Errorf("email: %s did not greet: %v", e.Host, err)
	}
	defer c.Close()
	if e.TLS == "starttls" {
		if ok, _ := c.Extension("STARTTLS"); !ok {
			return fmt.Errorf("email: %s does not offer STARTTLS; refusing to send unencrypted", e.Host)
		}
		if err := c.StartTLS(smtpTLS(e.Host)); err != nil {
			return fmt.Errorf("email: TLS to %s failed: %v", e.Host, err)
		}
	}
	if e.Username != "" {
		if err := c.Auth(smtp.PlainAuth("", e.Username, pw, e.Host)); err != nil { // only ever after TLS
			return fmt.Errorf("email: login to %s failed", e.Host)
		}
	}
	from, _ := mail.ParseAddress(e.From)
	if err := c.Mail(from.Address); err != nil {
		return fmt.Errorf("email: sender refused by %s", e.Host)
	}
	var rcpt []string
	for _, t := range e.To {
		a, _ := mail.ParseAddress(t)
		if err := c.Rcpt(a.Address); err != nil {
			return fmt.Errorf("email: a recipient was refused by %s", e.Host)
		}
		rcpt = append(rcpt, a.String())
	}
	w, err := c.Data()
	if err != nil {
		return fmt.Errorf("email: %s refused the message", e.Host)
	}
	if _, err := io.WriteString(w, e.render(from.String(), rcpt, m)); err != nil {
		return err
	}
	if err := w.Close(); err != nil {
		return fmt.Errorf("email: %s did not accept the message", e.Host)
	}
	return c.Quit()
}

// render builds the RFC 5322 message. Every header value is stripped of line breaks (scanned text can be hostile) and
// the subject and body are encoded so non-ASCII titles survive.
func (e *Email) render(from string, to []string, m *Message) string {
	subject := "Babylon: new findings"
	if m.NewTotal > 0 {
		subject = fmt.Sprintf("Babylon: %d new finding(s) in scan %d", m.NewTotal, m.ScanID)
	}
	var b strings.Builder
	h := func(k, v string) {
		fmt.Fprintf(&b, "%s: %s\r\n", k, strings.NewReplacer("\r", " ", "\n", " ").Replace(v))
	}
	h("From", from)
	h("To", strings.Join(to, ", "))
	h("Subject", mime.QEncoding.Encode("utf-8", subject))
	h("Date", time.Now().Format(time.RFC1123Z))
	h("MIME-Version", "1.0")
	h("Content-Type", `text/plain; charset="utf-8"`)
	h("Content-Transfer-Encoding", "quoted-printable")
	b.WriteString("\r\n")
	qp := quotedprintable.NewWriter(&b)
	_, _ = qp.Write([]byte(strings.ReplaceAll(m.Text, "\n", "\r\n")))
	_ = qp.Close()
	return b.String()
}
