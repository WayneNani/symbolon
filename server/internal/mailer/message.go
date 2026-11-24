package mailer

import (
	"bytes"
	"encoding/hex"
	"io"
	"mime"
	"mime/quotedprintable"
	"net/url"
	"strings"
	"time"

	"github.com/WayneNani/symbolon/core/mailconfirm"
)

// Message is the input of the one template (MC-11): the configured origin and sender, the opened address, the link
// kind, the code, the date and a random message id. Nothing else, and no text from users.
type Message struct {
	Origin string
	From   string
	To     string
	Kind   byte
	Code   string
	Date   time.Time
	ID     string
}

// subject is fixed (RFC 2047 encoded).
const subject = "Symbolon: Bestätigungscode / confirmation code"

// kindPhrases are the only variable phrases besides code and origin (German, English).
var kindPhrases = map[byte][2]string{
	mailconfirm.KindShare:   {"eines Freigabe-Links", "a share link"},
	mailconfirm.KindRequest: {"eines Anfrage-Links", "a request link"},
}

// Render builds the message (MC-11). The caller has checked To (mailconfirm.Open), From and Origin (New) and the code
// (six digits), so no value can carry a line break into the header.
func Render(m Message) []byte {
	kind := kindPhrases[m.Kind]
	body := "Dein Bestätigungscode: " + m.Code + "\n\n" +
		"Jemand hat auf der Seite " + kind[0] + " von " + m.Origin + " einen Code für diese Adresse " +
		"angefordert. Der Code gilt 10 Minuten. Gib ihn nur auf dieser Seite ein und nenne ihn niemandem. Wenn du " +
		"keinen Code angefordert hast, ignoriere diese Mail; ohne den Link ist der Code nutzlos.\n\n" +
		"Your confirmation code: " + m.Code + "\n\n" +
		"Someone asked for a code for this address on the page of " + kind[1] + " of " + m.Origin + ". The code " +
		"is valid for 10 minutes. Enter it only on that page and do not give it to anyone. If you did not ask for a " +
		"code, ignore this mail; without the link the code is useless.\n"
	var b bytes.Buffer
	header := func(k, v string) { b.WriteString(k + ": " + v + "\r\n") }
	header("From", "Symbolon <"+m.From+">")
	header("To", "<"+m.To+">")
	header("Subject", mime.QEncoding.Encode("utf-8", subject))
	header("Date", m.Date.UTC().Format(time.RFC1123Z))
	header("Message-ID", "<"+m.ID+"@"+domain(m.From)+">")
	header("MIME-Version", "1.0")
	header("Content-Type", "text/plain; charset=utf-8")
	header("Content-Transfer-Encoding", "quoted-printable")
	header("Auto-Submitted", "auto-generated")
	b.WriteString("\r\n")
	qp := quotedprintable.NewWriter(&b)
	_, _ = qp.Write([]byte(strings.ReplaceAll(body, "\n", "\r\n"))) // writes to a bytes.Buffer never fail
	_ = qp.Close()
	return b.Bytes()
}

// domain returns the domain of a checked address.
func domain(address string) string { return address[strings.LastIndexByte(address, '@')+1:] }

// messageID returns 16 random bytes in hex.
func messageID(random io.Reader) string {
	var b [16]byte
	if _, err := io.ReadFull(random, b[:]); err != nil {
		panic("mailer: no randomness for a message id")
	}
	return hex.EncodeToString(b[:])
}

// CheckOrigin accepts exactly an https origin with a host name of letters, digits, dots and hyphens and an optional
// port, the form of SYMBOLON_ORIGIN, so that it is safe in the template.
func CheckOrigin(origin string) error {
	u, err := url.Parse(origin)
	if err != nil {
		return ErrConfig
	}
	if u.Scheme != "https" {
		return ErrConfig
	}
	if u.Scheme+"://"+u.Host != origin {
		return ErrConfig
	}
	host := u.Hostname()
	if host == "" {
		return ErrConfig
	}
	if strings.Trim(host, hostChars) != "" {
		return ErrConfig
	}
	return nil
}

// hostChars are the characters of a host name in an origin.
const hostChars = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789.-"
