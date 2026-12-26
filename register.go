// SPDX-License-Identifier: AGPL-3.0-only

package bisat

import (
	"context"
	"crypto/tls"
	"encoding/base64"
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"regexp"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"mellium.im/xmlstream"

	"github.com/confund0/siproxygo-lib/internal/xmpp"
	"github.com/confund0/siproxygo-lib/internal/xmpp/form"
	"github.com/confund0/siproxygo-lib/internal/xmpp/jid"
	"github.com/confund0/siproxygo-lib/internal/xmpp/stanza"
)

const nsIBRToken = "urn:xmpp:ibr-token:0"

const nsPARS = "urn:xmpp:pars:0"

type RegisterConfig struct {
	Domain      string
	Dial        func(ctx context.Context, addr string) (net.Conn, error)
	Addr        string
	Proxy       string
	DirectTLS   bool
	TLS         *tls.Config
	TLSPin      string
	Logger      *slog.Logger
	StanzaTrace io.Writer
	Preauth     string
}

const maxTokenLen = 1024

func validToken(s string) bool {
	return s != "" && len(s) <= maxTokenLen && utf8.ValidString(s) && !strings.ContainsFunc(s, unicode.IsControl)
}

type Registration struct {
	Form         Form
	Legacy       bool
	Instructions string
	URL          string
}

type FormMedia struct {
	Type, URI string
	Data      []byte
}

func preLogin(ctx context.Context, op string, cfg RegisterConfig, f func(ctx context.Context, c *Client, sess *xmpp.Session) error) error {
	domain, err := jid.Parse(cfg.Domain)
	if err == nil && (domain.Localpart() != "" || domain.Resourcepart() != "") {
		err = fmt.Errorf("domain %q is not a bare domain", cfg.Domain)
	}
	if err != nil {
		return fmt.Errorf("bisat: %s: domain: %w: %w", op, err, ErrInvalidArgument)
	}
	if cfg.Preauth != "" && !validToken(cfg.Preauth) {
		return fmt.Errorf("bisat: %s: preauth token: %w", op, ErrInvalidArgument)
	}

	c, err := newBase(domain, dialConfig{dial: cfg.Dial, addr: cfg.Addr, proxy: cfg.Proxy, directTLS: cfg.DirectTLS, tls: cfg.TLS, pin: cfg.TLSPin}, cfg.Logger, cfg.StanzaTrace)
	if err != nil {
		return err
	}

	defer func() {
		fctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		c.FlushTrace(fctx)
		cancel()
	}()

	conn, tlsCfg, verified, stop, err := c.dialTLS(ctx, target{local: domain})
	if err != nil {
		err = fmt.Errorf("bisat: %s: %w", op, err)
		c.log.Debug("prelogin dial failed", "event", "prelogin_dial_failed", "err", err)
		return err
	}
	defer stop()

	sess, err := xmpp.NewClientSession(xmpp.WithLogger(c.traceCtx(ctx), c.log), domain, conn, xmpp.StartTLS(tlsCfg))
	if err != nil {
		conn.Close()
		switch {
		case ctx.Err() != nil:
			err = fmt.Errorf("bisat: %s: %w", op, ctx.Err())
		default:
			if ce := asCertError(err); ce != nil {
				err = ce
			}
			err = fmt.Errorf("bisat: %s: %w", op, streamError(err))
			if verified.Load() {
				err = tlsDone{err}
			}
		}
		c.log.Debug("prelogin open failed", "event", "prelogin_failed", "err", err)
		return err
	}

	done := make(chan struct{})
	go func() {
		defer close(done)
		sess.Serve(nil)
	}()
	c.log.Debug("prelogin stream open", "event", "prelogin_open")

	ferr := sendPreauth(ctx, op, c, sess, cfg.Preauth)
	if ferr == nil {
		ferr = f(ctx, c, sess)
	}
	if ferr != nil {
		c.log.Debug("prelogin call failed", "event", "prelogin_call_failed", "err", ferr)
	}

	if err := sess.Close(); err != nil {
		c.log.Debug("prelogin close failed", "event", "prelogin_close_failed", "err", err)
	}
	select {
	case <-done:
	case <-time.After(closeWait):
	}
	sess.Conn().Close()
	c.log.Debug("prelogin stream closed", "event", "prelogin_closed")

	return ferr
}

func sendPreauth(ctx context.Context, op string, c *Client, sess *xmpp.Session, token string) error {
	if token == "" {
		return nil
	}
	if _, ok := sess.Feature(nsIBRToken); !ok {
		err := fmt.Errorf("bisat: %s: preauth: %w", op, ErrNotSupported)
		c.log.Debug("prelogin preauth unsupported", "event", "prelogin_preauth_unsupported")
		return err
	}
	payload := xmlstream.Wrap(nil, xml.StartElement{Name: xml.Name{Space: nsPARS, Local: "preauth"},
		Attr: []xml.Attr{{Name: xml.Name{Local: "token"}, Value: token}}})
	err := sess.UnmarshalIQElement(ctx, payload, stanza.IQ{Type: stanza.SetIQ, To: c.jid}, nil)
	if err != nil {
		var se stanza.Error
		cond := stanza.Condition("")
		if errors.As(err, &se) {
			cond = se.Condition
		}
		c.log.Debug("prelogin preauth failed", "event", "prelogin_preauth_failed", "condition", cond)
		if cond == stanza.ItemNotFound || cond == stanza.Forbidden {
			return fmt.Errorf("bisat: %s: %w: %w", op, ErrInviteInvalid, newStanzaError(&se))
		}
		return wrapIQErr(op, err)
	}
	c.log.Debug("prelogin preauth", "event", "prelogin_preauth")
	return nil
}

type registerReply struct {
	Instructions string            `xml:"instructions"`
	Registered   *struct{}         `xml:"registered"`
	Remove       *struct{}         `xml:"remove"`
	X            *registerXForm    `xml:"jabber:x:data x"`
	OOB          *registerOOB      `xml:"jabber:x:oob x"`
	Data         []registerBOBData `xml:"urn:xmpp:bob data"`
	Any          []registerLegacy  `xml:",any"`
}

type registerLegacy struct {
	XMLName  xml.Name
	Chardata string `xml:",chardata"`
}

type registerXForm struct {
	Fields []registerXField `xml:"field"`
}

type registerXField struct {
	Var      string            `xml:"var,attr"`
	Type     string            `xml:"type,attr"`
	Label    string            `xml:"label,attr"`
	Required *struct{}         `xml:"required"`
	Values   []string          `xml:"value"`
	Options  []registerXOption `xml:"option"`
	Media1   []registerMedia   `xml:"urn:xmpp:media-element media"`
	Media2   []registerMedia   `xml:"urn:xmpp:media:0 media"`
}

type registerXOption struct {
	Label string `xml:"label,attr"`
	Value string `xml:"value"`
}

type registerMedia struct {
	URIs []registerURI `xml:"uri"`
}

type registerURI struct {
	Type string `xml:"type,attr"`
	Text string `xml:",chardata"`
}

type registerOOB struct {
	URL string `xml:"url"`
}

type registerBOBData struct {
	CID  string `xml:"cid,attr"`
	Type string `xml:"type,attr"`
	Text string `xml:",chardata"`
}

var oobURLRe = regexp.MustCompile(`https://[^\s<>"]+`)

func RegistrationForm(ctx context.Context, cfg RegisterConfig) (Registration, error) {
	var reg Registration
	err := preLogin(ctx, "registration form", cfg, func(ctx context.Context, c *Client, sess *xmpp.Session) error {
		var reply registerReply
		payload := xmlstream.Wrap(nil, xml.StartElement{Name: xml.Name{Space: nsRegister, Local: "query"}})
		err := sess.UnmarshalIQElement(ctx, payload, stanza.IQ{Type: stanza.GetIQ, To: c.jid}, &reply)
		if err != nil {
			rerr := regErr("registration form", err)
			c.log.Debug("registration form failed", "event", "reg_form_failed", "err", rerr)
			return rerr
		}
		reg = newRegistration(reply, c.log)
		c.log.Debug("registration form", "event", "reg_form", "fields", len(reg.Form.Fields),
			"legacy", reg.Legacy, "media", countMedia(reg.Form.Fields), "url", reg.URL != "")
		return nil
	})
	return reg, err
}

func countMedia(fields []FormField) int {
	n := 0
	for _, f := range fields {
		n += len(f.Media)
	}
	return n
}

func Register(ctx context.Context, cfg RegisterConfig, r Registration) error {
	const op = "register"
	for _, f := range r.Form.Fields {
		if !f.Required || f.Type == "fixed" || hasValue(f.Values) {
			continue
		}
		return fmt.Errorf("bisat: %s: field %q: %w", op, f.Var, ErrInvalidArgument)
	}
	if r.Legacy {

		for _, f := range r.Form.Fields {
			if f.Var != "" && !legacyName.MatchString(f.Var) {
				return fmt.Errorf("bisat: %s: field %q: %w", op, f.Var, ErrInvalidArgument)
			}
		}
	}

	var payload xml.TokenReader
	var n int
	if r.Legacy {
		var fields xml.TokenReader
		fields, n = legacyFields(r.Form.Fields)
		payload = xmlstream.Wrap(fields, xml.StartElement{Name: xml.Name{Space: nsRegister, Local: "query"}})
	} else {
		var fields xml.TokenReader
		fields, n = submitFields(r.Form.Fields)
		x := xmlstream.Wrap(fields, xml.StartElement{Name: xml.Name{Space: form.NS, Local: "x"},
			Attr: []xml.Attr{{Name: xml.Name{Local: "type"}, Value: "submit"}}})
		payload = xmlstream.Wrap(x, xml.StartElement{Name: xml.Name{Space: nsRegister, Local: "query"}})
	}

	return preLogin(ctx, op, cfg, func(ctx context.Context, c *Client, sess *xmpp.Session) error {
		c.log.Debug("register submit", "event", "reg_submit", "legacy", r.Legacy, "fields", n)
		if err := sess.UnmarshalIQElement(ctx, payload, stanza.IQ{Type: stanza.SetIQ, To: c.jid}, nil); err != nil {
			rerr := regErr(op, err)
			var se *StanzaError
			cond := ""
			if errors.As(rerr, &se) {
				cond = se.Condition
			}
			c.log.Debug("register failed", "event", "reg_failed", "condition", cond)
			return rerr
		}
		return nil
	})
}

var legacyName = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9._-]*$`)

func hasValue(values []string) bool {
	for _, v := range values {
		if v != "" {
			return true
		}
	}
	return false
}

func submitFields(fields []FormField) (xml.TokenReader, int) {
	var parts []xml.TokenReader
	n := 0
	for _, f := range fields {
		if f.Var == "" || f.Type == "fixed" {
			continue
		}
		var values []xml.TokenReader
		for _, v := range f.Values {
			values = append(values, xmlstream.Wrap(xmlstream.Token(xml.CharData(v)),
				xml.StartElement{Name: xml.Name{Local: "value"}}))
		}
		attr := []xml.Attr{{Name: xml.Name{Local: "var"}, Value: f.Var}}
		if f.Type != "" {
			attr = append(attr, xml.Attr{Name: xml.Name{Local: "type"}, Value: f.Type})
		}
		parts = append(parts, xmlstream.Wrap(xmlstream.MultiReader(values...),
			xml.StartElement{Name: xml.Name{Local: "field"}, Attr: attr}))
		n++
	}
	return xmlstream.MultiReader(parts...), n
}

func legacyFields(fields []FormField) (xml.TokenReader, int) {
	var parts []xml.TokenReader
	n := 0
	for _, f := range fields {
		if f.Var == "" {
			continue
		}
		var inner xml.TokenReader
		if len(f.Values) > 0 && f.Values[0] != "" {
			inner = xmlstream.Token(xml.CharData(f.Values[0]))
		}
		parts = append(parts, xmlstream.Wrap(inner, xml.StartElement{Name: xml.Name{Local: f.Var}}))
		n++
	}
	return xmlstream.MultiReader(parts...), n
}

func newRegistration(reply registerReply, log *slog.Logger) Registration {
	reg := Registration{Instructions: reply.Instructions}
	bob := make(map[string]registerBOBData, len(reply.Data))
	for _, d := range reply.Data {
		bob[d.CID] = d
	}

	decoded := make(map[string][]byte, len(reply.Data))
	if reply.X != nil {
		for _, xf := range reply.X.Fields {
			typ := xf.Type
			if typ == "" {
				typ = "text-single"
			}
			ff := FormField{Var: xf.Var, Type: typ, Label: xf.Label, Values: xf.Values, Required: xf.Required != nil}
			for _, o := range xf.Options {
				ff.Options = append(ff.Options, FormOption(o))
			}
			for _, m := range append(xf.Media1, xf.Media2...) {
				for _, u := range m.URIs {
					ff.Media = append(ff.Media, fieldMedia(u, bob, decoded, log))
				}
			}
			reg.Form.Fields = append(reg.Form.Fields, ff)
		}
	} else {
		for _, a := range reply.Any {
			if a.XMLName.Space != nsRegister {
				continue
			}
			typ := "text-single"
			switch a.XMLName.Local {
			case "password":
				typ = "text-private"
			case "key":
				typ = "hidden"
			}
			var values []string
			if a.Chardata != "" {
				values = []string{a.Chardata}
			}

			req := a.XMLName.Local == "username" || a.XMLName.Local == "password"
			reg.Form.Fields = append(reg.Form.Fields, FormField{Var: a.XMLName.Local, Type: typ, Values: values, Required: req})
		}
		reg.Legacy = len(reg.Form.Fields) > 0
	}
	reg.URL = registrationURL(reply, reg.Instructions)
	return reg
}

func fieldMedia(u registerURI, bob map[string]registerBOBData, decoded map[string][]byte, log *slog.Logger) FormMedia {
	m := FormMedia{Type: u.Type, URI: strings.TrimSpace(u.Text)}
	cid, ok := strings.CutPrefix(m.URI, "cid:")
	if !ok {
		return m
	}
	if data, ok := decoded[cid]; ok {
		m.Data = data
		return m
	}
	d, ok := bob[cid]
	if !ok {
		return m
	}
	clean := strings.Join(strings.Fields(d.Text), "")
	data, err := base64.StdEncoding.DecodeString(clean)
	if err != nil {
		log.Debug("registration bob data is not base64", "event", "reg_bob_bad", "cid", cid)
		decoded[cid] = nil
		return m
	}
	decoded[cid] = data
	m.Data = data
	return m
}

func registrationURL(reply registerReply, instructions string) string {
	if reply.OOB != nil && strings.HasPrefix(reply.OOB.URL, "https://") {
		return reply.OOB.URL
	}
	return oobURLRe.FindString(instructions)
}
