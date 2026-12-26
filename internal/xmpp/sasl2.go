// Copyright 2026 The Mellium Contributors.
// Use of this source code is governed by the BSD 2-clause
// license that can be found in the LICENSE file.

package xmpp

import (
	"context"
	"encoding/base64"
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"slices"
	"strings"
	"time"

	"github.com/confund0/siproxygo-lib/internal/xmpp/internal/decl"
	"github.com/confund0/siproxygo-lib/internal/xmpp/internal/saslerr"
	"github.com/confund0/siproxygo-lib/internal/xmpp/jid"
	"github.com/confund0/siproxygo-lib/internal/xmpp/stanza"
	"mellium.im/sasl"
	"mellium.im/xmlstream"
)

const (
	NSSASL2 = "urn:xmpp:sasl:2"

	NSBind2 = "urn:xmpp:bind:0"

	nsCarbons = "urn:xmpp:carbons:2"

	NSFAST = "urn:xmpp:fast:0"
)

type UserAgent struct{ ID, Software, Device string }

type FASTToken struct {
	Mechanism string
	Token     string
	Expiry    time.Time
}

type SASL2Config struct {
	Password    string
	Mechanisms  []sasl.Mechanism
	UserAgent   UserAgent
	SM          *SM
	Bind        bool
	Tag         string
	Carbons     bool
	OnToken     func(FASTToken)
	Token       *FASTToken
	OnTokenFail func()
}

type SASL2Info struct {
	Mechanism string
	Bound     bool
	Carbons   bool
}

func (s *Session) SASL2Info() (SASL2Info, bool) {
	s.stateMutex.RLock()
	defer s.stateMutex.RUnlock()
	if s.sasl2 == nil {
		return SASL2Info{}, false
	}
	return *s.sasl2, true
}

type sasl2BindFeature struct {
	Var string `xml:"var,attr"`
}

type sasl2Authentication struct {
	XMLName    xml.Name `xml:"urn:xmpp:sasl:2 authentication"`
	Mechanisms []string `xml:"urn:xmpp:sasl:2 mechanism"`
	Inline     struct {
		Bind *struct {
			Inline struct {
				Features []sasl2BindFeature `xml:"urn:xmpp:bind:0 feature"`
			} `xml:"urn:xmpp:bind:0 inline"`
		} `xml:"urn:xmpp:bind:0 bind"`
		SM   *struct{} `xml:"urn:xmpp:sm:3 sm"`
		Fast *struct {
			Mechanisms []string `xml:"urn:xmpp:fast:0 mechanism"`
		} `xml:"urn:xmpp:fast:0 fast"`
	} `xml:"urn:xmpp:sasl:2 inline"`
}

type sasl2Parsed struct {
	Mechanisms   []string
	InlineBind   bool
	BindFeatures []string
	InlineSM     bool
	FastMechs    []string
}

func SASL2(cfg SASL2Config) StreamFeature {
	return StreamFeature{
		Name:       xml.Name{Space: NSSASL2, Local: "authentication"},
		Necessary:  Secure,
		Prohibited: Authn,
		Parse: func(ctx context.Context, d *xml.Decoder, start *xml.StartElement) (bool, interface{}, error) {
			var parsed sasl2Authentication
			if err := d.DecodeElement(&parsed, start); err != nil {
				return true, nil, err
			}
			data := sasl2Parsed{
				Mechanisms: parsed.Mechanisms,
				InlineSM:   parsed.Inline.SM != nil,
			}
			if parsed.Inline.Bind != nil {
				data.InlineBind = true
				for _, f := range parsed.Inline.Bind.Inline.Features {
					data.BindFeatures = append(data.BindFeatures, f.Var)
				}
			}
			if parsed.Inline.Fast != nil {
				data.FastMechs = parsed.Inline.Fast.Mechanisms
			}
			return true, data, nil
		},
		Negotiate: func(ctx context.Context, session *Session, data interface{}) (SessionState, io.ReadWriter, error) {
			return negotiateSASL2(cfg, session, data.(sasl2Parsed))
		},
	}
}

func negotiateSASL2(cfg SASL2Config, session *Session, parsed sasl2Parsed) (SessionState, io.ReadWriter, error) {
	w := session.TokenWriter()

	defer w.Close()
	r := session.TokenReader()

	defer r.Close()
	d := xml.NewTokenDecoder(r)

	wantsResume := cfg.SM != nil && cfg.SM.State().ID != ""
	resumeInline := wantsResume && parsed.InlineSM
	var smState SMState
	if resumeInline {
		smState = cfg.SM.State()
	}
	bindInline := cfg.Bind && parsed.InlineBind && !(wantsResume && !parsed.InlineSM)
	carbonsInline := bindInline && cfg.Carbons && slices.Contains(parsed.BindFeatures, nsCarbons)
	smEnableInline := bindInline && cfg.SM != nil && slices.Contains(parsed.BindFeatures, NSSM)
	session.log.Debug("sasl2 inline", "event", "sasl2_inline",
		"resume", resumeInline, "bind", bindInline, "sm_enable", smEnableInline,
		"legacy_resume_fallback", wantsResume && !parsed.InlineSM)
	if smEnableInline {

		session.stateMutex.Lock()
		session.smTried = true
		session.stateMutex.Unlock()
	}

	var selected sasl.Mechanism
	var useToken bool
	if cfg.Token != nil && cfg.UserAgent.ID != "" && slices.Contains(parsed.FastMechs, cfg.Token.Mechanism) {
		switch cfg.Token.Mechanism {
		case HTSHA256Expr.Name:
			selected = HTSHA256Expr
		case HTSHA256None.Name:
			selected = HTSHA256None
		}
		if selected.Name != "" {
			useToken = true
			session.log.Debug("fast token used", "event", "fast_token_used", "mech", cfg.Token.Mechanism, "expiry", cfg.Token.Expiry)
		}
	}
	if cfg.Token != nil && !useToken {
		session.log.Debug("fast token not used", "event", "fast_token_unused", "mech", cfg.Token.Mechanism,
			"ua_id", cfg.UserAgent.ID != "", "offered", strings.Join(parsed.FastMechs, " "))
	}

	if !useToken {
		return sasl2PasswordAuthenticate(cfg, session, parsed, w, d, resumeInline, smState, bindInline, carbonsInline, smEnableInline)
	}

	opts := []sasl.Option{
		sasl.Credentials(func() ([]byte, []byte, []byte) {
			return []byte(session.LocalAddr().Localpart()), []byte(cfg.Token.Token), nil
		}),
		sasl.RemoteMechanisms(parsed.Mechanisms...),
	}
	if connState := session.ConnectionState(); connState.Version != 0 {
		opts = append(opts, sasl.TLSState(connState))
	}
	client := sasl.NewClient(selected, opts...)
	more, resp, err := client.Step(nil)
	if err != nil {
		return 0, nil, err
	}

	state, rw, err := sasl2AuthenticateAndRead(cfg, session, w, d, client, more, resp, selected.Name, resumeInline, smState, bindInline, carbonsInline, smEnableInline, "", true)
	var fail saslerr.Error
	if err != nil && errors.As(err, &fail) {

		if cfg.OnTokenFail != nil {
			cfg.OnTokenFail()
		}
		session.log.Debug("fast token failed", "event", "fast_token_failed", "mech", selected.Name, "condition", fail.Condition)
		return sasl2PasswordAuthenticate(cfg, session, parsed, w, d, resumeInline, smState, bindInline, carbonsInline, smEnableInline)
	}
	return state, rw, err
}

func sasl2PasswordAuthenticate(cfg SASL2Config, session *Session, parsed sasl2Parsed, w xmlstream.TokenWriteFlusher, d *xml.Decoder, resumeInline bool, smState SMState, bindInline, carbonsInline, smEnableInline bool) (SessionState, io.ReadWriter, error) {
	var selected sasl.Mechanism
selectmechanism:
	for _, m := range cfg.Mechanisms {
		for _, name := range parsed.Mechanisms {
			if name == m.Name {
				selected = m
				break selectmechanism
			}
		}
	}
	if selected.Name == "" {
		return 0, nil, fmt.Errorf("%w (offered: %s)", ErrNoMechanisms, strings.Join(parsed.Mechanisms, " "))
	}

	opts := []sasl.Option{
		sasl.Credentials(func() ([]byte, []byte, []byte) {
			return []byte(session.LocalAddr().Localpart()), []byte(cfg.Password), nil
		}),
		sasl.RemoteMechanisms(parsed.Mechanisms...),
	}
	if connState := session.ConnectionState(); connState.Version != 0 {
		opts = append(opts, sasl.TLSState(connState))
	}
	client := sasl.NewClient(selected, opts...)
	more, resp, err := client.Step(nil)
	if err != nil {
		return 0, nil, err
	}

	var requestMech string
	if cfg.OnToken != nil && cfg.UserAgent.ID != "" {
		if mech, ok := FASTMechanism(parsed.FastMechs, session.ConnectionState()); ok {

			if strings.HasSuffix(selected.Name, "-PLUS") && mech.Name == HTSHA256None.Name {
				session.log.Debug("fast token request skipped", "event", "fast_token_ignored", "reason", "downgrade")
			} else {
				requestMech = mech.Name
				session.log.Debug("fast token requested", "event", "fast_token_requested", "mech", requestMech)
			}
		}
	}

	return sasl2AuthenticateAndRead(cfg, session, w, d, client, more, resp, selected.Name, resumeInline, smState, bindInline, carbonsInline, smEnableInline, requestMech, false)
}

func sasl2AuthenticateAndRead(cfg SASL2Config, session *Session, w xmlstream.TokenWriteFlusher, d *xml.Decoder, client *sasl.Negotiator, more bool, resp []byte, mechanism string, resumeInline bool, smState SMState, bindInline, carbonsInline, smEnableInline bool, requestMech string, tokenLogin bool) (SessionState, io.ReadWriter, error) {
	err := writeSASL2Authenticate(w, mechanism, resp, cfg.UserAgent, resumeInline, smState, bindInline, cfg.Tag, carbonsInline, smEnableInline, requestMech, tokenLogin)
	if err != nil {
		return 0, nil, err
	}
	if err := w.Flush(); err != nil {
		return 0, nil, err
	}

	for {
		tok, err := decl.TrimLeftSpace(d).Token()
		if err != nil {
			return 0, nil, err
		}
		t, ok := tok.(xml.StartElement)
		if !ok {
			return 0, nil, errUnexpectedPayload
		}
		switch t.Name {
		case xml.Name{Space: NSSASL2, Local: "challenge"}:
			if !more {
				return 0, nil, errUnexpectedPayload
			}
			challenge := struct {
				Data []byte `xml:",chardata"`
			}{}
			if err := d.DecodeElement(&challenge, &t); err != nil {
				return 0, nil, err
			}
			decoded, err := decodeSASL2Base64(challenge.Data)
			if err != nil {
				return 0, nil, err
			}
			more, resp, err = client.Step(decoded)
			if err != nil {
				return 0, nil, err
			}
			if err := writeSASL2Response(w, resp); err != nil {
				return 0, nil, err
			}
		case xml.Name{Space: NSSASL2, Local: "continue"}:
			var cont struct {
				Tasks struct {
					Task []string `xml:"urn:xmpp:sasl:2 task"`
				} `xml:"urn:xmpp:sasl:2 tasks"`
			}
			if err := d.DecodeElement(&cont, &t); err != nil {
				return 0, nil, err
			}

			abort := xml.StartElement{Name: xml.Name{Space: NSSASL2, Local: "abort"}}
			if err := w.EncodeToken(abort); err == nil {
				if err := w.EncodeToken(abort.End()); err == nil {
					_ = w.Flush()
				}
			}
			return 0, nil, fmt.Errorf("xmpp: sasl2: server requires unsupported tasks: %s", strings.Join(cont.Tasks.Task, ", "))
		case xml.Name{Space: NSSASL2, Local: "failure"}:
			fail := saslerr.Error{}
			if err := d.DecodeElement(&fail, &t); err != nil {
				return 0, nil, err
			}
			return 0, nil, fail
		case xml.Name{Space: NSSASL2, Local: "success"}:
			return handleSASL2Success(cfg, session, client, more, d, t, mechanism, resumeInline, smState, carbonsInline, requestMech, tokenLogin)
		default:
			return 0, nil, errUnexpectedPayload
		}
	}
}

func handleSASL2Success(cfg SASL2Config, session *Session, client *sasl.Negotiator, more bool, d *xml.Decoder, start xml.StartElement, mechanism string, resumeInline bool, smState SMState, carbonsInline bool, requestedFAST string, tokenLogin bool) (SessionState, io.ReadWriter, error) {
	var (
		haveAdditional bool
		additional     []byte
		haveAuthz      bool
		authzJID       jid.JID
		bound          bool
		enabledSM      *xml.StartElement
		resumedStart   *xml.StartElement
		failedStart    *xml.StartElement
		failedErr      stanza.Error
	)

loop:
	for {
		tok, err := decl.TrimLeftSpace(d).Token()
		if err != nil {
			return 0, nil, err
		}
		switch t := tok.(type) {
		case xml.EndElement:
			if t.Name == start.Name {
				break loop
			}
			return 0, nil, errUnexpectedPayload
		case xml.StartElement:
			switch t.Name {
			case xml.Name{Space: NSSASL2, Local: "additional-data"}:
				data := struct {
					Data []byte `xml:",chardata"`
				}{}
				if err := d.DecodeElement(&data, &t); err != nil {
					return 0, nil, err
				}
				additional, err = decodeSASL2Base64(data.Data)
				if err != nil {
					return 0, nil, err
				}
				haveAdditional = true
			case xml.Name{Space: NSSASL2, Local: "authorization-identifier"}:
				text := struct {
					Data string `xml:",chardata"`
				}{}
				if err := d.DecodeElement(&text, &t); err != nil {
					return 0, nil, err
				}
				authzJID, err = jid.Parse(text.Data)
				if err != nil {
					return 0, nil, err
				}
				haveAuthz = true
			case xml.Name{Space: NSBind2, Local: "bound"}:
				if resumedStart != nil {
					return 0, nil, errors.New("xmpp: sasl2: success has both bound and resumed")
				}
				bound = true
				enabledSM, err = readSASL2Bound(cfg, t, d)
				if err != nil {
					return 0, nil, err
				}
			case xml.Name{Space: NSSM, Local: "resumed"}:

				if err := d.Skip(); err != nil {
					return 0, nil, err
				}
				if !resumeInline {
					session.log.Debug("sasl2 inline resumed skipped", "event", "sasl2_inline_skipped",
						"element", "resumed", "reason", "not_asked")
					continue
				}
				if bound {
					return 0, nil, errors.New("xmpp: sasl2: success has both bound and resumed")
				}
				cp := t
				resumedStart = &cp
			case xml.Name{Space: NSSM, Local: "failed"}:
				if !resumeInline {
					if err := d.Skip(); err != nil {
						return 0, nil, err
					}
					session.log.Debug("sasl2 inline failed skipped", "event", "sasl2_inline_skipped",
						"element", "failed", "reason", "not_asked")
					continue
				}
				se, err := decodeFailedCondition(d, t)
				if err != nil {
					return 0, nil, err
				}
				cp := t
				failedStart, failedErr = &cp, se
			case xml.Name{Space: NSFAST, Local: "token"}:

				tokenAttr, expiryAttr := "", ""
				for _, a := range t.Attr {
					switch a.Name.Local {
					case "token":
						tokenAttr = a.Value
					case "expiry":
						expiryAttr = a.Value
					}
				}
				if err := d.Skip(); err != nil {
					return 0, nil, err
				}
				tokenMech := requestedFAST
				if tokenLogin {
					tokenMech = mechanism
				}
				if tokenMech == "" {
					session.log.Debug("fast token ignored", "event", "fast_token_ignored", "reason", "not_requested")
					continue
				}
				if tokenAttr == "" || expiryAttr == "" {
					session.log.Debug("fast token ignored", "event", "fast_token_ignored", "reason", "missing_attr")
					continue
				}
				expiry, err := time.Parse(time.RFC3339, expiryAttr)
				if err != nil {
					session.log.Debug("fast token ignored", "event", "fast_token_ignored", "reason", "bad_expiry")
					continue
				}
				session.log.Debug("fast token received", "event", "fast_token_received", "mech", tokenMech, "expiry", expiry)
				cfg.OnToken(FASTToken{Mechanism: tokenMech, Token: tokenAttr, Expiry: expiry})
			default:
				if err := d.Skip(); err != nil {
					return 0, nil, err
				}
			}
		default:
			return 0, nil, errUnexpectedPayload
		}
	}

	if haveAdditional {
		moreAfter, _, err := client.Step(additional)
		if err != nil {
			return 0, nil, err
		}
		if moreAfter {
			return 0, nil, errUnexpectedPayload
		}
	} else if more {
		return 0, nil, errUnexpectedPayload
	}

	if bound && !haveAuthz {
		return 0, nil, errors.New("xmpp: sasl2: bound without an authorization-identifier")
	}
	if haveAuthz {

		if !authzJID.Domain().Equal(session.LocalAddr().Domain()) {
			return 0, nil, fmt.Errorf("xmpp: sasl2: authorization-identifier domain mismatch: %s", authzJID)
		}

		if bound {
			session.UpdateAddr(authzJID)
		}
	}

	resumed := false
	switch {
	case resumedStart != nil:
		if err := smApplyResumed(cfg.SM, session, smState, *resumedStart); err != nil {
			return 0, nil, err
		}
		resumed = true
	case failedStart != nil:
		smApplyFailed(cfg.SM, *failedStart, failedErr)
	}

	info := SASL2Info{Mechanism: mechanism, Bound: bound, Carbons: bound && carbonsInline}
	if bound && enabledSM != nil && cfg.SM != nil {
		smApplyEnabled(cfg.SM, session, *enabledSM, session.LocalAddr())
	}
	session.stateMutex.Lock()
	session.sasl2 = &info
	session.stateMutex.Unlock()

	if resumed {
		return Authn | Ready, nil, nil
	}
	return Authn, nil, nil
}

func readSASL2Bound(cfg SASL2Config, start xml.StartElement, d *xml.Decoder) (*xml.StartElement, error) {
	var enabledSM *xml.StartElement
	for {
		tok, err := decl.TrimLeftSpace(d).Token()
		if err != nil {
			return nil, err
		}
		switch t := tok.(type) {
		case xml.EndElement:
			if t.Name == start.Name {
				return enabledSM, nil
			}
			return nil, errUnexpectedPayload
		case xml.StartElement:
			switch {
			case t.Name == xml.Name{Space: NSSM, Local: "enabled"}:
				cp := t
				enabledSM = &cp
				if err := d.Skip(); err != nil {
					return nil, err
				}
			case t.Name == xml.Name{Space: NSSM, Local: "failed"}:
				se, err := decodeFailedCondition(d, t)
				if err != nil {
					return nil, err
				}
				if cfg.SM != nil {
					cfg.SM.log.Debug("sm enable failed", "event", "sm_enable_failed", "condition", se.Condition)
				}
			default:
				if err := d.Skip(); err != nil {
					return nil, err
				}
			}
		default:
			return nil, errUnexpectedPayload
		}
	}
}

func decodeSASL2Base64(data []byte) ([]byte, error) {
	if len(data) == 0 {
		return nil, nil
	}
	decoded := make([]byte, base64.StdEncoding.DecodedLen(len(data)))
	n, err := base64.StdEncoding.Decode(decoded, data)
	if err != nil {
		return nil, err
	}
	return decoded[:n], nil
}

func writeSASL2Authenticate(w xmlstream.TokenWriter, mechanism string, resp []byte, ua UserAgent, resumeInline bool, smState SMState, bindInline bool, tag string, carbonsInline, smEnableInline bool, requestTokenMech string, fastLogin bool) error {
	start := xml.StartElement{
		Name: xml.Name{Space: NSSASL2, Local: "authenticate"},
		Attr: []xml.Attr{{Name: xml.Name{Local: "mechanism"}, Value: mechanism}},
	}
	if err := w.EncodeToken(start); err != nil {
		return err
	}

	if len(resp) > 0 {
		if err := writeSASL2Base64Elem(w, NSSASL2, "initial-response", resp); err != nil {
			return err
		}
	}

	uaStart := xml.StartElement{Name: xml.Name{Space: NSSASL2, Local: "user-agent"}}
	if ua.ID != "" {
		uaStart.Attr = []xml.Attr{{Name: xml.Name{Local: "id"}, Value: ua.ID}}
	}
	if err := w.EncodeToken(uaStart); err != nil {
		return err
	}
	if ua.Software != "" {
		if err := writeSASL2TextElem(w, NSSASL2, "software", ua.Software); err != nil {
			return err
		}
	}
	if ua.Device != "" {
		if err := writeSASL2TextElem(w, NSSASL2, "device", ua.Device); err != nil {
			return err
		}
	}
	if err := w.EncodeToken(uaStart.End()); err != nil {
		return err
	}

	if resumeInline {
		resumeStart := xml.StartElement{
			Name: xml.Name{Space: NSSM, Local: "resume"},
			Attr: []xml.Attr{
				{Name: xml.Name{Local: "previd"}, Value: smState.ID},
				smHAttr(smState.In),
			},
		}
		if err := w.EncodeToken(resumeStart); err != nil {
			return err
		}
		if err := w.EncodeToken(resumeStart.End()); err != nil {
			return err
		}
	}

	if bindInline {
		bindStart := xml.StartElement{Name: xml.Name{Space: NSBind2, Local: "bind"}}
		if err := w.EncodeToken(bindStart); err != nil {
			return err
		}
		if tag != "" {
			if err := writeSASL2TextElem(w, NSBind2, "tag", tag); err != nil {
				return err
			}
		}
		if carbonsInline {
			if err := writeSASL2EmptyElem(w, nsCarbons, "enable", nil); err != nil {
				return err
			}
		}
		if smEnableInline {
			attrs := []xml.Attr{{Name: xml.Name{Local: "resume"}, Value: "true"}}
			if err := writeSASL2EmptyElem(w, NSSM, "enable", attrs); err != nil {
				return err
			}
		}
		if err := w.EncodeToken(bindStart.End()); err != nil {
			return err
		}
	}

	if fastLogin {

		if err := writeSASL2EmptyElem(w, NSFAST, "fast", nil); err != nil {
			return err
		}
	} else if requestTokenMech != "" {
		attrs := []xml.Attr{{Name: xml.Name{Local: "mechanism"}, Value: requestTokenMech}}
		if err := writeSASL2EmptyElem(w, NSFAST, "request-token", attrs); err != nil {
			return err
		}
	}

	return w.EncodeToken(start.End())
}

func writeSASL2Base64Elem(w xmlstream.TokenWriter, space, local string, data []byte) error {
	encoded := make([]byte, base64.StdEncoding.EncodedLen(len(data)))
	base64.StdEncoding.Encode(encoded, data)
	start := xml.StartElement{Name: xml.Name{Space: space, Local: local}}
	if err := w.EncodeToken(start); err != nil {
		return err
	}
	if err := w.EncodeToken(xml.CharData(encoded)); err != nil {
		return err
	}
	return w.EncodeToken(start.End())
}

func writeSASL2TextElem(w xmlstream.TokenWriter, space, local, text string) error {
	start := xml.StartElement{Name: xml.Name{Space: space, Local: local}}
	if err := w.EncodeToken(start); err != nil {
		return err
	}
	if err := w.EncodeToken(xml.CharData(text)); err != nil {
		return err
	}
	return w.EncodeToken(start.End())
}

func writeSASL2EmptyElem(w xmlstream.TokenWriter, space, local string, attrs []xml.Attr) error {
	start := xml.StartElement{Name: xml.Name{Space: space, Local: local}, Attr: attrs}
	if err := w.EncodeToken(start); err != nil {
		return err
	}
	return w.EncodeToken(start.End())
}

func writeSASL2Response(w xmlstream.TokenWriteFlusher, resp []byte) error {
	start := xml.StartElement{Name: xml.Name{Space: NSSASL2, Local: "response"}}
	if err := w.EncodeToken(start); err != nil {
		return err
	}
	if len(resp) > 0 {
		encoded := make([]byte, base64.StdEncoding.EncodedLen(len(resp)))
		base64.StdEncoding.Encode(encoded, resp)
		if err := w.EncodeToken(xml.CharData(encoded)); err != nil {
			return err
		}
	}
	if err := w.EncodeToken(start.End()); err != nil {
		return err
	}
	return w.Flush()
}
