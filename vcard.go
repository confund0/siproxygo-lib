// SPDX-License-Identifier: AGPL-3.0-only

package bisat

import (
	"context"
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"strings"

	"mellium.im/xmlstream"

	"github.com/confund0/siproxygo-lib/internal/xmpp/jid"
	"github.com/confund0/siproxygo-lib/internal/xmpp/stanza"
)

const nsVCard = "vcard-temp"

type vcardPhotoXML struct {
	XMLName xml.Name `xml:"vcard-temp vCard"`
	Photo   []struct {
		BinVal string `xml:"BINVAL"`
	} `xml:"PHOTO"`
}

const maxVCardPhotos = 4

func (c *Client) fetchVCardAvatar(ctx context.Context, j jid.JID, hashes ...string) ([]byte, error) {
	const op = "fetch avatar"
	c.mu.Lock()
	sess := c.sess
	c.mu.Unlock()
	if sess == nil {
		return nil, fmt.Errorf("bisat: %s: %w", op, ErrNotConnected)
	}
	payload := xmlstream.Wrap(nil, xml.StartElement{Name: xml.Name{Space: nsVCard, Local: "vCard"}})
	var reply vcardPhotoXML
	if err := sess.UnmarshalIQElement(ctx, payload, stanza.IQ{Type: stanza.GetIQ, To: j}, &reply); err != nil {
		c.log.Debug("vcard fetch failed", "event", "vcard_fetch_failed", "reason", "iq_error")
		return nil, wrapIQErr(op, err)
	}
	photos := reply.Photo
	if len(photos) > maxVCardPhotos {
		c.log.Debug("vcard fetch photos skipped", "event", "vcard_fetch_photos_skipped",
			"tried", maxVCardPhotos, "total", len(photos))
		photos = photos[:maxVCardPhotos]
	}
	var lastErr error
	for _, p := range photos {
		if p.BinVal == "" {
			continue
		}
		bs, err := c.decodeAvatar(op, p.BinVal, hashes...)
		if err == nil {
			return bs, nil
		}
		lastErr = err
	}
	if lastErr != nil {
		return nil, lastErr
	}
	c.log.Debug("vcard fetch failed", "event", "vcard_fetch_failed", "reason", "no_photo")
	return nil, fmt.Errorf("bisat: %s: no vcard photo: %w", op, ErrBadReply)
}

func (c *Client) editVCardPhoto(ctx context.Context, op string, to jid.JID, photo xml.TokenReader) error {
	c.mu.Lock()
	sess := c.sess
	c.mu.Unlock()
	if sess == nil {
		return fmt.Errorf("bisat: %s: %w", op, ErrNotConnected)
	}
	getIQ, setIQ := stanza.IQ{Type: stanza.GetIQ}, stanza.IQ{Type: stanza.SetIQ}
	if !to.Equal(jid.JID{}) {
		getIQ.To, setIQ.To = to, to
	}
	getPayload := xmlstream.Wrap(nil, xml.StartElement{Name: xml.Name{Space: nsVCard, Local: "vCard"}})
	rc, err := sess.SendIQElement(ctx, getPayload, getIQ)
	if err != nil {
		c.log.Debug("vcard get failed", "event", "vcard_get_failed", "err", err)
		return wrapIQErr(op, err)
	}
	defer rc.Close()

	noVCard := true
	removed := 0
	newVCard := `<vCard xmlns="` + nsVCard + `"/>`
	tok, err := rc.Token()
	if err != nil {
		c.log.Debug("vcard get failed", "event", "vcard_get_failed", "reason", "reply_token_error")
		return wrapIQErr(op, err)
	}
	start, ok := tok.(xml.StartElement)
	if !ok {
		c.log.Debug("vcard get failed", "event", "vcard_get_failed", "reason", "non_start_token")
		return fmt.Errorf("bisat: %s: bad reply: %w", op, ErrBadReply)
	}
	if _, err := stanza.UnmarshalIQError(rc, start); err != nil {
		var se stanza.Error
		if !errors.As(err, &se) || se.Condition != stanza.ItemNotFound {
			c.log.Debug("vcard get failed", "event", "vcard_get_failed", "err", err)
			return wrapIQErr(op, err)
		}

	} else {

		payload := xmlstream.Inner(rc)
		var vStart xml.StartElement
		var rootErr error
		for {
			tok, err := payload.Token()
			if err != nil {
				rootErr = err
				break
			}
			if se, ok := tok.(xml.StartElement); ok {
				vStart = se
				break
			}
		}
		switch {
		case rootErr != nil && !errors.Is(rootErr, io.EOF):
			c.log.Debug("vcard get failed", "event", "vcard_get_failed", "reason", "reply_token_error")
			return wrapIQErr(op, rootErr)
		case rootErr != nil:

		case vStart.Name.Space != nsVCard || vStart.Name.Local != "vCard":
			c.log.Debug("vcard get failed", "event", "vcard_get_failed", "reason", "bad_root")
			return fmt.Errorf("bisat: %s: bad reply: %w", op, ErrBadReply)
		default:
			noVCard = false

			depth := 1
			vPayload := xmlstream.Inner(payload)
			tracked := xmlstream.ReaderFunc(func() (xml.Token, error) {
				tok, err := vPayload.Token()
				if err != nil {
					return tok, err
				}
				switch tok.(type) {
				case xml.StartElement:
					depth++
				case xml.EndElement:
					depth--
				}
				return tok, nil
			})
			dropPhoto := xmlstream.RemoveElement(func(s xml.StartElement) bool {
				if depth != 2 || s.Name.Space != nsVCard || s.Name.Local != "PHOTO" {
					return false
				}
				removed++
				return true
			})
			inner, err := encodePayload(dropPhoto(tracked))
			if err != nil {
				c.log.Debug("vcard set failed", "event", "vcard_set_failed", "reason", "encode_error")
				return wrapIQErr(op, err)
			}
			newVCard = `<vCard xmlns="` + nsVCard + `">` + inner + `</vCard>`
		}
	}

	if photo == nil && (noVCard || removed == 0) {
		reason := "no_photo"
		if noVCard {
			reason = "no_vcard"
		}
		c.log.Debug("vcard photo delete", "event", "vcard_photo_delete", "reason", reason)
		return nil
	}

	dropDecls := xmlstream.RemoveAttr(func(_ xml.StartElement, a xml.Attr) bool { return a.Name.Space == "xmlns" })
	var setPayload xml.TokenReader
	if photo == nil {
		setPayload = dropDecls(xml.NewDecoder(strings.NewReader(newVCard)))
	} else {
		dec := xml.NewDecoder(strings.NewReader(newVCard))
		vTok, err := dec.Token()
		if err != nil {
			return fmt.Errorf("bisat: %s: %w", op, err)
		}
		vStart, ok := vTok.(xml.StartElement)
		if !ok {
			return fmt.Errorf("bisat: %s: bad vcard: %w", op, ErrBadReply)
		}
		setPayload = dropDecls(xmlstream.Wrap(xmlstream.MultiReader(xmlstream.Inner(dec), photo), vStart))
	}
	if err := sess.UnmarshalIQElement(ctx, setPayload, setIQ, nil); err != nil {
		c.log.Debug("vcard set failed", "event", "vcard_set_failed", "err", err)
		return wrapIQErr(op, err)
	}
	if photo == nil {
		c.log.Debug("vcard photo delete", "event", "vcard_photo_delete", "reason", "ok")
	} else {
		c.log.Debug("vcard photo set", "event", "vcard_photo_set")
	}
	return nil
}
