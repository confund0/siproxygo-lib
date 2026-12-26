// SPDX-License-Identifier: AGPL-3.0-only

package bisat

import (
	"context"
	"encoding/xml"
	"errors"
	"fmt"
	"strconv"
	"time"

	"mellium.im/xmlstream"

	"github.com/confund0/siproxygo-lib/internal/xmpp"
	"github.com/confund0/siproxygo-lib/internal/xmpp/jid"
	"github.com/confund0/siproxygo-lib/internal/xmpp/stanza"
)

const nsExtDisco = "urn:xmpp:extdisco:2"

type ExternalService struct {
	Type       string
	Host       string
	Port       int
	Transport  string
	Username   string
	Password   string
	Expires    time.Time
	Restricted bool
	Name       string
}

type extServiceXML struct {
	Type       string `xml:"type,attr"`
	Host       string `xml:"host,attr"`
	Port       string `xml:"port,attr"`
	Transport  string `xml:"transport,attr"`
	Username   string `xml:"username,attr"`
	Password   string `xml:"password,attr"`
	Expires    string `xml:"expires,attr"`
	Restricted string `xml:"restricted,attr"`
	Name       string `xml:"name,attr"`
}

type extServicesXML struct {
	Services []extServiceXML `xml:"urn:xmpp:extdisco:2 service"`
}

func (c *Client) ExternalServices(ctx context.Context) ([]ExternalService, error) {
	const op = "external services"
	c.mu.Lock()
	sess := c.sess
	c.mu.Unlock()
	if sess == nil {
		return nil, fmt.Errorf("bisat: %s: %w", op, ErrNotConnected)
	}

	to := sess.LocalAddr().Domain()
	payload := xmlstream.Wrap(nil, xml.StartElement{Name: xml.Name{Space: nsExtDisco, Local: "services"}})
	var reply extServicesXML
	if err := sess.UnmarshalIQElement(ctx, payload, stanza.IQ{Type: stanza.GetIQ, To: to}, &reply); err != nil {
		c.log.Debug("ext services failed", "event", "ext_services_failed", "err", err)
		return nil, wrapIQErr(op, err)
	}

	services := make([]ExternalService, 0, len(reply.Services))
	for _, s := range reply.Services {
		svc, ok := decodeExtService(c, s)
		if !ok {
			continue
		}
		services = append(services, svc)
	}
	c.log.Debug("ext services", "event", "ext_services", "count", len(services))

	for i := range services {
		svc := &services[i]
		if !svc.Restricted || (svc.Username != "" && svc.Password != "") {
			continue
		}
		if err := c.fillExtCredentials(ctx, sess, to, svc); err != nil {
			return nil, wrapIQErr(op, err)
		}
	}
	return services, nil
}

func decodeExtService(c *Client, s extServiceXML) (ExternalService, bool) {
	if s.Type == "" || s.Host == "" {
		c.log.Debug("ext service dropped", "event", "ext_service_dropped", "reason", "missing_required", "type", s.Type, "host", s.Host)
		return ExternalService{}, false
	}
	port := 0
	if s.Port != "" {
		p, err := strconv.Atoi(s.Port)
		if err != nil || p < 1 || p > 65535 {
			c.log.Debug("ext service dropped", "event", "ext_service_dropped", "reason", "bad_port", "type", s.Type, "host", s.Host)
			return ExternalService{}, false
		}
		port = p
	}
	var expires time.Time
	if s.Expires != "" {
		t, err := time.Parse(time.RFC3339, s.Expires)
		if err != nil {
			c.log.Debug("ext expires ignored", "event", "ext_expires_bad", "type", s.Type, "host", s.Host)
		} else {
			expires = t.UTC()
		}
	}
	return ExternalService{
		Type:       s.Type,
		Host:       s.Host,
		Port:       port,
		Transport:  s.Transport,
		Username:   s.Username,
		Password:   s.Password,
		Expires:    expires,
		Restricted: s.Restricted == "true" || s.Restricted == "1",
		Name:       s.Name,
	}, true
}

func (c *Client) fillExtCredentials(ctx context.Context, sess *xmpp.Session, to jid.JID, svc *ExternalService) error {
	attrs := []xml.Attr{
		{Name: xml.Name{Local: "host"}, Value: svc.Host},
		{Name: xml.Name{Local: "type"}, Value: svc.Type},
	}
	if svc.Port != 0 {
		attrs = append(attrs, xml.Attr{Name: xml.Name{Local: "port"}, Value: strconv.Itoa(svc.Port)})
	}
	service := xmlstream.Wrap(nil, xml.StartElement{Name: xml.Name{Local: "service"}, Attr: attrs})
	payload := xmlstream.Wrap(service, xml.StartElement{Name: xml.Name{Space: nsExtDisco, Local: "credentials"}})

	var reply extServicesXML
	err := sess.UnmarshalIQElement(ctx, payload, stanza.IQ{Type: stanza.GetIQ, To: to}, &reply)
	if err != nil {
		var se stanza.Error
		if ctx.Err() != nil || !errors.As(err, &se) {
			return err
		}
		c.log.Debug("ext credentials failed", "event", "ext_credentials_failed", "type", svc.Type, "host", svc.Host, "err", err)
		return nil
	}

	for _, s := range reply.Services {
		if s.Type != svc.Type || s.Host != svc.Host {
			continue
		}
		if svc.Port != 0 {
			p, perr := strconv.Atoi(s.Port)
			if perr != nil || p != svc.Port {
				continue
			}
		}
		svc.Username = s.Username
		svc.Password = s.Password
		if s.Expires != "" {
			if t, terr := time.Parse(time.RFC3339, s.Expires); terr == nil {
				svc.Expires = t.UTC()
			} else {
				c.log.Debug("ext expires ignored", "event", "ext_expires_bad", "type", s.Type, "host", s.Host)
			}
		}
		if svc.Username != "" || svc.Password != "" {
			c.log.Debug("ext credentials filled", "event", "ext_credentials_filled", "type", svc.Type, "host", svc.Host)
		} else {
			c.log.Debug("ext credentials empty", "event", "ext_credentials_empty", "type", svc.Type, "host", svc.Host)
		}
		return nil
	}
	c.log.Debug("ext credentials failed", "event", "ext_credentials_failed", "type", svc.Type, "host", svc.Host, "err", "no matching service in reply")
	return nil
}
