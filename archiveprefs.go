// SPDX-License-Identifier: AGPL-3.0-only

package bisat

import (
	"bytes"
	"context"
	"encoding/xml"
	"errors"
	"fmt"
	"slices"

	"github.com/confund0/siproxygo-lib/internal/xmpp"
	"github.com/confund0/siproxygo-lib/internal/xmpp/history"
	"github.com/confund0/siproxygo-lib/internal/xmpp/jid"
	"github.com/confund0/siproxygo-lib/internal/xmpp/stanza"
)

type ArchiveDefault string

const (
	ArchiveAlways ArchiveDefault = "always"
	ArchiveNever  ArchiveDefault = "never"
	ArchiveRoster ArchiveDefault = "roster"
)

type ArchivePrefs struct {
	Default ArchiveDefault
	Always  []string
	Never   []string
}

type prefsXML struct {
	XMLName xml.Name `xml:"urn:xmpp:mam:2 prefs"`
	Default string   `xml:"default,attr,omitempty"`
	Always  *jidsXML `xml:"always"`
	Never   *jidsXML `xml:"never"`
}

type jidsXML struct {
	JIDs []string `xml:"jid"`
}

func isArchiveDefault(d ArchiveDefault) bool {
	return d == ArchiveAlways || d == ArchiveNever || d == ArchiveRoster
}

func (c *Client) ArchivePrefs(ctx context.Context) (ArchivePrefs, error) {
	const op = "archive prefs"
	sess, err := c.archivePrefsSess(ctx, op)
	if err != nil {
		return ArchivePrefs{}, err
	}
	p, err := c.getArchivePrefs(ctx, op, sess)
	if err != nil {
		return ArchivePrefs{}, err
	}
	c.log.Debug("archive prefs got", "event", "archive_prefs_got",
		"default", string(p.Default), "always", len(p.Always), "never", len(p.Never))
	return p, nil
}

func (c *Client) SetArchivePrefs(ctx context.Context, p ArchivePrefs) (ArchivePrefs, error) {
	const op = "set archive prefs"
	if !isArchiveDefault(p.Default) {
		return ArchivePrefs{}, fmt.Errorf("bisat: %s: default: %w", op, ErrInvalidArgument)
	}
	always, err := jidsOrErr(op, "always", p.Always)
	if err != nil {
		return ArchivePrefs{}, err
	}
	never, err := jidsOrErr(op, "never", p.Never)
	if err != nil {
		return ArchivePrefs{}, err
	}

	sess, err := c.archivePrefsSess(ctx, op)
	if err != nil {
		return ArchivePrefs{}, err
	}

	payload := &prefsXML{Default: string(p.Default), Always: &jidsXML{JIDs: always}, Never: &jidsXML{JIDs: never}}
	var reply prefsXML
	if err := c.sendPrefsIQ(ctx, op, sess, stanza.SetIQ, payload, &reply); err != nil {
		c.log.Debug("archive prefs failed", "event", "archive_prefs_failed", "err", err)
		return ArchivePrefs{}, err
	}

	var out ArchivePrefs
	if reply.XMLName.Local == "" {

		c.log.Debug("archive prefs set empty result", "event", "archive_prefs_set_empty")
		out, err = c.getArchivePrefs(ctx, op, sess)
	} else {
		out, err = prefsFromXML(&reply)
		if err != nil {
			c.log.Debug("archive prefs bad reply", "event", "archive_prefs_bad_reply", "err", err)
			err = fmt.Errorf("bisat: %s: %w", op, err)
		}
	}
	if err != nil {
		return ArchivePrefs{}, err
	}
	c.log.Debug("archive prefs set", "event", "archive_prefs_set",
		"default", string(out.Default), "always", len(out.Always), "never", len(out.Never))
	return out, nil
}

func (c *Client) archivePrefsSess(ctx context.Context, op string) (*xmpp.Session, error) {
	c.mu.Lock()
	sess := c.sess
	c.mu.Unlock()
	if sess == nil {
		return nil, fmt.Errorf("bisat: %s: %w", op, ErrNotConnected)
	}
	inf, err := c.ownPEPInfo(ctx, op, sess)
	if err != nil {

		return nil, err
	}
	if !slices.Contains(inf.Features, history.NS) {
		c.log.Debug("archive prefs unsupported", "event", "archive_prefs_unsupported")
		return nil, fmt.Errorf("bisat: %s: %w", op, ErrNotSupported)
	}
	return sess, nil
}

func (c *Client) getArchivePrefs(ctx context.Context, op string, sess *xmpp.Session) (ArchivePrefs, error) {
	var reply prefsXML
	if err := c.sendPrefsIQ(ctx, op, sess, stanza.GetIQ, &prefsXML{}, &reply); err != nil {
		c.log.Debug("archive prefs failed", "event", "archive_prefs_failed", "err", err)
		return ArchivePrefs{}, err
	}
	out, err := prefsFromXML(&reply)
	if err != nil {
		c.log.Debug("archive prefs bad reply", "event", "archive_prefs_bad_reply", "err", err)
		return ArchivePrefs{}, fmt.Errorf("bisat: %s: %w", op, err)
	}
	return out, nil
}

func (c *Client) sendPrefsIQ(ctx context.Context, op string, sess *xmpp.Session, typ stanza.IQType, payload, reply *prefsXML) error {
	b, err := xml.Marshal(payload)
	if err != nil {
		return fmt.Errorf("bisat: %s: %w", op, err)
	}
	err = sess.UnmarshalIQElement(ctx, xml.NewDecoder(bytes.NewReader(b)), stanza.IQ{Type: typ}, reply)
	if err != nil {
		var se stanza.Error
		if errors.As(err, &se) && se.Condition == stanza.FeatureNotImplemented {
			return fmt.Errorf("bisat: %s: %w: %w", op, ErrNotSupported, newStanzaError(&se))
		}

		var ue xml.UnmarshalError
		if errors.As(err, &ue) {
			return fmt.Errorf("bisat: %s: %w: %w", op, ErrBadReply, err)
		}
		return wrapIQErr(op, err)
	}
	return nil
}

func prefsFromXML(x *prefsXML) (ArchivePrefs, error) {
	if x.XMLName.Local == "" {
		return ArchivePrefs{}, fmt.Errorf("no prefs element: %w", ErrBadReply)
	}
	d := ArchiveDefault(x.Default)
	if !isArchiveDefault(d) {
		return ArchivePrefs{}, fmt.Errorf("bad default %q: %w", x.Default, ErrBadReply)
	}
	p := ArchivePrefs{Default: d}
	if x.Always != nil {
		p.Always = x.Always.JIDs
	}
	if x.Never != nil {
		p.Never = x.Never.JIDs
	}
	return p, nil
}

func jidsOrErr(op, field string, in []string) ([]string, error) {
	out := make([]string, len(in))
	for i, s := range in {
		j, err := jid.Parse(s)
		if err != nil {
			return nil, fmt.Errorf("bisat: %s: %s: %w: %w", op, field, err, ErrInvalidArgument)
		}
		out[i] = j.String()
	}
	return out, nil
}
