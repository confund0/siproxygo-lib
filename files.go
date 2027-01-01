// SPDX-License-Identifier: AGPL-3.0-only

package bisat

import (
	"bytes"
	"context"
	"crypto/rand"
	_ "crypto/sha256"
	_ "crypto/sha3"
	_ "crypto/sha512"
	"encoding/hex"
	"encoding/xml"
	"errors"
	"fmt"
	"hash"
	"io"
	"log/slog"
	"math"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"time"

	"mellium.im/xmlstream"

	"github.com/confund0/siproxygo-lib/internal/aesgcm"
	"github.com/confund0/siproxygo-lib/internal/xmpp/crypto"
	"github.com/confund0/siproxygo-lib/internal/xmpp/file"
	"github.com/confund0/siproxygo-lib/internal/xmpp/oob"
)

const nsURLData = "http://jabber.org/protocol/url-data"

const nsFallback = "urn:xmpp:fallback:0"

type SendOptions struct {
	Files []SharedFile

	Replace string

	Reply *Reply

	ID string
}

func sharedFiles(log *slog.Logger, m *msgXML) (files []SharedFile, bodyIsFallback bool) {
	for _, fs := range m.FileSharing {
		sf := SharedFile{
			ID:          fs.ID,
			Disposition: fs.Disposition,
			Name:        peerFileName(fs.Meta.Name),
			MediaType:   fs.Meta.MediaType,
			Desc:        fs.Meta.Desc,
		}

		if fs.Meta.Width <= math.MaxInt32 && fs.Meta.Height <= math.MaxInt32 {
			sf.Width, sf.Height = int(fs.Meta.Width), int(fs.Meta.Height)
		}
		if fs.Meta.Size <= math.MaxInt64 {
			sf.Size = int64(fs.Meta.Size)
		}
		if fs.Meta.Length <= math.MaxInt64/1_000_000 {
			sf.Length = time.Duration(fs.Meta.Length) * time.Millisecond
		}
		if len(fs.Meta.Hashes) > 0 {
			sf.Hashes = make(map[string][]byte, len(fs.Meta.Hashes))
			for _, h := range fs.Meta.Hashes {
				sf.Hashes[h.Hash.String()] = h.Out
			}
		}
		if fs.Sources != nil {
			for _, u := range fs.Sources.URLData {
				if u.Target != "" {
					sf.URLs = append(sf.URLs, u.Target)
				}
			}
		}
		files = append(files, sf)
	}

	if m.Sources != nil {
		sf := SharedFile{ID: m.Sources.ID}
		for _, u := range m.Sources.URLData {
			if u.Target != "" {
				sf.URLs = append(sf.URLs, u.Target)
			}
		}
		files = append(files, sf)
	}

	for _, x := range m.OOB {
		if x.URL == "" {
			continue
		}
		if slices.ContainsFunc(files, func(f SharedFile) bool { return slices.Contains(f.URLs, x.URL) }) {
			continue
		}
		files = append(files, SharedFile{URLs: []string{x.URL}, Desc: x.Desc})
	}
	body := msgText(m.Lang, m.Body)

	rest, removed := stripFallback(log, body, m.Fallback, nsSFS)
	bodyIsFallback = removed != "" && rest == ""
	if !bodyIsFallback && len(m.FileSharing) == 0 {

		for _, x := range m.OOB {
			if x.URL != "" && x.URL == body {
				bodyIsFallback = true
				break
			}
		}
	}
	return files, bodyIsFallback
}

func fileShareElems(body string, files []SharedFile) (string, xml.TokenReader, error) {
	if len(files) == 0 {
		return body, nil, nil
	}
	shares := make([]xml.TokenReader, len(files))
	var firstURLs []string
	seenIDs := make(map[string]bool, len(files))
	for i, f := range files {
		if len(f.URLs) == 0 {
			return "", nil, fmt.Errorf("%w: file %q has no url", ErrInvalidArgument, f.Name)
		}
		if f.ID != "" {
			if seenIDs[f.ID] {
				return "", nil, fmt.Errorf("%w: duplicate file-sharing id %q", ErrInvalidArgument, f.ID)
			}
			seenIDs[f.ID] = true
		}
		for _, u := range f.URLs {

			pu, err := url.Parse(u)
			if err != nil {
				return "", nil, fmt.Errorf("%w: bad url: %w", ErrFileNotHTTPS, ErrInvalidArgument)
			}
			if pu.Scheme != "https" || pu.Host == "" {
				return "", nil, fmt.Errorf("%w: scheme %q: %w", ErrFileNotHTTPS, pu.Scheme, ErrInvalidArgument)
			}
		}
		firstURLs = append(firstURLs, f.URLs[0])
		shares[i] = fileShareElem(f, len(files) > 1)
	}
	var oobElem xml.TokenReader
	if len(files) == 1 {
		oobElem = oob.Data{URL: files[0].URLs[0], Desc: files[0].Desc}.TokenReader()
	}
	var fallback xml.TokenReader
	if body == "" {
		body = strings.Join(firstURLs, "\n")
		fallback = sfsFallbackElem()
	}
	elems := append([]xml.TokenReader{oobElem}, shares...)
	elems = append(elems, fallback)
	return body, xmlstream.MultiReader(elems...), nil
}

func fileShareElem(f SharedFile, genID bool) xml.TokenReader {
	id := f.ID
	if id == "" && genID {
		id = rand.Text()
	}
	var attr []xml.Attr
	if f.Disposition != "" {
		attr = append(attr, xml.Attr{Name: xml.Name{Local: "disposition"}, Value: f.Disposition})
	}
	if id != "" {
		attr = append(attr, xml.Attr{Name: xml.Name{Local: "id"}, Value: id})
	}
	children := []xml.TokenReader{fileMeta(f).TokenReader()}
	if len(f.URLs) > 0 {
		children = append(children, sourcesElem(f.URLs))
	}
	return xmlstream.Wrap(xmlstream.MultiReader(children...), xml.StartElement{
		Name: xml.Name{Space: nsSFS, Local: "file-sharing"},
		Attr: attr,
	})
}

func fileMeta(f SharedFile) *file.Meta {
	m := &file.Meta{MediaType: f.MediaType, Name: f.Name, Desc: f.Desc}
	if f.Size > 0 {
		m.Size = uint64(f.Size)
	}
	if f.Width > 0 {
		m.Width = uint64(f.Width)
	}
	if f.Height > 0 {
		m.Height = uint64(f.Height)
	}
	if f.Length > 0 {
		m.Length = uint64(f.Length / time.Millisecond)
	}
	if len(f.Hashes) > 0 {
		names := make([]string, 0, len(f.Hashes))
		for n := range f.Hashes {
			names = append(names, n)
		}
		slices.Sort(names)
		for _, n := range names {
			h, err := crypto.Parse(n)
			if err != nil {
				continue
			}
			m.Hashes = append(m.Hashes, crypto.HashOutput{Hash: h, Out: f.Hashes[n]})
		}
	}
	return m
}

func sourcesElem(urls []string) xml.TokenReader {
	children := make([]xml.TokenReader, len(urls))
	for i, u := range urls {
		children[i] = xmlstream.Wrap(nil, xml.StartElement{
			Name: xml.Name{Space: nsURLData, Local: "url-data"},
			Attr: []xml.Attr{{Name: xml.Name{Local: "target"}, Value: u}},
		})
	}
	return xmlstream.Wrap(xmlstream.MultiReader(children...), xml.StartElement{
		Name: xml.Name{Space: nsSFS, Local: "sources"},
	})
}

func sfsFallbackElem() xml.TokenReader {
	b := xmlstream.Wrap(nil, xml.StartElement{Name: xml.Name{Local: "body"}})
	return xmlstream.Wrap(b, xml.StartElement{
		Name: xml.Name{Space: nsFallback, Local: "fallback"},
		Attr: []xml.Attr{{Name: xml.Name{Local: "for"}, Value: nsSFS}},
	})
}

func parseAesgcmURL(u string) (get string, iv, key []byte, ok bool) {
	pu, err := url.Parse(u)
	if err != nil || pu.Scheme != "aesgcm" {
		return "", nil, nil, false
	}
	raw, err := hex.DecodeString(pu.Fragment)
	if err != nil || (len(raw) != 44 && len(raw) != 48) {
		return "", nil, nil, false
	}
	https := *pu
	https.Scheme = "https"
	https.Fragment, https.RawFragment = "", ""
	return https.String(), raw[:len(raw)-32], raw[len(raw)-32:], true
}

func aesgcmFileName(u string) string {
	pu, err := url.Parse(u)
	if err != nil {
		return ""
	}
	name := pu.Path
	if i := strings.LastIndexByte(name, '/'); i >= 0 {
		name = name[i+1:]
	}
	if un, err := url.PathUnescape(name); err == nil {
		name = un
	}
	return peerFileName(name)
}

func peerFileName(name string) string {
	if name == "" {
		return ""
	}
	return fileBaseName(name)
}

type countWriter struct {
	w io.Writer
	n int64
}

func (c *countWriter) Write(p []byte) (int, error) {
	n, err := c.w.Write(p)
	c.n += int64(n)
	return n, err
}

func downloadHashes(hs map[string][]byte) map[string]hash.Hash {
	out := make(map[string]hash.Hash, len(hs))
	for name := range hs {
		h, err := crypto.Parse(name)
		if err != nil || !h.Available() {
			continue
		}
		out[name] = h.New()
	}
	return out
}

func (c *Client) Download(ctx context.Context, f SharedFile, w io.Writer) (int64, error) {
	const op = "download"
	var get string
	var iv, key []byte
	for _, u := range f.URLs {
		if g, i, k, ok := parseAesgcmURL(u); ok {
			get, iv, key = g, i, k
			break
		}
		if pu, err := url.Parse(u); err == nil && pu.Scheme == "https" && pu.Host != "" {
			get = u
			break
		}
	}
	if get == "" {
		c.log.Debug("download no source", "event", "download_failed", "err", ErrNoSource)
		return 0, fmt.Errorf("bisat: %s: %w", op, ErrNoSource)
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, get, nil)
	if err != nil {
		c.log.Debug("download failed", "event", "download_failed", "err", err)
		return 0, fmt.Errorf("bisat: %s: %w", op, err)
	}
	resp, err := c.httpClient().Do(req)
	if err != nil {

		err = httpErr(err)
		c.log.Debug("download failed", "event", "download_failed", "err", err)
		return 0, fmt.Errorf("bisat: %s: %w", op, err)
	}
	defer resp.Body.Close()
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		io.Copy(io.Discard, io.LimitReader(resp.Body, 64<<10))
		err := fmt.Errorf("bisat: %s: %w", op, &HTTPStatusError{Code: resp.StatusCode})
		c.log.Debug("download failed", "event", "download_failed", "err", err)
		return 0, err
	}

	cw := &countWriter{w: w}
	hs := downloadHashes(f.Hashes)
	var dst io.Writer = cw
	if len(hs) > 0 {
		mw := make([]io.Writer, 1, len(hs)+1)
		mw[0] = cw
		for _, h := range hs {
			mw = append(mw, h)
		}
		dst = io.MultiWriter(mw...)
	}
	var dw io.WriteCloser
	if key != nil {
		dw, err = aesgcm.DecryptWriter(dst, key, iv)
		if err != nil {
			c.log.Debug("download failed", "event", "download_failed", "err", err)
			return 0, fmt.Errorf("bisat: %s: %w", op, err)
		}
		dst = dw
	}
	_, err = io.Copy(dst, resp.Body)
	if err == nil && dw != nil {
		err = dw.Close()
	}
	if err != nil {
		if errors.Is(err, aesgcm.ErrAuth) {
			err = ErrFileMismatch
		}
		werr := fmt.Errorf("bisat: %s: %w", op, err)
		c.log.Debug("download failed", "event", "download_failed", "err", werr)
		return cw.n, werr
	}
	if f.Size > 0 && cw.n != f.Size {
		err := fmt.Errorf("bisat: %s: size %d, want %d: %w", op, cw.n, f.Size, ErrFileMismatch)
		c.log.Debug("download failed", "event", "download_failed", "err", err)
		return cw.n, err
	}
	for name, h := range hs {
		if !bytes.Equal(h.Sum(nil), f.Hashes[name]) {
			err := fmt.Errorf("bisat: %s: %s mismatch: %w", op, name, ErrFileMismatch)
			c.log.Debug("download failed", "event", "download_failed", "err", err)
			return cw.n, err
		}
	}
	c.log.Debug("download", "event", "download", "host", req.URL.Host, "size", cw.n, "status", resp.StatusCode)
	return cw.n, nil
}
