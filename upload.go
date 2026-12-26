// SPDX-License-Identifier: AGPL-3.0-only

package bisat

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"time"

	"github.com/confund0/siproxygo-lib/internal/aesgcm"
	"github.com/confund0/siproxygo-lib/internal/xmpp/jid"
	"github.com/confund0/siproxygo-lib/internal/xmpp/upload"
)

type FileUpload struct {
	Name      string
	MediaType string
	Size      int64
	Body      io.Reader
	Encrypt   bool
}

type SharedFile struct {
	ID, Disposition       string
	Name, MediaType, Desc string
	Size                  int64
	Width, Height         int
	Length                time.Duration
	Hashes                map[string][]byte
	URLs                  []string
}

func (c *Client) UploadService(ctx context.Context) (jidStr string, maxSize int64, err error) {
	const op = "upload service"
	c.mu.Lock()
	sess := c.sess
	svc, max, asked := c.uploadJID, c.uploadMax, c.uploadAsked
	c.mu.Unlock()
	if sess == nil {
		return "", 0, fmt.Errorf("bisat: %s: %w", op, ErrNotConnected)
	}
	if asked {
		return svc, max, nil
	}
	domain := sess.LocalAddr().Domain().String()
	svc, max, err = c.uploadServiceOf(ctx, op, domain)
	if err != nil {
		return "", 0, err
	}
	if svc == "" {
		items, err := c.DiscoItems(ctx, domain, "")
		if err != nil {
			return "", 0, err
		}
		for _, j := range c.serviceItems(items, domain, "upload_service_limit") {
			s, m, err := c.uploadServiceOf(ctx, op, j)
			if err != nil {
				c.log.Debug("upload item failed", "event", "upload_failed", "err", err)
				continue
			}
			if s != "" {
				svc, max = s, m
				break
			}
		}
	}
	if svc == "" {
		c.log.Debug("upload service not found", "event", "upload_failed", "err", ErrNotSupported)
		return "", 0, fmt.Errorf("bisat: %s: %w", op, ErrNotSupported)
	}
	c.mu.Lock()
	c.uploadJID, c.uploadMax, c.uploadAsked = svc, max, true
	c.mu.Unlock()
	c.log.Debug("upload service found", "event", "upload_service", "jid", svc, "max", max)
	return svc, max, nil
}

func (c *Client) uploadServiceOf(ctx context.Context, op, j string) (svc string, max int64, err error) {
	inf, err := c.discoInfo(ctx, op, j, "")
	if err != nil {
		return "", 0, err
	}
	if !slices.Contains(inf.Features, upload.NS) {
		return "", 0, nil
	}
	for _, f := range inf.Forms {
		if f.Type != upload.NS {
			continue
		}
		if v := f.Fields["max-file-size"]; len(v) > 0 {
			if n, err := strconv.ParseInt(v[0], 10, 64); err == nil {
				max = n
			}
		}
		break
	}
	return j, max, nil
}

func (c *Client) httpClient() *http.Client {
	hc := *c.httpCfg
	hc.CheckRedirect = checkHTTPSRedirect
	return &hc
}

var errNonHTTPSRedirect = errors.New("bisat: redirect to non-https url")

func checkHTTPSRedirect(req *http.Request, via []*http.Request) error {
	if req.URL.Scheme != "https" {
		return errNonHTTPSRedirect
	}
	if len(via) >= 10 {
		return errors.New("bisat: too many redirects")
	}
	return nil
}

var errRequestFailed = errors.New("bisat: request failed")

func httpErr(err error) error {
	var ue *url.Error
	if errors.As(err, &ue) {
		err = ue.Err
	}
	if ce := asCertError(err); ce != nil {
		return ce
	}
	var ne net.Error
	if errors.Is(err, errNonHTTPSRedirect) || errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) || errors.As(err, &ne) {
		return err
	}
	return errRequestFailed
}

func (c *Client) UploadFile(ctx context.Context, u FileUpload) (SharedFile, error) {
	const op = "upload file"
	size := u.Size
	body := u.Body
	var key, iv []byte
	if u.Encrypt {
		size += 16
		key, iv = make([]byte, 32), make([]byte, 12)
		if _, err := rand.Read(key); err != nil {
			return SharedFile{}, fmt.Errorf("bisat: %s: %w", op, err)
		}
		if _, err := rand.Read(iv); err != nil {
			return SharedFile{}, fmt.Errorf("bisat: %s: %w", op, err)
		}
		er, err := aesgcm.EncryptReader(u.Body, key, iv)
		if err != nil {
			return SharedFile{}, fmt.Errorf("bisat: %s: %w", op, err)
		}
		body = er
	}
	svc, max, err := c.UploadService(ctx)
	if err != nil {
		return SharedFile{}, err
	}
	if max > 0 && size > max {
		c.log.Debug("upload too large", "event", "upload_failed", "err", ErrFileTooLarge)
		return SharedFile{}, fmt.Errorf("bisat: %s: %w", op, ErrFileTooLarge)
	}
	to, err := jid.Parse(svc)
	if err != nil {
		c.log.Debug("upload address failed", "event", "upload_failed", "err", err)
		return SharedFile{}, fmt.Errorf("bisat: %s: address: %w", op, err)
	}
	c.mu.Lock()
	sess := c.sess
	c.mu.Unlock()
	if sess == nil {
		return SharedFile{}, fmt.Errorf("bisat: %s: %w", op, ErrNotConnected)
	}
	slot, err := upload.GetSlot(ctx, upload.File{Name: u.Name, Size: size, Type: u.MediaType}, to, sess)
	if err != nil {
		var tooLarge upload.FileTooLargeError
		if errors.As(err, &tooLarge) {
			c.log.Debug("upload too large", "event", "upload_failed", "err", ErrFileTooLarge)
			return SharedFile{}, fmt.Errorf("bisat: %s: %w: %w", op, ErrFileTooLarge, newStanzaError(&tooLarge.Err))
		}
		c.log.Debug("upload slot failed", "event", "upload_failed", "err", err)
		return SharedFile{}, wrapIQErr(op, err)
	}
	c.log.Debug("upload slot", "event", "upload_slot", "host", slot.PutURL.Host)

	h := sha256.New()
	req, err := slot.Put(ctx, io.TeeReader(body, h), size, u.MediaType)
	if err != nil {
		c.log.Debug("upload put failed", "event", "upload_failed", "err", err)
		return SharedFile{}, fmt.Errorf("bisat: %s: %w", op, err)
	}
	resp, err := c.httpClient().Do(req)
	if err != nil {
		err = httpErr(err)
		c.log.Debug("upload put failed", "event", "upload_failed", "err", err, "host", slot.PutURL.Host)
		return SharedFile{}, fmt.Errorf("bisat: %s: put: %w", op, err)
	}
	defer resp.Body.Close()
	io.Copy(io.Discard, io.LimitReader(resp.Body, 64<<10))
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		err := fmt.Errorf("bisat: %s: put: %w", op, &HTTPStatusError{Code: resp.StatusCode})
		c.log.Debug("upload put failed", "event", "upload_failed", "err", err)
		return SharedFile{}, err
	}
	c.log.Debug("upload put", "event", "upload_put", "status", resp.StatusCode, "size", size)
	f := SharedFile{
		Name:      u.Name,
		MediaType: u.MediaType,
		Size:      u.Size,
		URLs:      []string{slot.GetURL.String()},
	}
	if u.Encrypt {

		get := slot.GetURL.String()
		f.URLs = []string{"aesgcm" + get[len("https"):] + "#" + hex.EncodeToString(append(iv, key...))}
	} else {
		f.Hashes = map[string][]byte{"sha-256": h.Sum(nil)}
	}
	return f, nil
}
