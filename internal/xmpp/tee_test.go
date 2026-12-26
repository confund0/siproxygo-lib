// Copyright 2026 The Mellium Contributors.
// Use of this source code is governed by the BSD 2-clause
// license that can be found in the LICENSE file.

package xmpp_test

import (
	"bytes"
	"encoding/xml"
	"net"
	"strings"
	"testing"

	"github.com/confund0/siproxygo-lib/internal/xmpp"
	"mellium.im/sasl"
)

func TestSession_WithTeeSeesWholeStream(t *testing.T) {
	cfg := xmpp.SASL2Config{Mechanisms: []sasl.Mechanism{sasl2OneStep}}
	features := `<stream:features><secure xmlns='urn:test:secure'/></stream:features><stream:features>` +
		sasl2Auth([]string{sasl2OneStep.Name}, nil, false) + `</stream:features>`
	ours, _ := newSMPeer(t, features, func(start xml.StartElement) string {
		if start.Name.Local == "authenticate" {
			return `<success xmlns='urn:xmpp:sasl:2'><authorization-identifier>alice@example.net/res</authorization-identifier></success><stream:features/>`
		}
		return ""
	})
	var in, out bytes.Buffer
	ctx := xmpp.WithTee(smCtx(t), &in, &out)
	s, err := xmpp.NewClientSession(ctx, smOrigin, ours, sasl2FakeSecure, xmpp.SASL2(cfg))
	if err != nil {
		t.Fatalf("NewClientSession: %v", err)
	}
	gotOut := out.String()
	if !strings.HasPrefix(gotOut, "<?xml") {
		t.Errorf("out does not start with <?xml: %q", gotOut)
	}
	if !strings.Contains(gotOut, "<stream:stream") {
		t.Errorf("out missing <stream:stream: %q", gotOut)
	}
	if !strings.Contains(gotOut, "<authenticate") {
		t.Errorf("out missing <authenticate: %q", gotOut)
	}
	gotIn := in.String()
	if !strings.Contains(gotIn, "from='example.net'") {
		t.Errorf("in missing the server header: %q", gotIn)
	}
	if !strings.Contains(gotIn, "<success") {
		t.Errorf("in missing <success: %q", gotIn)
	}
	nc, ok := s.Conn().(interface{ NetConn() net.Conn })
	if !ok {
		t.Fatal("session Conn() has no NetConn()")
	}
	if nc.NetConn() != ours {
		t.Error("NetConn() did not return the conn passed to NewClientSession")
	}
}
