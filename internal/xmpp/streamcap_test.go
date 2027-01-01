// SPDX-License-Identifier: AGPL-3.0-only

package xmpp_test

import (
	"errors"
	"fmt"
	"strings"
	"testing"

	intstream "github.com/confund0/siproxygo-lib/internal/xmpp/internal/stream"
	"github.com/confund0/siproxygo-lib/internal/xmpp/stream"
)

const wantPolicyViolation = `<error xmlns="http://etherx.jabber.org/streams"><policy-violation xmlns="urn:ietf:params:xml:ns:xmpp-streams"></policy-violation></error></stream:stream>`

func TestSec_Stream_ElementOverLimit(t *testing.T) {
	t.Parallel()
	in := "<a>" + strings.Repeat("x", intstream.MaxElementBytes-6) + "</a>"
	out, err := serveOut(nil, in)
	if !errors.Is(err, intstream.ErrElementSize) {
		t.Errorf("wrong error: want=%v, got=%v", intstream.ErrElementSize, err)
	}
	if !errors.Is(err, stream.PolicyViolation) {
		t.Errorf("wrong error: want=%v, got=%v", stream.PolicyViolation, err)
	}
	if out != wantPolicyViolation {
		t.Errorf("wrong output:\nwant=%s,\n got=%s", wantPolicyViolation, out)
	}
}

func TestSec_Stream_ElementAtLimit(t *testing.T) {
	t.Parallel()
	in := "<a>" + strings.Repeat("x", intstream.MaxElementBytes-7) + "</a>"
	out, err := serveOut(nil, in)
	if err != nil {
		t.Errorf("unexpected error: %v", err)
	}
	if strings.Contains(out, "<error") {
		t.Errorf("unexpected stream error in output: %s", out)
	}
}

func TestSec_Stream_Depth(t *testing.T) {
	t.Parallel()
	t.Run("128", func(t *testing.T) {
		t.Parallel()
		in := strings.Repeat("<a>", 128) + strings.Repeat("</a>", 128)
		out, err := serveOut(nil, in)
		if err != nil {
			t.Errorf("unexpected error: %v", err)
		}
		if strings.Contains(out, "<error") {
			t.Errorf("unexpected stream error in output: %s", out)
		}
	})
	t.Run("129", func(t *testing.T) {
		t.Parallel()
		in := strings.Repeat("<a>", 129) + strings.Repeat("</a>", 129)
		out, err := serveOut(nil, in)
		if !errors.Is(err, intstream.ErrElementDepth) {
			t.Errorf("wrong error: want=%v, got=%v", intstream.ErrElementDepth, err)
		}
		if !errors.Is(err, stream.PolicyViolation) {
			t.Errorf("wrong error: want=%v, got=%v", stream.PolicyViolation, err)
		}
		if out != wantPolicyViolation {
			t.Errorf("wrong output:\nwant=%s,\n got=%s", wantPolicyViolation, out)
		}
	})
}

func TestSec_Stream_ManySmallPass(t *testing.T) {
	t.Parallel()
	ws := strings.Repeat(" \n\t", (64<<10)/3)
	block := "<a>" + strings.Repeat("x", 1<<20) + "</a>" + ws
	in := strings.Repeat(block, 11)
	out, err := serveOut(nil, in)
	if err != nil {
		t.Errorf("unexpected error: %v", err)
	}
	if strings.Contains(out, "<error") {
		t.Errorf("unexpected stream error in output: %s", out)
	}
}

func TestSec_Stream_Tokens(t *testing.T) {
	t.Parallel()
	t.Run("at", func(t *testing.T) {
		t.Parallel()
		n := intstream.MaxElementTokens/2 - 1
		in := "<a>" + strings.Repeat("<b/>", n) + "</a>"
		out, err := serveOut(nil, in)
		if err != nil {
			t.Errorf("unexpected error: %v", err)
		}
		if strings.Contains(out, "<error") {
			t.Errorf("unexpected stream error in output: %s", out)
		}
	})
	t.Run("over", func(t *testing.T) {
		t.Parallel()
		n := intstream.MaxElementTokens/2 - 1 + 1
		in := "<a>" + strings.Repeat("<b/>", n) + "</a>"
		out, err := serveOut(nil, in)
		if !errors.Is(err, intstream.ErrElementTokens) {
			t.Errorf("wrong error: want=%v, got=%v", intstream.ErrElementTokens, err)
		}
		if !errors.Is(err, stream.PolicyViolation) {
			t.Errorf("wrong error: want=%v, got=%v", stream.PolicyViolation, err)
		}
		if out != wantPolicyViolation {
			t.Errorf("wrong output:\nwant=%s,\n got=%s", wantPolicyViolation, out)
		}
	})
}

func TestSec_Stream_AttrsOverLimit(t *testing.T) {
	t.Parallel()
	var b strings.Builder
	b.WriteString("<a")
	for i := 0; i < intstream.MaxElementTokens; i++ {
		fmt.Fprintf(&b, " a%d=''", i)
	}
	b.WriteString("></a>")
	out, err := serveOut(nil, b.String())
	if !errors.Is(err, intstream.ErrElementTokens) {
		t.Errorf("wrong error: want=%v, got=%v", intstream.ErrElementTokens, err)
	}
	if !errors.Is(err, stream.PolicyViolation) {
		t.Errorf("wrong error: want=%v, got=%v", stream.PolicyViolation, err)
	}
	if out != wantPolicyViolation {
		t.Errorf("wrong output:\nwant=%s,\n got=%s", wantPolicyViolation, out)
	}
}

func TestSec_Stream_TokensRealPeaks(t *testing.T) {
	t.Parallel()
	t.Run("roster", func(t *testing.T) {
		t.Parallel()
		var items strings.Builder
		for i := 0; i < 5000; i++ {
			fmt.Fprintf(&items, "\n  <item jid='user%05d@example.org' name='User %d' subscription='both' ask='subscribe'><group>Friends</group><group>Work</group></item>", i, i)
		}
		in := "<iq type='result' id='a1'><query xmlns='jabber:iq:roster'>" + items.String() + "</query></iq>"
		out, err := serveOut(nil, in)
		if err != nil {
			t.Errorf("unexpected error: %v", err)
		}
		if strings.Contains(out, "<error") {
			t.Errorf("unexpected stream error in output: %s", out)
		}
	})
	t.Run("discoitems", func(t *testing.T) {
		t.Parallel()
		var items strings.Builder
		for i := 0; i < 10600; i++ {
			fmt.Fprintf(&items, "\n  <item jid='room%05d@conference.conversations.im' name='Some room name %d'/>", i, i)
		}
		in := "<iq type='result' id='a1'><query xmlns='http://jabber.org/protocol/disco#items'>" + items.String() + "</query></iq>"
		out, err := serveOut(nil, in)
		if err != nil {
			t.Errorf("unexpected error: %v", err)
		}
		if strings.Contains(out, "<error") {
			t.Errorf("unexpected stream error in output: %s", out)
		}
	})
}

func TestSec_Stream_ServerMarginPasses(t *testing.T) {
	t.Parallel()
	in := "<a>" + strings.Repeat("x", 10<<20+100-7) + "</a>"
	out, err := serveOut(nil, in)
	if err != nil {
		t.Errorf("unexpected error: %v", err)
	}
	if strings.Contains(out, "<error") {
		t.Errorf("unexpected stream error in output: %s", out)
	}
}
