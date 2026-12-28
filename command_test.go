// SPDX-License-Identifier: AGPL-3.0-only

package bisat

import (
	"context"
	"errors"
	"log/slog"
	"strings"
	"testing"
)

func TestXEP0050_4_1_WritesExecuteIQ(t *testing.T) {
	t.Parallel()
	c, peer, d := servedClient(t, testConfig())
	ch := async(func() (CommandResult, error) {
		return c.ExecuteCommand(context.Background(), "example.net", "urn:test#cmd", []FormField{
			{Var: "FORM_TYPE", Values: []string{"urn:test"}},
			{Var: "multi", Values: []string{"a", "b"}},
		})
	})
	q := readIQ(t, d, `node="urn:test#cmd"`)
	want := `<command xmlns="http://jabber.org/protocol/commands" node="urn:test#cmd" action="execute">` +
		`<x xmlns="jabber:x:data" type="submit">` +
		`<field var="FORM_TYPE"><value>urn:test</value></field>` +
		`<field var="multi"><value>a</value><value>b</value></field></x></command>`
	if q.Inner != want {
		t.Fatalf("got IQ %s,\nwant %s", q.Inner, want)
	}
	replyIQ(t, peer, q, "result", `<command xmlns="http://jabber.org/protocol/commands" node="urn:test#cmd" status="completed"/>`)
	r := <-ch
	if r.err != nil || r.v.Status != "completed" {
		t.Fatalf("got %+v, %v", r.v, r.err)
	}
}

func TestXEP0050_4_1_NoFieldsNoForm(t *testing.T) {
	t.Parallel()
	c, peer, d := servedClient(t, testConfig())
	ch := async(func() (CommandResult, error) {
		return c.ExecuteCommand(context.Background(), "example.net", "urn:test#cmd", nil)
	})
	q := readIQ(t, d, `node="urn:test#cmd"`)
	if strings.Contains(q.Inner, "<x ") {
		t.Fatalf("got IQ %s, want no form", q.Inner)
	}
	replyIQ(t, peer, q, "result", `<command xmlns="http://jabber.org/protocol/commands" node="urn:test#cmd" status="completed"/>`)
	r := <-ch
	if r.err != nil {
		t.Fatalf("err = %v", r.err)
	}
}

func TestXEP0050_4_1_CompletedReply(t *testing.T) {
	t.Parallel()
	c, peer, d := servedClient(t, testConfig())
	ch := async(func() (CommandResult, error) {
		return c.ExecuteCommand(context.Background(), "example.net", "urn:test#cmd", nil)
	})
	q := readIQ(t, d, `node="urn:test#cmd"`)
	replyIQ(t, peer, q, "result", `<command xmlns="http://jabber.org/protocol/commands" node="urn:test#cmd" sessionid="s1" status="completed">`+
		`<x xmlns="jabber:x:data" type="result">`+
		`<field var="a"><value>1</value><value>2</value></field>`+
		`<field var="b"><value>3</value></field></x>`+
		`<note type="warn">careful</note>`+
		`<note>plain</note>`+
		`</command>`)
	r := <-ch
	if r.err != nil {
		t.Fatalf("err = %v", r.err)
	}
	want := CommandResult{
		Status:    "completed",
		SessionID: "s1",
		Fields: []FormField{
			{Var: "a", Values: []string{"1", "2"}},
			{Var: "b", Values: []string{"3"}},
		},
		Notes: []CommandNote{
			{Type: "warn", Text: "careful"},
			{Type: "info", Text: "plain"},
		},
	}
	if r.v.Status != want.Status || r.v.SessionID != want.SessionID ||
		len(r.v.Fields) != len(want.Fields) || len(r.v.Notes) != len(want.Notes) {
		t.Fatalf("got %+v, want %+v", r.v, want)
	}
	for i := range want.Fields {
		gf, wf := r.v.Fields[i], want.Fields[i]
		if gf.Var != wf.Var || strings.Join(gf.Values, ",") != strings.Join(wf.Values, ",") {
			t.Fatalf("field %d: got %+v, want %+v", i, gf, wf)
		}
	}
	for i := range want.Notes {
		if r.v.Notes[i] != want.Notes[i] {
			t.Fatalf("note %d: got %+v, want %+v", i, r.v.Notes[i], want.Notes[i])
		}
	}
}

func TestXEP0050_4_1_ExecutingReply(t *testing.T) {
	t.Parallel()
	for _, status := range []string{"executing", "canceled"} {
		t.Run(status, func(t *testing.T) {
			t.Parallel()
			c, peer, d := servedClient(t, testConfig())
			ch := async(func() (CommandResult, error) {
				return c.ExecuteCommand(context.Background(), "example.net", "urn:test#cmd", nil)
			})
			q := readIQ(t, d, `node="urn:test#cmd"`)
			replyIQ(t, peer, q, "result", `<command xmlns="http://jabber.org/protocol/commands" node="urn:test#cmd" sessionid="s1" status="`+status+`"/>`)
			r := <-ch
			if r.err != nil || r.v.Status != status {
				t.Fatalf("got %+v, %v, want status %s", r.v, r.err, status)
			}
		})
	}
}

func TestXEP0050_4_4_IQError(t *testing.T) {
	t.Parallel()
	c, peer, d := servedClient(t, testConfig())
	ch := async(func() (CommandResult, error) {
		return c.ExecuteCommand(context.Background(), "example.net", "urn:test#cmd", nil)
	})
	q := readIQ(t, d, `node="urn:test#cmd"`)
	replyIQ(t, peer, q, "error", `<error type="cancel"><item-not-found xmlns="urn:ietf:params:xml:ns:xmpp-stanzas"/></error>`)
	r := <-ch
	var se *StanzaError
	if !errors.As(r.err, &se) {
		t.Fatalf("ExecuteCommand: %v, want *StanzaError", r.err)
	}
}

func TestXEP0050_4_1_NoCommandBadReply(t *testing.T) {
	t.Parallel()
	c, peer, d := servedClient(t, testConfig())
	ch := async(func() (CommandResult, error) {
		return c.ExecuteCommand(context.Background(), "example.net", "urn:test#cmd", nil)
	})
	q := readIQ(t, d, `node="urn:test#cmd"`)
	replyIQ(t, peer, q, "result", "")
	r := <-ch
	if !errors.Is(r.err, ErrBadReply) {
		t.Fatalf("got %v, want ErrBadReply", r.err)
	}
}

func TestXEP0050_4_1_BoundsCapped(t *testing.T) {
	t.Parallel()
	fieldWrap := func(inner string) string { return `<x xmlns="jabber:x:data" type="result">` + inner + `</x>` }
	cases := []struct {
		name string
		max  int
		wrap bool
		gen  func(n int) string
	}{
		{"fields", maxCommandFields, true, func(n int) string {
			return strings.Repeat(`<field var="f"><value>v</value></field>`, n)
		}},
		{"values", maxCommandFieldValues, true, func(n int) string {
			return `<field var="f">` + strings.Repeat(`<value>v</value>`, n) + `</field>`
		}},
		{"valueLen", maxCommandValueLen, true, func(n int) string {
			return `<field var="f"><value>` + strings.Repeat("x", n) + `</value></field>`
		}},
		{"varLen", maxCommandVarLen, true, func(n int) string {
			return `<field var="` + strings.Repeat("v", n) + `"><value>x</value></field>`
		}},
		{"labelLen", maxCommandLabelLen, true, func(n int) string {
			return `<field var="f" label="` + strings.Repeat("l", n) + `"><value>x</value></field>`
		}},
		{"options", maxCommandOptions, true, func(n int) string {
			return `<field var="f" type="list-single">` + strings.Repeat(`<option label="o"><value>v</value></option>`, n) + `</field>`
		}},
		{"optionLabelLen", maxCommandLabelLen, true, func(n int) string {
			return `<field var="f" type="list-single"><option label="` + strings.Repeat("o", n) + `"><value>v</value></option></field>`
		}},
		{"optionValueLen", maxCommandValueLen, true, func(n int) string {
			return `<field var="f" type="list-single"><option label="o"><value>` + strings.Repeat("v", n) + `</value></option></field>`
		}},
		{"notes", maxCommandNotes, false, func(n int) string {
			return strings.Repeat(`<note>n</note>`, n)
		}},
		{"noteTextLen", maxCommandNoteTextLen, false, func(n int) string {
			return `<note>` + strings.Repeat("n", n) + `</note>`
		}},
	}
	for _, tc := range cases {
		for _, variant := range []struct {
			name   string
			n      int
			wantOK bool
		}{
			{"atMax", tc.max, true},
			{"overMax", tc.max + 1, false},
		} {
			t.Run(tc.name+"_"+variant.name, func(t *testing.T) {
				t.Parallel()
				body := tc.gen(variant.n)
				if tc.wrap {
					body = fieldWrap(body)
				}
				c, peer, d := servedClient(t, testConfig())
				ch := async(func() (CommandResult, error) {
					return c.ExecuteCommand(context.Background(), "example.net", "urn:test#cmd", nil)
				})
				q := readIQ(t, d, `node="urn:test#cmd"`)
				replyIQ(t, peer, q, "result", `<command xmlns="http://jabber.org/protocol/commands" node="urn:test#cmd" status="completed">`+body+`</command>`)
				r := <-ch
				if variant.wantOK {
					if r.err != nil {
						t.Fatalf("got %v, want no error at the bound", r.err)
					}
				} else if !errors.Is(r.err, ErrBadReply) {
					t.Fatalf("got %v, want ErrBadReply", r.err)
				}
			})
		}
	}
}

func TestXEP0050_4_1_SessionIDBound(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name   string
		n      int
		wantOK bool
	}{
		{"atMax", maxCommandSessionIDLen, true},
		{"overMax", maxCommandSessionIDLen + 1, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			c, peer, d := servedClient(t, testConfig())
			ch := async(func() (CommandResult, error) {
				return c.ExecuteCommand(context.Background(), "example.net", "urn:test#cmd", nil)
			})
			q := readIQ(t, d, `node="urn:test#cmd"`)
			sid := strings.Repeat("s", tc.n)
			replyIQ(t, peer, q, "result", `<command xmlns="http://jabber.org/protocol/commands" node="urn:test#cmd" sessionid="`+sid+`" status="completed"/>`)
			r := <-ch
			if tc.wantOK {
				if r.err != nil {
					t.Fatalf("got %v, want no error at the bound", r.err)
				}
			} else if !errors.Is(r.err, ErrBadReply) {
				t.Fatalf("got %v, want ErrBadReply", r.err)
			}
		})
	}
}

func TestXEP0050_4_3_UnknownNoteTypeBadReply(t *testing.T) {
	t.Parallel()
	c, peer, d := servedClient(t, testConfig())
	ch := async(func() (CommandResult, error) {
		return c.ExecuteCommand(context.Background(), "example.net", "urn:test#cmd", nil)
	})
	q := readIQ(t, d, `node="urn:test#cmd"`)
	replyIQ(t, peer, q, "result", `<command xmlns="http://jabber.org/protocol/commands" node="urn:test#cmd" status="completed">`+
		`<note type="bogus">x</note></command>`)
	r := <-ch
	if !errors.Is(r.err, ErrBadReply) {
		t.Fatalf("got %v, want ErrBadReply", r.err)
	}
}

func TestXEP0050_NoValuesInLog(t *testing.T) {
	t.Parallel()
	var buf logBuf
	cfg := testConfig()
	cfg.Logger = slog.New(slog.NewTextHandler(&buf, &slog.HandlerOptions{Level: slog.LevelDebug}))
	c, peer, d := servedClient(t, cfg)
	ch := async(func() (CommandResult, error) {
		return c.ExecuteCommand(context.Background(), "example.net", "urn:test#cmd", []FormField{
			{Var: "secret", Values: []string{"SUPERSECRETVALUE"}},
		})
	})
	q := readIQ(t, d, `node="urn:test#cmd"`)
	replyIQ(t, peer, q, "result", `<command xmlns="http://jabber.org/protocol/commands" node="urn:test#cmd" status="completed">`+
		`<x xmlns="jabber:x:data" type="result"><field var="uri"><value>SECRETFIELDVALUE</value></field></x>`+
		`<note type="error">SECRETNOTETEXT</note></command>`)
	<-ch
	log := buf.String()
	if strings.Contains(log, "SUPERSECRETVALUE") || strings.Contains(log, "SECRETFIELDVALUE") || strings.Contains(log, "SECRETNOTETEXT") {
		t.Fatalf("log holds a field value or a note text:\n%s", log)
	}
}

func TestXEP0050_3_2_InvalidArgument(t *testing.T) {
	t.Parallel()
	c, _, _ := servedClient(t, testConfig())
	cases := []struct {
		name     string
		to, node string
	}{
		{"bad to", "@example.net", "urn:test#cmd"},
		{"empty node", "example.net", ""},
	}
	for _, tc := range cases {
		if _, err := c.ExecuteCommand(context.Background(), tc.to, tc.node, nil); !errors.Is(err, ErrInvalidArgument) {
			t.Errorf("%s: %v, want ErrInvalidArgument", tc.name, err)
		}
	}
}

func TestXEP0050_NotConnected(t *testing.T) {
	t.Parallel()
	c, err := New(testConfig())
	if err != nil {
		t.Fatal(err)
	}
	if _, err := c.ExecuteCommand(context.Background(), "example.net", "urn:test#cmd", nil); !errors.Is(err, ErrNotConnected) {
		t.Fatalf("got %v, want ErrNotConnected", err)
	}
}
