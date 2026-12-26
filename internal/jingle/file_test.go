// SPDX-License-Identifier: AGPL-3.0-only

package jingle

import (
	"encoding/xml"
	"reflect"
	"testing"
)

const fileOffer234 = `<jingle xmlns='urn:xmpp:jingle:1'
        action='session-initiate'
        initiator='romeo@montague.example/dr4hcr0st3lup4c'
        sid='851ba2'>
  <content creator='initiator' name='a-file-offer' senders='initiator'>
    <description xmlns='urn:xmpp:jingle:apps:file-transfer:5'>
      <file>
        <date>1969-07-21T02:56:15Z</date>
        <desc>This is a test. If this were a real file...</desc>
        <media-type>text/plain</media-type>
        <name>test.txt</name>
        <range/>
        <size>6144</size>
        <hash xmlns='urn:xmpp:hashes:2'
              algo='sha-1'>w0mcJylzCn+AfvuGdqkty2+KP48=</hash>
      </file>
    </description>
    <transport xmlns='urn:xmpp:jingle:transports:s5b:1'
               mode='tcp'
               sid='vj3hs98y'>
      <candidate cid='hft54dqy'
                 host='192.168.4.1'
                 jid='romeo@montague.example/dr4hcr0st3lup4c'
                 port='5086'
                 priority='8257636'
                 type='direct'/>
    </transport>
  </content>
</jingle>`

const conversationsFile234 = `<jingle xmlns='urn:xmpp:jingle:1' action='session-initiate' sid='s1'>
  <content creator='initiator' name='a-file-offer' senders='initiator'>
    <description xmlns='urn:xmpp:jingle:apps:file-transfer:5'>
      <file><name>a.jpg</name><size>6144</size><mediaType>image/jpeg</mediaType></file>
    </description>
  </content>
</jingle>`

func TestXEP0234_5_FileOffer(t *testing.T) {
	t.Parallel()
	t.Run("offer", func(t *testing.T) {
		t.Parallel()
		j := parseJingle(t, fileOffer234)
		if len(j.Contents) != 1 {
			t.Fatalf("%d contents", len(j.Contents))
		}
		c := j.Contents[0]
		if c.IBB != nil {
			t.Errorf("IBB = %+v, want nil", c.IBB)
		}
		if c.FileDesc == nil {
			t.Fatal("FileDesc is nil")
		}
		f := c.FileDesc.File
		want := File{
			Date: "1969-07-21T02:56:15Z", Desc: "This is a test. If this were a real file...",
			MediaType: "text/plain", Name: "test.txt", Size: "6144",
			Range:  &Range{},
			Hashes: []Hash{{Algo: "sha-1", Value: "w0mcJylzCn+AfvuGdqkty2+KP48="}},
		}
		if !reflect.DeepEqual(f, want) {
			t.Errorf("file = %+v, want %+v", f, want)
		}
	})
	t.Run("conversations_shape", func(t *testing.T) {
		t.Parallel()
		j := parseJingle(t, conversationsFile234)
		f := j.Contents[0].FileDesc.File
		want := File{Name: "a.jpg", Size: "6144", MediaTypeAlt: "image/jpeg"}
		if !reflect.DeepEqual(f, want) {
			t.Errorf("file = %+v, want %+v", f, want)
		}
		if len(f.Hashes) != 0 {
			t.Errorf("hashes = %+v, want none", f.Hashes)
		}
	})
	t.Run("jet_security_detected", func(t *testing.T) {
		t.Parallel()
		in := `<jingle xmlns='urn:xmpp:jingle:1' action='session-initiate' sid='s1'>
  <content creator='initiator' name='a-file-offer' senders='initiator'>
    <description xmlns='urn:xmpp:jingle:apps:file-transfer:5'><file><name>a.jpg</name></file></description>
    <security xmlns='urn:xmpp:jingle:jet:0' name='omemo'/>
  </content>
</jingle>`
		j := parseJingle(t, in)
		sec := j.Contents[0].Security
		if sec == nil || sec.Name != "omemo" {
			t.Fatalf("security = %+v", sec)
		}
	})
	t.Run("multiple_desc", func(t *testing.T) {
		t.Parallel()
		in := `<jingle xmlns='urn:xmpp:jingle:1' action='session-initiate' sid='s1'>
  <content creator='initiator' name='a-file-offer' senders='initiator'>
    <description xmlns='urn:xmpp:jingle:apps:file-transfer:5'>
      <file><name>a.jpg</name><desc xml:lang='en'>first</desc><desc xml:lang='fr'>second</desc></file>
    </description>
  </content>
</jingle>`
		j := parseJingle(t, in)

		if got := j.Contents[0].FileDesc.File.Desc; got != "second" {
			t.Errorf("desc = %q, want the last <desc/> (second)", got)
		}
	})
	t.Run("multiple_hashes", func(t *testing.T) {
		t.Parallel()
		in := `<jingle xmlns='urn:xmpp:jingle:1' action='session-initiate' sid='s1'>
  <content creator='initiator' name='a-file-offer' senders='initiator'>
    <description xmlns='urn:xmpp:jingle:apps:file-transfer:5'>
      <file><name>a.jpg</name>
        <hash xmlns='urn:xmpp:hashes:2' algo='sha-1'>w0mcJylzCn+AfvuGdqkty2+KP48=</hash>
        <hash xmlns='urn:xmpp:hashes:2' algo='sha-256'>w0mcJylzCn+AfvuGdqkty2+KP48=</hash>
      </file>
    </description>
  </content>
</jingle>`
		j := parseJingle(t, in)
		if got := j.Contents[0].FileDesc.File.Hashes; len(got) != 2 {
			t.Errorf("hashes = %+v, want 2 kept", got)
		}
	})
	t.Run("unknown_child_ignored", func(t *testing.T) {
		t.Parallel()
		in := `<jingle xmlns='urn:xmpp:jingle:1' action='session-initiate' sid='s1'>
  <content creator='initiator' name='a-file-offer' senders='initiator'>
    <description xmlns='urn:xmpp:jingle:apps:file-transfer:5'>
      <file><name>a.jpg</name><size>10</size><thumbnail xmlns='urn:xmpp:thumbs:1'/></file>
    </description>
  </content>
</jingle>`
		j := parseJingle(t, in)
		f := j.Contents[0].FileDesc.File
		if f.Name != "a.jpg" || f.Size != "10" {
			t.Errorf("file = %+v, want name a.jpg size 10 (unknown child ignored)", f)
		}
	})
	t.Run("marshal_round_trip", func(t *testing.T) {
		t.Parallel()
		j := &Jingle{Action: "session-initiate", SID: "s1", Contents: []Content{{
			Creator: "initiator", Name: "a-file-offer", Senders: "initiator",
			FileDesc: &FileDescription{File: File{Name: "a.jpg", Size: "6144",
				Hashes: []Hash{{Algo: "sha-1", Value: "w0mcJylzCn+AfvuGdqkty2+KP48="}}}},
			IBB: &IBBTransport{BlockSize: 4096, SID: "ch3d9s71"},
		}}}
		out, err := xml.Marshal(j)
		if err != nil {
			t.Fatal(err)
		}
		back := parseJingle(t, string(out))
		back.XMLName = j.XMLName
		back.Contents[0].FileDesc.XMLName = j.Contents[0].FileDesc.XMLName
		back.Contents[0].IBB.XMLName = j.Contents[0].IBB.XMLName
		if !reflect.DeepEqual(back, j) {
			t.Errorf("round trip:\n got %+v\nwant %+v", back, j)
		}
	})
	t.Run("bytes", func(t *testing.T) {
		t.Parallel()
		for _, tc := range []struct {
			size string
			want int64
			ok   bool
		}{
			{"6144", 6144, true},
			{" 12 ", 12, true},
			{"", 0, false},
			{"0", 0, false},
			{"-1", 0, false},
			{"+", 0, false},
			{"1e3", 0, false},
			{"9223372036854775808", 0, false},
		} {
			n, err := File{Size: tc.size}.Bytes()
			if tc.ok {
				if err != nil || n != tc.want {
					t.Errorf("Bytes(%q) = %d, %v, want %d, nil", tc.size, n, err, tc.want)
				}
			} else if err == nil {
				t.Errorf("Bytes(%q) = %d, nil, want an error", tc.size, n)
			}
		}
	})
}

func TestXEP0234_8_2_Checksum(t *testing.T) {
	t.Parallel()
	t.Run("example", func(t *testing.T) {
		t.Parallel()
		in := `<jingle xmlns='urn:xmpp:jingle:1'
        action='session-info'
        sid='a73sjjvkla37jfea'>
  <checksum xmlns='urn:xmpp:jingle:apps:file-transfer:5'
            creator='initiator'
            name='a-file-offer'>
    <file>
      <hash xmlns='urn:xmpp:hashes:2'
            algo='sha-1'>w0mcJylzCn+AfvuGdqkty2+KP48=</hash>
    </file>
  </checksum>
</jingle>`
		j := parseJingle(t, in)
		if len(j.Info) != 0 {
			t.Errorf("Info = %+v, want none", j.Info)
		}
		if j.Checksum == nil {
			t.Fatal("Checksum is nil")
		}
		want := Checksum{Creator: "initiator", Name: "a-file-offer",
			File: File{Hashes: []Hash{{Algo: "sha-1", Value: "w0mcJylzCn+AfvuGdqkty2+KP48="}}}}
		want.XMLName = j.Checksum.XMLName
		if !reflect.DeepEqual(*j.Checksum, want) {
			t.Errorf("checksum = %+v, want %+v", j.Checksum, want)
		}
	})
	t.Run("conversations_shape_no_creator", func(t *testing.T) {
		t.Parallel()
		in := `<jingle xmlns='urn:xmpp:jingle:1' action='session-info' sid='s1'>
  <checksum xmlns='urn:xmpp:jingle:apps:file-transfer:5' name='a-file-offer'>
    <file>
      <hash xmlns='urn:xmpp:hashes:2' algo='sha-1'>aaaa</hash>
      <hash xmlns='urn:xmpp:hashes:2' algo='sha-256'>bbbb</hash>
    </file>
  </checksum>
</jingle>`
		j := parseJingle(t, in)
		if j.Checksum == nil || j.Checksum.Creator != "" || j.Checksum.Name != "a-file-offer" {
			t.Fatalf("checksum = %+v", j.Checksum)
		}
		want := []Hash{{Algo: "sha-1", Value: "aaaa"}, {Algo: "sha-256", Value: "bbbb"}}
		if !reflect.DeepEqual(j.Checksum.File.Hashes, want) {
			t.Errorf("hashes = %+v, want %+v", j.Checksum.File.Hashes, want)
		}
	})
	t.Run("marshal", func(t *testing.T) {
		t.Parallel()
		c := Checksum{Creator: "initiator", Name: "a-file-offer",
			File: File{Hashes: []Hash{{Algo: "sha-1", Value: "abc="}}}}
		out, err := xml.Marshal(c)
		if err != nil {
			t.Fatal(err)
		}
		var back Checksum
		if err := xml.Unmarshal(out, &back); err != nil {
			t.Fatal(err)
		}
		back.XMLName = c.XMLName
		if !reflect.DeepEqual(back, c) {
			t.Errorf("round trip:\n got %+v\nwant %+v", back, c)
		}
	})
}

func TestXEP0234_8_1_Received(t *testing.T) {
	t.Parallel()
	in := `<jingle xmlns='urn:xmpp:jingle:1'
        action='session-info'
        sid='a73sjjvkla37jfea'>
  <received xmlns='urn:xmpp:jingle:apps:file-transfer:5'
            creator='initiator'
            name='a-file-offer' />
</jingle>`
	j := parseJingle(t, in)
	if j.Received == nil || j.Received.Creator != "initiator" || j.Received.Name != "a-file-offer" {
		t.Fatalf("received = %+v", j.Received)
	}
	r := Received{Creator: "initiator", Name: "a-file-offer"}
	out, err := xml.Marshal(r)
	if err != nil {
		t.Fatal(err)
	}
	var back Received
	if err := xml.Unmarshal(out, &back); err != nil {
		t.Fatal(err)
	}
	back.XMLName = r.XMLName
	if back != r {
		t.Errorf("round trip:\n got %+v\nwant %+v", back, r)
	}
}

func TestXEP0261_2_2_Transport(t *testing.T) {
	t.Parallel()
	in := `<transport xmlns='urn:xmpp:jingle:transports:ibb:1' block-size='4096' sid='ch3d9s71'/>`
	var tr IBBTransport
	if err := xml.Unmarshal([]byte(in), &tr); err != nil {
		t.Fatal(err)
	}
	if tr.BlockSize != 4096 || tr.SID != "ch3d9s71" || tr.Stanza != "" {
		t.Fatalf("transport = %+v", tr)
	}
	out, err := xml.Marshal(tr)
	if err != nil {
		t.Fatal(err)
	}
	want := `<transport xmlns="urn:xmpp:jingle:transports:ibb:1" block-size="4096" sid="ch3d9s71"></transport>`
	if string(out) != want {
		t.Errorf("marshal = %s, want %s", out, want)
	}
}

func TestXEP0234_9_2_ReasonDetail(t *testing.T) {
	t.Parallel()
	r := Reason{Condition: "media-error", Detail: xml.Name{Space: NSFileErrors, Local: "file-too-large"}}
	out, err := xml.Marshal(r)
	if err != nil {
		t.Fatal(err)
	}
	want := `<reason xmlns="urn:xmpp:jingle:1"><media-error></media-error>` +
		`<file-too-large xmlns="urn:xmpp:jingle:apps:file-transfer:errors:0"></file-too-large></reason>`
	if string(out) != want {
		t.Errorf("marshal = %s, want %s", out, want)
	}
	var back Reason
	if err := xml.Unmarshal(out, &back); err != nil {
		t.Fatal(err)
	}
	if back != r {
		t.Errorf("round trip = %+v, want %+v", back, r)
	}

	out, err = xml.Marshal(Reason{Condition: "success"})
	if err != nil {
		t.Fatal(err)
	}
	if want := `<reason xmlns="urn:xmpp:jingle:1"><success></success></reason>`; string(out) != want {
		t.Errorf("marshal = %s, want %s", out, want)
	}
}
