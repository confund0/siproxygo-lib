// SPDX-License-Identifier: AGPL-3.0-only

package stanzatrace

import "testing"

func checkRedact(t *testing.T, raw, want string) {
	t.Helper()
	got := string(Redact([]byte(raw)))
	if got != want {
		t.Errorf("Redact(%q) =\n%q, want\n%q", raw, got, want)
	}
}

func TestRedact_MergeAdjacentCDATA(t *testing.T) {
	checkRedact(t,
		`<password>SEC<![CDATA[RE]]>T</password>`,
		`<password>`+Marker+`</password>`)
}

func TestRedact_SASLAuth(t *testing.T) {
	checkRedact(t,
		`<auth xmlns='urn:ietf:params:xml:ns:xmpp-sasl' mechanism='SCRAM-SHA-256'>biws,r=abc</auth>`,
		`<auth xmlns='urn:ietf:params:xml:ns:xmpp-sasl' mechanism='SCRAM-SHA-256'>`+Marker+`</auth>`)
}

func TestRedact_SASLChallengeResponseSuccess(t *testing.T) {
	checkRedact(t,
		`<challenge xmlns='urn:ietf:params:xml:ns:xmpp-sasl'>c2VydmVy</challenge>`,
		`<challenge xmlns='urn:ietf:params:xml:ns:xmpp-sasl'>`+Marker+`</challenge>`)
	checkRedact(t,
		`<response xmlns='urn:ietf:params:xml:ns:xmpp-sasl'>Yz1iaXdz</response>`,
		`<response xmlns='urn:ietf:params:xml:ns:xmpp-sasl'>`+Marker+`</response>`)
	checkRedact(t,
		`<success xmlns='urn:ietf:params:xml:ns:xmpp-sasl'>dj1ybXk5</success>`,
		`<success xmlns='urn:ietf:params:xml:ns:xmpp-sasl'>`+Marker+`</success>`)
	checkRedact(t,
		`<failure xmlns='urn:ietf:params:xml:ns:xmpp-sasl'><not-authorized/><text>Bad credentials</text></failure>`,
		`<failure xmlns='urn:ietf:params:xml:ns:xmpp-sasl'><not-authorized/><text>Bad credentials</text></failure>`)
}

func TestRedact_SASLPrefixed(t *testing.T) {
	checkRedact(t,
		`<sasl:challenge>c2VydmVy</sasl:challenge>`,
		`<sasl:challenge>`+Marker+`</sasl:challenge>`)
}

func TestRedact_SASL2Authenticate(t *testing.T) {
	checkRedact(t,
		`<authenticate xmlns='urn:xmpp:sasl:2' mechanism='SCRAM-SHA-256'>`+
			`<initial-response>biws,r=abc</initial-response>`+
			`<user-agent id='d4565fa7'><software>Bisat</software><device>Pixel</device></user-agent>`+
			`<resume xmlns='urn:xmpp:sm:3' previd='abc123' h='0'/>`+
			`</authenticate>`,
		`<authenticate xmlns='urn:xmpp:sasl:2' mechanism='SCRAM-SHA-256'>`+
			`<initial-response>`+Marker+`</initial-response>`+
			`<user-agent id='d4565fa7'><software>Bisat</software><device>Pixel</device></user-agent>`+
			`<resume xmlns='urn:xmpp:sm:3' previd='abc123' h='0'/>`+
			`</authenticate>`)
}

func TestRedact_SASL2PrefixUndeclared(t *testing.T) {
	checkRedact(t,
		`<sasl2:authenticate mechanism='X'><sasl2:initial-response>SECRET</sasl2:initial-response></sasl2:authenticate>`,
		`<sasl2:authenticate mechanism='X'><sasl2:initial-response>`+Marker+`</sasl2:initial-response></sasl2:authenticate>`)
}

func TestRedact_SASL2SuccessFAST(t *testing.T) {
	checkRedact(t,
		`<success xmlns='urn:xmpp:sasl:2'>`+
			`<additional-data>dj1ybXk5</additional-data>`+
			`<authorization-identifier>alice@localhost</authorization-identifier>`+
			`<token xmlns='urn:xmpp:fast:0' expiry='2027-01-01T00:00:00Z' token='topsecret'/>`+
			`</success>`,
		`<success xmlns='urn:xmpp:sasl:2'>`+
			`<additional-data>`+Marker+`</additional-data>`+
			`<authorization-identifier>alice@localhost</authorization-identifier>`+
			`<token xmlns='urn:xmpp:fast:0' expiry='2027-01-01T00:00:00Z' token='`+Marker+`'/>`+
			`</success>`)
	checkRedact(t,
		`<challenge xmlns='urn:xmpp:sasl:2'><additional-data>Yw==</additional-data></challenge>`,
		`<challenge xmlns='urn:xmpp:sasl:2'><additional-data>`+Marker+`</additional-data></challenge>`)
	checkRedact(t,
		`<continue xmlns='urn:xmpp:sasl:2'><additional-data>Yw==</additional-data></continue>`,
		`<continue xmlns='urn:xmpp:sasl:2'><additional-data>`+Marker+`</additional-data></continue>`)
}

func TestRedact_Register(t *testing.T) {
	checkRedact(t,
		`<query xmlns='jabber:iq:register'><username>alice</username><password>secret</password></query>`,
		`<query xmlns='jabber:iq:register'><username>alice</username><password>`+Marker+`</password></query>`)
	checkRedact(t,
		`<query xmlns='jabber:iq:register'><username>alice</username><password>newsecret</password></query>`,
		`<query xmlns='jabber:iq:register'><username>alice</username><password>`+Marker+`</password></query>`)
	checkRedact(t,
		`<query xmlns='jabber:iq:register'><x xmlns='jabber:x:data' type='form'>`+
			`<field var='password' type='text-private'><value>secret</value></field>`+
			`</x></query>`,
		`<query xmlns='jabber:iq:register'><x xmlns='jabber:x:data' type='form'>`+
			`<field var='password' type='text-private'><value>`+Marker+`</value></field>`+
			`</x></query>`)
}

func TestRedact_MUC(t *testing.T) {
	checkRedact(t,
		`<x xmlns='http://jabber.org/protocol/muc'><password>secret</password></x>`,
		`<x xmlns='http://jabber.org/protocol/muc'><password>`+Marker+`</password></x>`)
	checkRedact(t,
		`<invite xmlns='jabber:x:conference' jid='bob@localhost' password='secret' reason='join'/>`,
		`<invite xmlns='jabber:x:conference' jid='bob@localhost' password='`+Marker+`' reason='join'/>`)
	checkRedact(t,
		`<x xmlns='jabber:x:data' type='submit'><field var='muc#roomconfig_roomsecret'><value>secret</value></field></x>`,
		`<x xmlns='jabber:x:data' type='submit'><field var='muc#roomconfig_roomsecret'><value>`+Marker+`</value></field></x>`)
}

func TestRedact_FieldPrefixUndeclared(t *testing.T) {
	checkRedact(t,
		`<x:x><x:field var='password'><x:value>SECRET</x:value></x:field></x:x>`,
		`<x:x><x:field var='password'><x:value>`+Marker+`</x:value></x:field></x:x>`)
}

func TestRedact_InviteFields(t *testing.T) {
	checkRedact(t,
		`<command xmlns='http://jabber.org/protocol/commands' node='urn:xmpp:invite#invite' status='completed'>`+
			`<x xmlns='jabber:x:data' type='result'>`+
			`<field var='landing-url'><value>https://example.net/i/TOKEN</value></field>`+
			`<field var='uri'><value>xmpp:alice@example.net?roster;preauth=TOKEN;ibr=y</value></field>`+
			`</x></command>`,
		`<command xmlns='http://jabber.org/protocol/commands' node='urn:xmpp:invite#invite' status='completed'>`+
			`<x xmlns='jabber:x:data' type='result'>`+
			`<field var='landing-url'><value>`+Marker+`</value></field>`+
			`<field var='uri'><value>`+Marker+`</value></field>`+
			`</x></command>`)
}

func TestRedact_PushSecret(t *testing.T) {
	checkRedact(t,
		`<enable xmlns='urn:xmpp:push:0' jid='pubsub.localhost' node='n1'>`+
			`<x xmlns='jabber:x:data' type='submit'><field var='secret'><value>XYZ</value></field></x>`+
			`</enable>`,
		`<enable xmlns='urn:xmpp:push:0' jid='pubsub.localhost' node='n1'>`+
			`<x xmlns='jabber:x:data' type='submit'><field var='secret'><value>`+Marker+`</value></field></x>`+
			`</enable>`)
}

func TestRedact_ExtDisco(t *testing.T) {
	checkRedact(t,
		`<services xmlns='urn:xmpp:extdisco:2'><service type='stun' host='stun.localhost' port='3478' username='user1' password='pass1'/></services>`,
		`<services xmlns='urn:xmpp:extdisco:2'><service type='stun' host='stun.localhost' port='3478' username='user1' password='`+Marker+`'/></services>`)

	checkRedact(t,
		`<services xmlns="urn:xmpp:extdisco:2"><service type="stun" host="stun.localhost" port="3478" username="user1" password="pass1"/></services>`,
		`<services xmlns="urn:xmpp:extdisco:2"><service type="stun" host="stun.localhost" port="3478" username="user1" password="`+Marker+`"/></services>`)
}

func TestRedact_UploadSlot(t *testing.T) {
	checkRedact(t,
		`<slot xmlns='urn:xmpp:http:upload:0'>`+
			`<put url='https://upload.localhost/abc'>`+
			`<header name='Authorization'>Bearer XYZ</header>`+
			`<header name='Cookie'>foo=bar</header>`+
			`</put><get url='https://upload.localhost/abc'/>`+
			`</slot>`,
		`<slot xmlns='urn:xmpp:http:upload:0'>`+
			`<put url='https://upload.localhost/abc'>`+
			`<header name='Authorization'>`+Marker+`</header>`+
			`<header name='Cookie'>`+Marker+`</header>`+
			`</put><get url='https://upload.localhost/abc'/>`+
			`</slot>`)
}

func TestRedact_ShimHeaderNotRedacted(t *testing.T) {
	const raw = `<message xmlns='jabber:client'><headers xmlns='http://jabber.org/protocol/shim'>` +
		`<header name='In-Reply-To'>msg1</header></headers></message>`
	checkRedact(t, raw, raw)
}

func TestRedact_Jingle(t *testing.T) {
	checkRedact(t,
		`<jingle xmlns='urn:xmpp:jingle:1'><content>`+
			`<transport xmlns='urn:xmpp:jingle:transports:ice-udp:1' pwd='secretpwd' ufrag='abcd'/>`+
			`<description><encryption>`+
			`<crypto xmlns='urn:xmpp:jingle:apps:rtp:1' tag='1' crypto-suite='AES_CM_128_HMAC_SHA1_80' key-params='inline:XYZ'/>`+
			`</encryption></description>`+
			`</content></jingle>`,
		`<jingle xmlns='urn:xmpp:jingle:1'><content>`+
			`<transport xmlns='urn:xmpp:jingle:transports:ice-udp:1' pwd='`+Marker+`' ufrag='abcd'/>`+
			`<description><encryption>`+
			`<crypto xmlns='urn:xmpp:jingle:apps:rtp:1' tag='1' crypto-suite='AES_CM_128_HMAC_SHA1_80' key-params='`+Marker+`'/>`+
			`</encryption></description>`+
			`</content></jingle>`)
}

func TestRedact_JinglePrefixUndeclared(t *testing.T) {
	checkRedact(t,
		`<j:transport pwd='secretpwd' ufrag='abcd'/>`,
		`<j:transport pwd='`+Marker+`' ufrag='abcd'/>`)
	checkRedact(t,
		`<j:crypto crypto-suite='AES_CM_128_HMAC_SHA1_80' key-params='inline:XYZ'/>`,
		`<j:crypto crypto-suite='AES_CM_128_HMAC_SHA1_80' key-params='`+Marker+`'/>`)
}

func TestRedact_IBBData(t *testing.T) {
	checkRedact(t,
		`<iq type='set' id='1'><data xmlns='http://jabber.org/protocol/ibb' seq='0' sid='s'>AAAA</data></iq>`,
		`<iq type='set' id='1'><data xmlns='http://jabber.org/protocol/ibb' seq='0' sid='s'>`+Marker+`</data></iq>`)
}

func TestRedact_IBBDataPrefixUndeclared(t *testing.T) {
	checkRedact(t,
		`<iq type='set' id='1'><ibb:data seq='0' sid='s'>AAAA</ibb:data></iq>`,
		`<iq type='set' id='1'><ibb:data seq='0' sid='s'>`+Marker+`</ibb:data></iq>`)
}

func TestRedact_NothingToRedact(t *testing.T) {
	const raw = `<message xmlns='jabber:client' to='bob@localhost' from='alice@localhost'>` +
		`<body>Tom &amp; Jerry&apos;s &lt;show&gt;</body>` +
		`<x:custom xmlns:x='urn:example:x'>data<![CDATA[raw<>stuff]]></x:custom>` +
		`</message>`
	checkRedact(t, raw, raw)
}

func TestRedact_Unparsable(t *testing.T) {
	checkRedact(t, `<a><b></a>`, Marker)
}
