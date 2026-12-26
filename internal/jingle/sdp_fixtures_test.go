// SPDX-License-Identifier: AGPL-3.0-only

package jingle

const fingerprintA = "AA:BB:CC:DD:EE:FF:00:11:22:33:44:55:66:77:88:99:AA:BB:CC:DD:EE:FF:00:11:22:33:44:55:66:77:88:99"

const simpleOffer = `v=0
o=- 123456 0 IN IP4 0.0.0.0
s=-
t=0 0
a=group:BUNDLE 0
a=msid-semantic: WMS *
m=audio 9 UDP/TLS/RTP/SAVPF 111
c=IN IP4 0.0.0.0
a=rtcp:9 IN IP4 0.0.0.0
a=ice-ufrag:abcd
a=ice-pwd:1234567890abcdefghij
a=ice-options:trickle
a=fingerprint:sha-256 ` + fingerprintA + `
a=setup:actpass
a=mid:0
a=sendrecv
a=rtcp-mux
a=rtpmap:111 opus/48000/2
a=fmtp:111 minptime=10;useinbandfec=1
a=candidate:1 1 UDP 2130706431 192.168.1.100 54321 typ host generation 0
`

const answerHead = `v=0
o=- 123456 0 IN IP4 0.0.0.0
s=-
t=0 0
m=audio 9 UDP/TLS/RTP/SAVPF 111
c=IN IP4 0.0.0.0
a=ice-ufrag:wxyz
a=ice-pwd:0987654321zyxwvutsrqp
a=fingerprint:sha-256 11:22:33:44:55:66:77:88:99:AA:BB:CC:DD:EE:FF:00:11:22:33:44:55:66:77:88:99:AA:BB:CC:DD:EE:FF
a=setup:active
a=mid:0
`

const answerTail = `a=rtpmap:111 opus/48000/2
`

const ssrcOffer = `v=0
o=- 123456 0 IN IP4 0.0.0.0
s=-
t=0 0
m=audio 9 UDP/TLS/RTP/SAVPF 111
c=IN IP4 0.0.0.0
a=ice-ufrag:abcd
a=ice-pwd:1234567890abcdefghij
a=fingerprint:sha-256 ` + fingerprintA + `
a=setup:actpass
a=mid:0
a=rtpmap:111 opus/48000/2
a=ssrc:2485877649 cname:pion-audio
a=ssrc:2485877649 msid:stream1 track1
a=ssrc:2485877649 mslabel:stream1
a=ssrc:2485877649 label:track1
`

const ssrcAnswer = answerHead + answerTail + `a=ssrc:3876543210 cname:pion-audio-resp
a=ssrc:3876543210 msid:stream2 track2
a=ssrc:3876543210 mslabel:stream2
a=ssrc:3876543210 label:track2
`

const (
	sourcesStream = "0b6c2f0e-3c0a-4b8e-9f3e-5d7a1c2b4e6f"
	sourcesCNAME  = "user1804289383@host-7a1c2b4e"
	sourcesFP     = "9F:AB:5C:DE:24:02:56:FE:55:E1:AE:C6:8F:21:E3:9F:1E:18:43:44:27:BC:D7:5F:DF:09:36:6F:2E:1E:D9:7A"
)

const sourcesOffer = `v=0
o=- 0 0 IN IP4 0.0.0.0
s=-
t=0 0
a=group:BUNDLE audio0 video1
m=audio 9 UDP/TLS/RTP/SAVPF 111
c=IN IP4 0.0.0.0
a=setup:actpass
a=ice-ufrag:abcd
a=ice-pwd:1234567890abcdefghijkl
a=rtcp-mux
a=sendrecv
a=rtpmap:111 OPUS/48000/2
a=ssrc:1111111111 msid:` + sourcesStream + ` webrtctransceiver0
a=ssrc:1111111111 cname:` + sourcesCNAME + `
a=mid:audio0
a=fingerprint:sha-256 ` + sourcesFP + `
m=video 9 UDP/TLS/RTP/SAVPF 96
c=IN IP4 0.0.0.0
a=setup:actpass
a=ice-ufrag:abcd
a=ice-pwd:1234567890abcdefghijkl
a=rtcp-mux
a=sendrecv
a=rtpmap:96 VP8/90000
a=rtcp-fb:96 nack pli
a=ssrc:2222222222 msid:` + sourcesStream + ` webrtctransceiver1
a=ssrc:2222222222 cname:` + sourcesCNAME + `
a=mid:video1
a=fingerprint:sha-256 ` + sourcesFP + `
`

const sourcesAnswer = `v=0
o=- 0 0 IN IP4 0.0.0.0
s=-
t=0 0
a=group:BUNDLE 0 1
m=video 9 UDP/TLS/RTP/SAVPF 96
c=IN IP4 0.0.0.0
a=ice-ufrag:XjvL
a=ice-pwd:3sIKoUkM0M+1CEXNxYm67i
a=mid:0
a=rtcp-mux
a=setup:active
a=rtpmap:96 VP8/90000
a=ssrc:2222222222 msid:` + sourcesStream + ` webrtctransceiver2
a=ssrc:2222222222 cname:` + sourcesCNAME + `
a=sendrecv
a=fingerprint:sha-256 ` + sourcesFP + `
m=audio 9 UDP/TLS/RTP/SAVPF 111
c=IN IP4 0.0.0.0
a=ice-ufrag:XjvL
a=ice-pwd:3sIKoUkM0M+1CEXNxYm67i
a=mid:1
a=rtcp-mux
a=setup:active
a=rtpmap:111 OPUS/48000/2
a=fmtp:111 minptime=10;useinbandfec=1
a=ssrc:1111111111 msid:` + sourcesStream + ` webrtctransceiver3
a=ssrc:1111111111 cname:` + sourcesCNAME + `
a=sendrecv
a=fingerprint:sha-256 ` + sourcesFP + `
`

const conversationsOffer = `<jingle xmlns="urn:xmpp:jingle:1" action="session-initiate" sid="s1">
<content creator="initiator" name="0">
<description xmlns="urn:xmpp:jingle:apps:rtp:1" media="video">
<payload-type name="VP8" id="96" clockrate="90000"/>
<source xmlns="urn:xmpp:jingle:apps:rtp:ssma:0" ssrc="993407488">
<parameter name="cname" value="+t7O+tTdTBhUoj3D"/>
<parameter name="msid" value="- video-track-460466b8"/>
</source>
<rtcp-mux/>
</description>
<transport xmlns="urn:xmpp:jingle:transports:ice-udp:1" ufrag="JR2g" pwd="3o4y1DbEkqY+YzOQGYGPwvnd"/>
</content>
<content creator="initiator" name="1">
<description xmlns="urn:xmpp:jingle:apps:rtp:1" media="audio">
<payload-type channels="2" name="opus" id="111" clockrate="48000"/>
<source xmlns="urn:xmpp:jingle:apps:rtp:ssma:0" ssrc="669028746">
<parameter name="cname" value="+t7O+tTdTBhUoj3D"/>
<parameter name="msid" value="- audio-track-235f4e2e"/>
</source>
<rtcp-mux/>
</description>
<transport xmlns="urn:xmpp:jingle:transports:ice-udp:1" ufrag="JR2g" pwd="3o4y1DbEkqY+YzOQGYGPwvnd"/>
</content>
</jingle>`
