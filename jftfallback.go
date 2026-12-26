// SPDX-License-Identifier: AGPL-3.0-only

package bisat

import (
	"github.com/confund0/siproxygo-lib/internal/jingle"
	"github.com/confund0/siproxygo-lib/internal/xmpp/stanza"
)

func (c *Client) xferReplaceIn(x *xfer, j *jingle.Jingle) *stanza.Error {
	if !x.running {

		return c.outOfOrder(j)
	}
	if len(j.Contents) != 1 || j.Contents[0].Name != x.content || j.Contents[0].Creator != x.creator {
		c.log.Debug("file bad transport-replace", "event", "file_bad_request", "sid", x.sid, "reason", "content")
		return &stanza.Error{Type: stanza.Modify, Condition: stanza.BadRequest}
	}
	ct := j.Contents[0]
	reject := func(reason string) *stanza.Error {
		rej := &jingle.Jingle{Action: jingle.ActionTransportReject, SID: x.sid, Contents: []jingle.Content{
			{Creator: ct.Creator, Name: ct.Name, IBB: ct.IBB, S5B: ct.S5B},
		}}
		c.queueCall(callSend{sid: x.sid, to: x.peer, xfer: true, j: rej, soft: true})
		c.log.Debug("file transport reject", "event", "file_transport_reject", "sid", x.sid, "reason", reason)
		return nil
	}
	switch {
	case x.s5b == nil:

		return reject("not_s5b")
	case x.s5b.pumping:

		return reject("pumping")
	case ct.S5B != nil:
		return reject("s5b")
	case ct.IBB == nil:
		return reject("not_ibb")
	case ct.IBB.SID == "" || ct.IBB.BlockSize < ibbMinBlock || ct.IBB.BlockSize > 65535:
		return reject("bad_ibb")
	case c.ibbSIDTaken(x.peer, ct.IBB.SID):
		return reject("sid_taken")
	}
	sid := ct.IBB.SID
	bs := min(ct.IBB.BlockSize, ibbBlockSize)
	x.s5b.stop()
	x.s5b = nil
	x.ibbSID, x.blockSize = sid, bs
	accept := &jingle.Jingle{Action: jingle.ActionTransportAccept, SID: x.sid, Contents: []jingle.Content{
		{Creator: x.creator, Name: x.content, IBB: &jingle.IBBTransport{BlockSize: bs, SID: sid}},
	}}
	c.queueCall(callSend{sid: x.sid, to: x.peer, xfer: true, j: accept})
	select {
	case x.kick <- struct{}{}:
	default:
	}
	c.log.Debug("file transport replace", "event", "file_transport_replace", "sid", x.sid, "from", "s5b", "to", "ibb", "block_size", bs)
	return nil
}

func (c *Client) xferReplace(x *xfer, reason string) {
	if x.replacing || x.s5b == nil {
		return
	}
	if x.s5b.pumping || isClosed(x.s5b.ready) {
		c.log.Debug("file transport replace refused", "event", "file_transport_replace_refused", "sid", x.sid, "reason", reason)
		return
	}
	x.s5b.stop()
	x.s5b = nil
	x.replacing = true
	x.ibbSID = newCallSID()
	x.blockSize = ibbBlockSize
	j := &jingle.Jingle{Action: jingle.ActionTransportReplace, SID: x.sid, Contents: []jingle.Content{
		{Creator: x.creator, Name: x.content, IBB: &jingle.IBBTransport{BlockSize: x.blockSize, SID: x.ibbSID}},
	}}
	c.queueCall(callSend{sid: x.sid, to: x.peer, xfer: true, j: j})
	c.log.Debug("file transport replace", "event", "file_transport_replace", "sid", x.sid, "from", "s5b", "to", "ibb", "reason", reason, "role", "initiator")
}

func (c *Client) xferTransportAnswer(x *xfer, j *jingle.Jingle) *stanza.Error {
	if !x.replacing {
		return c.outOfOrder(j)
	}
	if j.Action == jingle.ActionTransportReject {
		term := &jingle.Jingle{Action: jingle.ActionSessionTerminate, SID: x.sid,
			Reason: &jingle.Reason{Condition: string(ReasonConnectivityError)}}
		c.queueCall(callSend{sid: x.sid, to: x.peer, xfer: true, j: term})
		c.xferEnd(x, &TransferEndedError{SID: x.sid, Reason: ReasonConnectivityError, By: CallEndedByLocal})
		return nil
	}
	bs, ok := xferAcceptBlock(x, j)
	if !ok {
		term := &jingle.Jingle{Action: jingle.ActionSessionTerminate, SID: x.sid,
			Reason: &jingle.Reason{Condition: string(ReasonFailedApplication)}}
		c.queueCall(callSend{sid: x.sid, to: x.peer, xfer: true, j: term})
		c.xferEnd(x, &TransferEndedError{SID: x.sid, Reason: ReasonFailedApplication, Text: "bad transport-accept", By: CallEndedByLocal})
		return nil
	}
	x.replacing = false
	x.blockSize = bs
	c.log.Debug("file transport accepted", "event", "file_transport_accept", "sid", x.sid, "block_size", bs)
	c.callIQAfter = append(c.callIQAfter, func() { close(x.replaced) })
	return nil
}
