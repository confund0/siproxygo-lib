# siproxygo-lib

A pure Go XMPP client library, Go package `bisat`. It is the library behind the
SiproxyGo Android app.

- Chat: one-to-one messages, group chats (MUC), message archive (MAM), receipts,
  chat markers, reactions, corrections, retractions, replies.
- End-to-end encryption: OMEMO, both the 0.3 and the `urn:xmpp:omemo:2` versions.
- Files: HTTP upload, and Jingle file transfer (SOCKS5 and in-band) as a fallback.
- Calls: Jingle call signalling (RTP, ICE, DTLS-SRTP), with STUN and TURN credentials
  from the server.
- Accounts: SASL (SCRAM, SASL2, FAST), stream management, in-band registration and
  invites, avatars, nicknames, bookmarks, blocking, push.

The core is pure Go (it builds with `CGO_ENABLED=0`) and is safe for use from many
goroutines. It writes no files itself: keys, sessions and the outbox go through store
interfaces that the app provides; `boltstore` is one such store.

## Built on Mellium

This library stands on the work of the [Mellium](https://mellium.im) project. Its
XMPP stack (`mellium.im/xmpp`) is clean, careful Go, and a pleasure to build on. A
copy of it lives in `internal/xmpp`, under its own BSD license (see
`internal/xmpp/LICENSE`). Many thanks to the Mellium contributors.

## Android library (.aar)

The `mobile` package is a gomobile binding for the SiproxyGo app. Build it with the
Android SDK and NDK installed (`ANDROID_HOME`, `ANDROID_NDK_HOME`):

```
go install golang.org/x/mobile/cmd/gomobile golang.org/x/mobile/cmd/gobind
gomobile bind -target android/arm64 -androidapi 26 -trimpath -ldflags="-s -w" -o bisat.aar ./mobile
```

Each SiproxyGo release names the tag of this repository its `.aar` was built from.

## Tests

```
go test ./...
```

## License

AGPL-3.0-only (see `LICENSE`). The copy of Mellium in `internal/xmpp` keeps its BSD
license.
