module github.com/confund0/siproxygo-lib

go 1.26.0

require (
	go.etcd.io/bbolt v1.5.1
	golang.org/x/image v0.49.0
	golang.org/x/net v0.65.0
	golang.org/x/sys v0.51.0
	golang.org/x/text v0.45.0
	golang.org/x/tools v0.54.0
	mellium.im/sasl v0.3.2
	mellium.im/xmlstream v0.15.4
)

require (
	golang.org/x/crypto v0.61.0 // indirect
	golang.org/x/mobile v0.0.0-20261210021432-8278c22f72ca // indirect
	golang.org/x/mod v0.44.0 // indirect
	golang.org/x/sync v0.25.0 // indirect
	mellium.im/reader v0.1.0 // indirect
)

tool (
	golang.org/x/mobile/cmd/gobind
	golang.org/x/mobile/cmd/gomobile
)
