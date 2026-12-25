package transport

import (
	"github.com/sagernet/sing-wireguard"
	"github.com/sagernet/sing/common/buf"
)

const (
	initiationPacket = 1
	responsePacket   = 2
	cookiePacket     = 3
	dataPacket       = 4
)

// PeerFraming is an immutable WireGuard framing policy for one client.
// Encode consumes the input buffer if it has to allocate a replacement.
// Every encoded packet reserves at least headroom bytes for the carrier.
// Decode may modify its buffer on success and returns the original type word.
type PeerFraming struct {
	Encode         func(kind uint32, packet *buf.Buffer, headroom int) *buf.Buffer
	Decode         func(packet *buf.Buffer, isLive func(uint32) bool) (uint32, bool)
	Burst          func() [][]byte
	ReceiveSize    func(mtu int) int
	PadContent     func(packet *buf.Buffer)
	ContentRoom    int
	HandshakeType  func(kind uint32) uint32
	Timings        wireguard.Timings
	DisableCookies bool
}

func (t *Transport) outgoing(kind uint32, packet *buf.Buffer) *buf.Buffer {
	if t.framing == nil {
		return packet
	}
	return t.framing.Encode(kind, packet, PacketFrontHeadroom-wireguard.HeaderSize)
}

func (t *Transport) incoming(source wireguard.Source, packet *buf.Buffer) (wireguard.Datagram, bool) {
	d := wireguard.Datagram{Source: source, Buffer: packet}
	if t.framing == nil {
		return d, true
	}
	var ok bool
	d.WireType, ok = t.framing.Decode(packet, t.liveIndex)
	return d, ok
}
