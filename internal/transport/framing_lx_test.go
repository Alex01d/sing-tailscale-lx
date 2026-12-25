package transport

import (
	"context"
	"net/netip"
	"testing"

	"github.com/sagernet/sing-tailscale/key"
	"github.com/sagernet/sing-wireguard"
	"github.com/sagernet/sing/common/buf"
	"github.com/sagernet/sing/common/control"
)

func TestFramedPeerDatagramWithLeadingZeroLx(t *testing.T) {
	// The prefix also looks like a Geneve WireGuard header. A framing policy
	// owns the whole peer datagram, including its initial zero byte.
	packet := buf.As([]byte{0, 0, 0x7a, 0x12, 0, 0, 1, 0, 9})
	addr := netip.MustParseAddrPort("192.0.2.1:41641")
	transport := &Transport{framing: &PeerFraming{
		Decode: func(packet *buf.Buffer, _ func(uint32) bool) (uint32, bool) {
			return 42, packet.Len() == 9 && packet.Bytes()[0] == 0
		},
	}}
	remote, ok := transport.receiveUDP(addr, packet)
	if !ok || remote.address != addr || remote.vni != 0 {
		t.Fatalf("framed datagram classified as relay: %v, accepted=%v", remote, ok)
	}
	decoded, ok := transport.incoming(&udpSource{path: remote}, packet)
	if !ok || decoded.WireType != 42 {
		t.Fatalf("framing callback not used: type=%d, accepted=%v", decoded.WireType, ok)
	}
}

func TestRelayOnlyDoesNotBindUDPOnRebindLx(t *testing.T) {
	paths := New(Options{
		Environment:     Environment{InterfaceFinder: control.NewDefaultInterfaceFinder()},
		Context:         t.Context(),
		PrivateKey:      key.NewNode(),
		DiscoKey:        key.NewDisco(),
		RelayOnly:       true,
		ListenPort:      41641,
		OnNetworkChange: func(NetworkInfo) {},
	})
	if err := paths.Resume(func([]wireguard.Datagram) {}, func(context.Context) error { return nil }); err != nil {
		t.Fatal(err)
	}
	defer paths.Suspend()
	assertNoUDP := func() {
		t.Helper()
		active := paths.active.Load()
		if active == nil || active.sockets[0] != nil || active.sockets[1] != nil || paths.port != 0 {
			t.Fatal("relay-only session must never open peer UDP sockets")
		}
	}
	assertNoUDP()
	if err := paths.Rebind(); err != nil {
		t.Fatal(err)
	}
	assertNoUDP()
}
