//go:build with_gvisor && !windows

package libbox

import (
	"context"
	"crypto/ecdh"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/kafeifei/xdial/core/config"
	box "github.com/sagernet/sing-box"
	"github.com/sagernet/sing-box/adapter"
	C "github.com/sagernet/sing-box/constant"
	"github.com/sagernet/sing-box/option"
	M "github.com/sagernet/sing/common/metadata"
	"github.com/sagernet/sing/service"
)

func wireGuardTestKey(t *testing.T) (private, public string) {
	t.Helper()
	key, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return base64.StdEncoding.EncodeToString(key.Bytes()), base64.StdEncoding.EncodeToString(key.PublicKey().Bytes())
}

// The synthetic peer terminates WireGuard in userspace. Its inner addresses
// can only reach the loopback services through a successful handshake.
func newWireGuardLoopbackPeer(t *testing.T, clientPublic string, dualStack bool) (public string, port uint16) {
	t.Helper()
	address := []netip.Prefix{netip.MustParsePrefix("192.0.2.1/32")}
	allowed := []netip.Prefix{netip.MustParsePrefix("192.0.2.2/32")}
	if dualStack {
		address = append(address, netip.MustParsePrefix("2001:db8::1/128"))
		allowed = append(allowed, netip.MustParsePrefix("2001:db8::2/128"))
	}
	return startWireGuardLoopbackPeer(t, clientPublic, address, allowed, nil)
}

func startWireGuardLoopbackPeer(t *testing.T, clientPublic string, address, allowed []netip.Prefix, rules []option.Rule) (public string, port uint16) {
	t.Helper()
	private, public := wireGuardTestKey(t)
	socket, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	port = uint16(socket.LocalAddr().(*net.UDPAddr).Port)
	socket.Close()
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	var network lineNetworkContext
	if err := json.Unmarshal([]byte(wireGuardTestNetwork(t, "peer")), &network); err != nil {
		t.Fatal(err)
	}
	platform, err := (&xdPlatformInterface{}).switchCandidate(string(network.Interfaces), network.DefaultName, network.DefaultIndex)
	if err != nil {
		t.Fatal(err)
	}
	platform.setUnderlayInterfaceBinding(true)
	ctx = boxContext(ctx)
	ctx = service.ContextWith[wireGuardCapabilityContext](ctx, true)
	ctx = service.ContextWith[adapter.PlatformInterface](ctx, platform)
	peer, err := box.New(box.Options{Context: ctx, Options: option.Options{
		Log:       &option.LogOptions{Disabled: true},
		Route:     &option.RouteOptions{AutoDetectInterface: true, Rules: rules},
		Outbounds: []option.Outbound{{Type: C.TypeDirect, Tag: "direct", Options: &option.DirectOutboundOptions{}}},
		Endpoints: []option.Endpoint{{Type: C.TypeWireGuard, Tag: "peer", Options: &option.WireGuardEndpointOptions{
			PrivateKey: private, ListenPort: port, Address: address, Workers: 1,
			Peers: []option.WireGuardPeer{{PublicKey: clientPublic, AllowedIPs: allowed}},
		}}},
	}})
	if err != nil {
		t.Fatal("construct loopback WireGuard peer")
	}
	t.Cleanup(func() { _ = peer.Close() })
	if err = peer.Start(); err != nil {
		t.Fatalf("start loopback WireGuard peer: %s", strings.SplitN(err.Error(), "\n", 2)[0])
	}
	return public, port
}

func wireGuardTCPEcho(t *testing.T, network, localhost, tunnelIP string) M.Socksaddr {
	t.Helper()
	listener, err := net.Listen(network, net.JoinHostPort(localhost, "0"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = listener.Close() })
	go func() {
		for {
			conn, err := listener.Accept()
			if err != nil {
				return
			}
			go func() {
				defer conn.Close()
				_ = conn.SetDeadline(time.Now().Add(10 * time.Second))
				_, _ = io.Copy(conn, conn)
			}()
		}
	}()
	return M.SocksaddrFrom(netip.MustParseAddr(tunnelIP), uint16(listener.Addr().(*net.TCPAddr).Port))
}

func wireGuardUDPExchange(t *testing.T, instance *box.Box) {
	t.Helper()
	listener, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	go func() {
		payload := make([]byte, 512)
		size, from, err := listener.ReadFrom(payload)
		if err == nil {
			_, _ = listener.WriteTo(payload[:size], from)
		}
	}()
	destination := M.SocksaddrFrom(netip.MustParseAddr("192.0.2.1"), uint16(listener.LocalAddr().(*net.UDPAddr).Port))
	flow := newMemoryFlowPacketConn()
	defer flow.Close()
	flow.incoming <- memoryFlowDatagram{payload: []byte("wireguard UDP"), destination: destination}
	closed := make(chan error, 1)
	go instance.Router().RoutePacketConnectionEx(context.Background(), flow, adapter.InboundContext{
		Inbound: "macos-transparent-flow", InboundType: "transparent",
		Source: M.ParseSocksaddr("127.0.0.1:40000"), Destination: destination,
	}, func(err error) { closed <- err })
	select {
	case reply := <-flow.outgoing:
		if string(reply.payload) != "wireguard UDP" || reply.destination != destination {
			t.Fatalf("unexpected UDP response: %q from %s", reply.payload, reply.destination)
		}
	case err := <-closed:
		t.Fatalf("WireGuard UDP flow closed: %v", err)
	case <-time.After(5 * time.Second):
		t.Fatal("no UDP reply from WireGuard peer")
	}
}

func wireGuardTCPExchange(t *testing.T, instance *box.Box, destination M.Socksaddr) {
	wireGuardTCPExchangeAsUser(t, instance, destination, "")
}

func wireGuardTCPExchangeAsUser(t *testing.T, instance *box.Box, destination M.Socksaddr, user string) {
	t.Helper()
	app, ingress := net.Pipe()
	defer app.Close()
	defer ingress.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	go instance.Router().RouteConnectionEx(ctx, ingress, adapter.InboundContext{
		Inbound: "macos-transparent-flow", InboundType: "transparent",
		Source: M.ParseSocksaddr("127.0.0.1:40000"), Destination: destination, User: user,
	}, nil)
	_ = app.SetDeadline(time.Now().Add(5 * time.Second))
	const payload = "wireguard TCP"
	if _, err := app.Write([]byte(payload)); err != nil {
		t.Fatalf("WireGuard TCP write: %v", err)
	}
	reply := make([]byte, len(payload))
	if _, err := io.ReadFull(app, reply); err != nil || string(reply) != payload {
		t.Fatalf("WireGuard TCP read received %q: %v", reply, err)
	}
}

type wireGuardTestSocketProtector struct {
	index int
	calls atomic.Int64
}

func (p *wireGuardTestSocketProtector) ProtectSocket(fd int) error {
	p.calls.Add(1)
	return bindSocketToInterface(fd, p.index)
}

func wireGuardTestNetwork(t *testing.T, epoch string) string {
	t.Helper()
	interfaces, err := net.Interfaces()
	if err != nil {
		t.Fatal(err)
	}
	for _, iface := range interfaces {
		if iface.Flags&net.FlagLoopback != 0 && iface.Flags&net.FlagUp != 0 {
			return fmt.Sprintf(
				`{"epoch":%q,"network_interfaces":[{"name":%q,"index":%d,"type":"other"}],"default_interface_name":%q,"default_interface_index":%d}`,
				epoch, iface.Name, iface.Index, iface.Name, iface.Index,
			)
		}
	}
	t.Fatal("loopback interface unavailable")
	return ""
}

func wireGuardTestConfig(t *testing.T, endpoints ...map[string]any) string {
	t.Helper()
	data, err := json.Marshal(map[string]any{
		"log":       map[string]any{"disabled": true},
		"endpoints": endpoints,
		"route":     map[string]any{"final": endpoints[0]["tag"]},
	})
	if err != nil {
		t.Fatal(err)
	}
	return string(data)
}

func TestWireGuardNetworkStartsStandardEndpoint(t *testing.T) {
	private, _ := wireGuardTestKey(t)
	_, peer := wireGuardTestKey(t)
	const tag = "independent-outlet"
	configJSON := wireGuardTestConfig(t, map[string]any{
		"type": "wireguard", "system": false, "tag": tag,
		"address": []string{"192.0.2.4/32"}, "private_key": private,
		"peers": []map[string]any{{
			"address": "127.0.0.1", "port": 9, "public_key": peer,
			"allowed_ips": []string{"0.0.0.0/0"},
		}},
	})
	runtime := New(nil)
	defer runtime.Stop()
	runtime.SetUnderlayInterfaceBinding(true)
	if err := runtime.StartForNetwork(networkReadinessTestEnvelope(t, configJSON, map[string]string{tag: "wireguard"}, false), wireGuardTestNetwork(t, "A"), ""); err != nil {
		t.Fatal(err)
	}
	if _, found := runtime.box.Outbound().Outbound(tag); !found {
		t.Fatal("consumer could not find its WireGuard tag")
	}
}

func wireGuardEndpointFixture(tag, private, peer string, port uint16, dualStack bool) map[string]any {
	addresses := []string{"192.0.2.2/32"}
	allowed := []string{"0.0.0.0/0"}
	if dualStack {
		addresses = append(addresses, "2001:db8::2/128")
		allowed = append(allowed, "::/0")
	}
	return map[string]any{
		"type": "wireguard", "tag": tag, "system": false, "workers": 1,
		"address": addresses, "private_key": private, "mtu": 1280,
		"peers": []map[string]any{{
			"address": "127.0.0.1", "port": port, "public_key": peer, "allowed_ips": allowed,
		}},
	}
}

func proofForPreparedWireGuard(t *testing.T, runtime *Libbox, tag string) {
	t.Helper()
	candidate := runtime.preparedSwitch
	outbound, found := candidate.box.Outbound().Outbound(tag)
	if !found {
		t.Fatal("candidate does not expose its WireGuard Line")
	}
	if _, err := runtime.probeNetworkOutbound(candidate.runtimeCtx, candidate.networkReadiness, tag, outbound, successfulNetworkProof); err != nil {
		t.Fatal(err)
	}
}

func TestWireGuardNetworkLoopbackSwitchAndLeases(t *testing.T) {
	private, public := wireGuardTestKey(t)
	peer, port := newWireGuardLoopbackPeer(t, public, true)
	secondPeer, secondPort := newWireGuardLoopbackPeer(t, public, false)
	echo4 := wireGuardTCPEcho(t, "tcp4", "127.0.0.1", "192.0.2.1")
	echo6 := wireGuardTCPEcho(t, "tcp6", "::1", "2001:db8::1")
	epochA, epochB := wireGuardTestNetwork(t, "A"), wireGuardTestNetwork(t, "B")
	var network lineNetworkContext
	if err := json.Unmarshal([]byte(epochA), &network); err != nil {
		t.Fatal(err)
	}
	protector := &wireGuardTestSocketProtector{index: network.DefaultIndex}
	runtime := New(nil)
	defer runtime.Stop()
	if err := runtime.SetSocketProtector(protector); err != nil {
		t.Fatal(err)
	}

	const originalTag, aliasTag, otherTag = "arbitrary.tunnel", "new-tunnel", "an-independent-peer"
	envelope := func(tag, privateKey string, mtu int, dualStack, includeSecond bool) string {
		t.Helper()
		endpoint := wireGuardEndpointFixture(tag, privateKey, peer, port, dualStack)
		endpoint["mtu"] = mtu
		endpoints := []map[string]any{endpoint}
		lines := map[string]string{tag: "wireguard"}
		if includeSecond {
			endpoints = append(endpoints, wireGuardEndpointFixture(otherTag, private, secondPeer, secondPort, false))
			lines[otherTag] = "wireguard"
		}
		return networkReadinessTestEnvelope(t, wireGuardTestConfig(t, endpoints...), lines, false)
	}
	original := envelope(originalTag, private, 1280, true, true)
	if err := runtime.StartForNetwork(original, epochA, ""); err != nil {
		t.Fatal(err)
	}
	wireGuardTCPExchange(t, runtime.box, echo4)
	wireGuardTCPExchange(t, runtime.box, echo6)
	wireGuardUDPExchange(t, runtime.box)
	first := runtime.activeNetworkReadiness.wireGuard[originalTag]
	second := runtime.activeNetworkReadiness.wireGuard[otherTag]
	if first == nil || second == nil || second == first {
		t.Fatal("independent peers do not have independent leases")
	}
	if n := protector.calls.Load(); n == 0 {
		t.Fatal("WireGuard outer socket bypassed platform binding")
	}
	out, _, release, _, err := runtime.borrowRunningOutbound(otherTag, 5000)
	if err != nil {
		t.Fatal(err)
	}
	if conn, err := out.ListenPacket(context.Background(), echo6); err == nil {
		conn.Close()
		release()
		t.Fatal("IPv4-only Line accepted an IPv6 destination")
	}
	release()

	// X25519 ignores the low three scalar bits. A different textual key
	// representation, endpoint tag and Line ID must still share this device.
	equivalent, _ := base64.StdEncoding.DecodeString(private)
	equivalent[0] ^= 1
	alias := envelope(aliasTag, base64.StdEncoding.EncodeToString(equivalent), 1280, true, false)
	if err := runtime.PrepareSwitchForNetwork(alias, epochA, ""); err != nil {
		t.Fatal(err)
	}
	if got := runtime.preparedSwitch.networkReadiness.wireGuard[aliasTag]; got != first {
		t.Fatal("candidate started a second WireGuard device for the same effective options")
	}
	wireGuardTCPExchange(t, runtime.preparedSwitch.box, echo4)
	if err := runtime.AbortPreparedSwitch(); err != nil {
		t.Fatal(err)
	}
	wireGuardTCPExchange(t, runtime.box, echo4)

	conflicting := envelope(aliasTag, private, 1360, true, false)
	if err := runtime.PrepareSwitchForNetwork(conflicting, epochA, ""); !errors.Is(err, errLineRuntimeExclusive) {
		t.Fatalf("reconfigured peer was not rejected: %v", err)
	}
	wireGuardTCPExchange(t, runtime.box, echo4)

	opened := protector.calls.Load()
	if err := runtime.PrepareSwitchForNetwork(alias, epochB, ""); err != nil {
		t.Fatal(err)
	}
	if runtime.preparedSwitch.networkReadiness.wireGuard[aliasTag] != first || first.platform.lineNetworkRevision() == 0 {
		t.Fatal("new Underlay epoch did not update the reused WireGuard device")
	}
	wireGuardTCPExchange(t, runtime.preparedSwitch.box, echo4)
	if protector.calls.Load() <= opened {
		t.Fatal("new Underlay epoch did not reopen the WireGuard outer socket")
	}

	proofForPreparedWireGuard(t, runtime, aliasTag)
	if err := runtime.CommitPreparedSwitch(); err != nil {
		t.Fatal(err)
	}
	wireGuardTCPExchange(t, runtime.box, echo4)
	independent := New(nil)
	defer independent.Stop()
	secondOnly := networkReadinessTestEnvelope(t,
		wireGuardTestConfig(t, wireGuardEndpointFixture(otherTag, private, secondPeer, secondPort, false)),
		map[string]string{otherTag: "wireguard"}, false)
	if err := independent.StartForNetwork(secondOnly, epochA, ""); !errors.Is(err, errLineRuntimeExclusive) {
		t.Fatalf("retired Box released its peer before draining: %v", err)
	}
	if err := runtime.RetireCommittedSwitch(); err != nil {
		t.Fatal(err)
	}
	if err := independent.StartForNetwork(secondOnly, epochA, ""); err != nil {
		t.Fatalf("last generation did not release its peer: %v", err)
	}
	wireGuardTCPExchange(t, independent.box, echo4)
	wireGuardTCPExchange(t, runtime.box, echo6)
	wireGuardUDPExchange(t, runtime.box)
}

func TestWireGuardNetworkFailedConsumerReleasesNewPeer(t *testing.T) {
	private, _ := wireGuardTestKey(t)
	_, peer := wireGuardTestKey(t)
	const tag = "rollback-tunnel"
	configJSON := wireGuardTestConfig(t, wireGuardEndpointFixture(tag, private, peer, 9, false))
	invalidConsumer := strings.Replace(configJSON, `"final":"rollback-tunnel"`, `"final":"absent-outbound"`, 1)
	runtime := New(nil)
	defer runtime.Stop()
	epoch := wireGuardTestNetwork(t, "A")
	direct := networkReadinessTestEnvelope(t, `{"outbounds":[{"type":"direct","tag":"direct"}]}`, map[string]string{"direct": "direct"}, false)
	if err := runtime.StartForNetwork(direct, epoch, ""); err != nil {
		t.Fatal(err)
	}
	failed := networkReadinessTestEnvelope(t, invalidConsumer, map[string]string{tag: "wireguard"}, false)
	if err := runtime.PrepareSwitchForNetwork(failed, epoch, ""); err == nil || errors.Is(err, errLineRuntimeExclusive) {
		t.Fatalf("broken candidate consumer did not fail after acquiring its peer: %v", err)
	}
	if _, found := runtime.box.Outbound().Outbound("direct"); !found {
		t.Fatal("failed preparation replaced the source Box")
	}
	success := networkReadinessTestEnvelope(t, configJSON, map[string]string{tag: "wireguard"}, false)
	envelope, network, generation, err := runtime.decodeNetworkSession(success, epoch)
	if err != nil {
		t.Fatal(err)
	}
	parent, cancel := context.WithCancel(context.Background())
	cancel()
	if err := runtime.prepareSwitchContext(parent, envelope.ConfigJSON, "", "", nil, "", "", string(network.Interfaces), network.DefaultName, network.DefaultIndex, generation); !errors.Is(err, context.Canceled) {
		t.Fatalf("canceled WireGuard candidate returned %v", err)
	}
	if err := runtime.PrepareSwitchForNetwork(success, epoch, ""); err != nil {
		t.Fatalf("failed consumer left its peer reserved: %v", err)
	}
	if err := runtime.AbortPreparedSwitch(); err != nil {
		t.Fatal(err)
	}
	other := New(nil)
	defer other.Stop()
	if err := other.StartForNetwork(success, epoch, ""); err != nil {
		t.Fatalf("abort retained a candidate-only peer: %v", err)
	}
}

func TestWireGuardNetworkRejectsUnleasedAndInvalidEndpoints(t *testing.T) {
	private, _ := wireGuardTestKey(t)
	_, peer := wireGuardTestKey(t)
	const tag = "wire-out"
	configJSON := wireGuardTestConfig(t, wireGuardEndpointFixture(tag, private, peer, 9, false))
	if _, err := newResourceBox(boxContext(context.Background()), []byte(configJSON), tag, ""); err == nil {
		t.Fatal("standalone resource Box started a WireGuard endpoint")
	}
	if _, err := ProbeStandaloneLineLatencyAtURL(`{"id":"test","type":"wireguard"}`, "http://127.0.0.1:9/", 500); err == nil {
		t.Fatal("standalone latency measurement accepted WireGuard")
	}
	runtime := New(nil)
	defer runtime.Stop()
	epoch := wireGuardTestNetwork(t, "A")
	for _, invalid := range []struct {
		field string
		value any
	}{
		{"system", true},
		{"private_key", "synthetic-malformed-private-key"},
		{"unknown_option", true},
	} {
		endpoint := wireGuardEndpointFixture(tag, private, peer, 9, false)
		endpoint[invalid.field] = invalid.value
		badJSON := wireGuardTestConfig(t, endpoint)
		err := runtime.StartForNetwork(networkReadinessTestEnvelope(t, badJSON, map[string]string{tag: "wireguard"}, false), epoch, "")
		if err == nil || strings.Contains(err.Error(), "synthetic-malformed-private-key") || strings.Contains(err.Error(), private) {
			t.Fatalf("invalid endpoint field %q was accepted or reported secret material", invalid.field)
		}
	}
}

func TestWireGuardNetworkUnresolvedApplicationRouteUsesLineDNS(t *testing.T) {
	private, clientPublic := wireGuardTestKey(t)
	dnsAddress := netip.MustParseAddr("192.0.2.1")
	lineDNS := newWireGuardSessionDNSProbe(t, dnsAddress, "")
	defaultDNS := newWireGuardSessionDNSProbe(t, netip.MustParseAddr("127.0.0.1"), "")
	const response = "application peer"
	tcpPort := wireGuardSessionTCPResponder(t, response)
	peer, port := startWireGuardLoopbackPeer(t, clientPublic,
		[]netip.Prefix{netip.PrefixFrom(dnsAddress, 32)},
		[]netip.Prefix{netip.MustParsePrefix("192.0.2.2/32")},
		wireGuardSessionPeerRules(lineDNS.port, tcpPort, 0))
	const tag = "unresolved-application"
	data, err := json.Marshal(map[string]any{
		"log":       map[string]any{"disabled": true},
		"endpoints": []map[string]any{wireGuardEndpointFixture(tag, private, peer, port, false)},
		"outbounds": []map[string]any{{"type": "direct", "tag": "direct"}},
		"route": map[string]any{
			"rules": []map[string]any{{"auth_user": "wire-user", "outbound": tag}},
			"final": "direct",
		},
		"dns": map[string]any{
			"servers": []map[string]any{
				{"type": "udp", "tag": "default-dns", "server": "127.0.0.1", "server_port": defaultDNS.port},
				{"type": config.WireGuardDNSTransportType, "tag": config.TransparentWireGuardDNSTag(tag), "detour": tag,
					"servers": []string{dnsAddress.String()}, "strategy": "ipv4_only"},
			},
			"final": "default-dns",
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	runtime := New(nil)
	defer runtime.Stop()
	runtime.SetUnderlayInterfaceBinding(true)
	session := networkReadinessTestEnvelope(t, string(data), map[string]string{tag: "wireguard"}, false)
	if err := runtime.StartForNetwork(session, wireGuardTestNetwork(t, "A"), ""); err != nil {
		t.Fatal(err)
	}
	app, ingress := net.Pipe()
	defer app.Close()
	defer ingress.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	_ = app.SetDeadline(time.Now().Add(5 * time.Second))
	go runtime.box.Router().RouteConnectionEx(ctx, ingress, adapter.InboundContext{
		Inbound: "macos-transparent-flow", InboundType: "transparent",
		Source: M.ParseSocksaddr("127.0.0.1:40000"), Destination: M.ParseSocksaddr("wireguard-route.invalid:8080"), User: "wire-user",
	}, nil)
	reply := make([]byte, len(response))
	if _, err := io.ReadFull(app, reply); err != nil || string(reply) != response {
		t.Fatalf("application route returned %q: %v", reply, err)
	}

	outbound, found := runtime.box.Outbound().Outbound(tag)
	if !found {
		t.Fatal("WireGuard outbound missing")
	}
	packetConn, err := outbound.ListenPacket(ctx, M.ParseSocksaddr("wireguard-udp.invalid:8080"))
	if err != nil {
		t.Fatal(err)
	}
	packetConn.Close()
	if got, fallback := lineDNS.names(), defaultDNS.names(); len(got) != 2 || len(fallback) != 0 {
		t.Fatalf("selected Line got %v, default DNS got %v", got, fallback)
	}
}
