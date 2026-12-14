//go:build with_gvisor && !windows

package libbox

import (
	"context"
	"crypto/ecdh"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/netip"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/kafeifei/xdial/core/config"
	mDNS "github.com/miekg/dns"
	"github.com/sagernet/sing-box/adapter"
	C "github.com/sagernet/sing-box/constant"
	"github.com/sagernet/sing-box/option"
	M "github.com/sagernet/sing/common/metadata"
	"golang.org/x/net/proxy"
)

func TestWireGuardImportedSessionRoutesDNSAndTrafficToSeparatePeers(t *testing.T) {
	input, _, _ := syntheticWireGuardClash()
	profile := importedWireGuardSessionProfile(t)
	lines := profile.Lines[1:]
	domains := []string{"alpha.example.test", "beta.example.test"}
	wantReplies := []string{"alpha-peer", "beta-peer"}
	queries := make([]*wireGuardSessionDNSProbe, len(lines))
	udpPort := wireGuardSessionUDPResponder(t)

	// Turn the same Clash fixture into a loopback topology before importing it
	// again. The addresses inside the tunnels and the DNS declarations stay
	// unchanged. Only the synthetic peers' keys and outer socket endpoints vary.
	for i, line := range lines {
		private, _ := base64.StdEncoding.DecodeString(line.WGPrivateKey)
		key, err := ecdh.X25519().NewPrivateKey(private)
		if err != nil {
			t.Fatal("invalid synthetic client key")
		}
		innerDNS := netip.MustParseAddr(line.WGDNS[0])
		queries[i] = newWireGuardSessionDNSProbe(t, innerDNS, "reject.example.test.")
		tcpPort := wireGuardSessionTCPResponder(t, wantReplies[i])
		localAddress := []netip.Prefix{netip.PrefixFrom(innerDNS, 32)}
		allowed := []netip.Prefix{netip.MustParsePrefix(line.WGAddresses[0])}
		if len(line.WGAddresses) > 1 {
			localAddress = append(localAddress, netip.MustParsePrefix("2001:db8::1/128"))
			allowed = append(allowed, netip.MustParsePrefix(line.WGAddresses[1]))
		}
		peerKey, peerPort := startWireGuardLoopbackPeer(t, base64.StdEncoding.EncodeToString(key.PublicKey().Bytes()),
			localAddress, allowed, wireGuardSessionPeerRules(queries[i].port, tcpPort, udpPort))
		input = strings.Replace(input, "server: "+line.WGServer, "server: 127.0.0.1", 1)
		original := fmt.Sprintf("port: %d\n        public-key: %s", line.WGPort, line.WGPublicKey)
		replacement := fmt.Sprintf("port: %d\n        public-key: %s", peerPort, peerKey)
		if !strings.Contains(input, original) {
			t.Fatal("synthetic Clash fixture did not have the expected peer")
		}
		input = strings.Replace(input, original, replacement, 1)
	}

	imported, err := ImportProfile(input, "auto", "wireguard-dataplane", false)
	if err != nil {
		t.Fatal(err)
	}
	profile, err = config.ParseProfile([]byte(imported))
	if err != nil {
		t.Fatal(err)
	}
	scenario := profile.ActiveScenario()
	scenario.DefaultLineID = "company"
	scenario.Bindings = nil
	profile.Lines = append(profile.Lines, config.Line{
		ID: "company", Type: config.LineTypeVPN, Enabled: true,
		VPNServer: "vpn.example.test", VPNUsername: "fixture", VPNPassword: "fixture",
	})
	profile.RuleSets = nil
	for i, domain := range domains {
		ruleID := fmt.Sprintf("test-domain-%d", i)
		profile.RuleSets = append(profile.RuleSets, config.RuleSet{
			ID: ruleID, Type: config.RuleSetTypeManual, Enabled: true, Domains: []string{domain},
		})
		scenario.Bindings = append(scenario.Bindings, config.RuleBinding{RuleSetID: ruleID, LineID: profile.Lines[i+1].ID})
	}
	const classifiedAddress = "198.51.100.101"
	const literalAddress = "192.0.2.54"
	profile.RuleSets = append(profile.RuleSets,
		config.RuleSet{ID: "literal", Type: config.RuleSetTypeNative, Enabled: true, NoResolve: true,
			NativeRule: json.RawMessage(`{"ip_cidr":["` + literalAddress + `/32"]}`)},
		config.RuleSet{ID: "classify", Type: config.RuleSetTypeManual, Enabled: true, CIDRs: []string{classifiedAddress + "/32"}},
	)
	scenario.Bindings = append(scenario.Bindings,
		config.RuleBinding{RuleSetID: "literal", LineID: profile.Lines[2].ID},
		config.RuleBinding{RuleSetID: "classify", LineID: profile.Lines[2].ID},
	)
	session, document, err := wireGuardSessionForTest(t, profile, nil)
	if err != nil {
		t.Fatal(err)
	}
	if session.AnyConnect == nil || document.Route["final"] != "vpn" || len(document.Endpoints) != 2 {
		t.Fatal("generated session changed its two tunnels or default AnyConnect Line")
	}
	for _, binding := range scenario.Bindings {
		tag := session.LineOutbounds[binding.LineID]
		if !hasWireGuardSessionLineResolver(document, tag) {
			t.Fatalf("generated session has no custom DNS transport for %s", tag)
		}
	}

	// Keep the generated route and DNS rules. Replace only the default
	// Line's live network resources and move the generated SOCKS listener
	// to an available loopback port. The default DNS trap covers all
	// compiler-provided Underlay DNS tags as well.
	defaultDNS := newWireGuardSessionDNSProbe(t, netip.MustParseAddr("127.0.0.1"), "")
	classifierDNS := newWireGuardSessionDNSProbe(t, netip.MustParseAddr(classifiedAddress), "")
	session.AnyConnect = nil
	for i, outbound := range document.Outbounds {
		if outbound["tag"] == "vpn" {
			document.Outbounds[i] = map[string]any{"type": "direct", "tag": "vpn"}
		}
	}
	for i, raw := range document.DNS["servers"].([]any) {
		server := raw.(map[string]any)
		if server["type"] != config.WireGuardDNSTransportType {
			port := defaultDNS.port
			if server["tag"] == "xdial-system-dns" {
				port = classifierDNS.port
			}
			document.DNS["servers"].([]any)[i] = map[string]any{
				"type": "udp", "tag": server["tag"], "server": "127.0.0.1", "server_port": port,
			}
		}
	}
	socket, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	socksAddress := socket.Addr().String()
	socksPort := socket.Addr().(*net.TCPAddr).Port
	_ = socket.Close()
	document.Inbounds[0]["listen"] = "127.0.0.1"
	document.Inbounds[0]["listen_port"] = socksPort
	networkJSON := wireGuardTestNetwork(t, "imported")
	var network lineNetworkContext
	if err := json.Unmarshal([]byte(networkJSON), &network); err != nil {
		t.Fatal(err)
	}
	// Keep the generated binding, supplying the fixture's actual interface.
	document.Route["default_interface"] = network.DefaultName
	document.Log = map[string]any{"disabled": true}

	encoded, err := json.Marshal(document)
	if err != nil {
		t.Fatal(err)
	}
	session.ConfigJSON = string(encoded)
	envelope, err := json.Marshal(session)
	if err != nil {
		t.Fatal(err)
	}
	runtime := New(nil)
	defer runtime.Stop()
	runtime.SetUnderlayInterfaceBinding(true)
	if err := runtime.StartForNetwork(string(envelope), networkJSON, ""); err != nil {
		t.Fatal(err)
	}
	dialer, err := proxy.SOCKS5("tcp", socksAddress, &proxy.Auth{User: "fixture", Password: "fixture"}, proxy.Direct)
	if err != nil {
		t.Fatal(err)
	}
	connect := func(domain, want string) {
		t.Helper()
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		conn, err := dialer.(proxy.ContextDialer).DialContext(ctx, "tcp", net.JoinHostPort(domain, "8080"))
		if err != nil {
			cancel()
			t.Fatalf("SOCKS connect for %s: %v", domain, err)
		}
		_ = conn.SetDeadline(time.Now().Add(5 * time.Second))
		answer, err := io.ReadAll(io.LimitReader(conn, 64))
		_ = conn.Close()
		cancel()
		if err != nil || string(answer) != want {
			t.Fatalf("%s reached the wrong peer: got %q, error %v", domain, answer, err)
		}
	}
	for i, domain := range domains {
		connect(domain, wantReplies[i])
	}
	for i, probe := range queries {
		names := probe.names()
		if len(names) == 0 {
			t.Fatalf("peer %d did not receive DNS for %s", i, domains[i])
		}
		for _, name := range names {
			if name != mDNS.Fqdn(domains[i]) {
				t.Fatalf("peer %d received a DNS query for %s", i, name)
			}
		}
		seen := make(map[uint16]bool)
		for _, qtype := range probe.types() {
			if seen[qtype] {
				t.Fatalf("peer %d received a repeated DNS query type %d for %s", i, qtype, domains[i])
			}
			seen[qtype] = true
		}
	}
	if got := classifierDNS.names(); len(got) != 0 {
		t.Fatalf("ordinary domain routes used classification DNS: %v", got)
	}
	previous := len(queries[1].names())
	connect(literalAddress, wantReplies[1])
	if len(classifierDNS.names()) != 0 || len(queries[1].names()) != previous {
		t.Fatal("literal IP connection triggered a DNS query")
	}
	// The classification resolver returns an IP that selects the second route
	// but cannot receive traffic from that peer. Both TCP and UDP need the
	// address returned through the selected Line after classification.
	connect("classified-tcp.example.test", wantReplies[1])
	udpName := "classified-udp.example.test"
	destination := M.Socksaddr{Fqdn: udpName, Port: 8080}
	flow := newMemoryFlowPacketConn()
	defer flow.Close()
	flow.incoming <- memoryFlowDatagram{payload: []byte("classified UDP"), destination: destination}
	go runtime.box.Router().RoutePacketConnectionEx(context.Background(), flow, adapter.InboundContext{
		Inbound: "macos-transparent-flow", InboundType: "transparent",
		Source: M.ParseSocksaddr("127.0.0.1:40000"), Destination: destination,
	}, nil)
	select {
	case reply := <-flow.outgoing:
		if string(reply.payload) != "classified UDP" || reply.destination != destination {
			t.Fatalf("unexpected classified UDP reply: %q from %s", reply.payload, reply.destination)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("classified UDP did not reach the selected peer")
	}
	// A successful IP classification cannot salvage a failed Line lookup.
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	conn, err := dialer.(proxy.ContextDialer).DialContext(ctx, "tcp", "reject.example.test:8080")
	if err == nil {
		_ = conn.SetDeadline(time.Now().Add(time.Second))
		var b [1]byte
		n, closeErr := conn.Read(b[:])
		_ = conn.Close()
		if n != 0 || closeErr != io.EOF {
			t.Fatalf("failed Line DNS did not close the accepted SOCKS flow: %d bytes, %v", n, closeErr)
		}
	}
	if ctx.Err() != nil {
		t.Fatal("failed Line DNS did not close the flow before the deadline")
	}
	failedPacket := newMemoryFlowPacketConn()
	defer failedPacket.Close()
	closed := make(chan error, 1)
	failedDestination := M.ParseSocksaddr("reject.example.test:8080")
	failedPacket.incoming <- memoryFlowDatagram{payload: []byte("classified UDP failure"), destination: failedDestination}
	// A transparent association keeps serving other destinations after one
	// target fails. A single SOCKS UDP flow exposes the target's close result.
	go runtime.box.Router().RoutePacketConnectionEx(context.Background(), failedPacket, adapter.InboundContext{
		Inbound: "transparent-in", InboundType: C.TypeSOCKS,
		Source: M.ParseSocksaddr("127.0.0.1:40001"), Destination: failedDestination,
	}, func(err error) { closed <- err })
	select {
	case err := <-closed:
		if err == nil {
			t.Fatal("failed Line DNS closed classified UDP without reporting the error")
		}
	case <-time.After(time.Second):
		t.Fatal("failed Line DNS did not close classified UDP")
	}
	for _, domain := range []string{"classified-tcp.example.test", udpName, "reject.example.test"} {
		name := mDNS.Fqdn(domain)
		if !slices.Contains(classifierDNS.names(), name) || !slices.Contains(queries[1].names(), name) ||
			slices.Contains(queries[0].names(), name) {
			t.Fatalf("%s did not use Underlay classification followed by the selected peer's resolver", domain)
		}
	}
	if got := defaultDNS.names(); len(got) != 0 {
		t.Fatalf("default or Underlay resolver received queries: %v", got)
	}
}

func hasWireGuardSessionLineResolver(document config.SingBoxConfig, tag string) bool {
	for _, raw := range document.DNS["servers"].([]any) {
		server := raw.(map[string]any)
		if server["type"] == config.WireGuardDNSTransportType &&
			server["tag"] == config.TransparentWireGuardDNSTag(tag) && server["detour"] == tag {
			return true
		}
	}
	return false
}

func wireGuardSessionPeerRules(dnsPort, tcpPort, udpPort uint16) []option.Rule {
	redirect := func(network string, tunnelPort, localPort uint16) option.Rule {
		return option.Rule{Type: C.RuleTypeDefault, DefaultOptions: option.DefaultRule{
			RawDefaultRule: option.RawDefaultRule{Network: []string{network}, Port: []uint16{tunnelPort}, IPCIDR: []string{"127.0.0.1/32"}},
			RuleAction: option.RuleAction{Action: C.RuleActionTypeRoute, RouteOptions: option.RouteActionOptions{
				Outbound:                     "direct",
				RawRouteOptionsActionOptions: option.RawRouteOptionsActionOptions{OverridePort: localPort},
			}},
		}}
	}
	return []option.Rule{
		redirect("udp", 53, dnsPort),
		redirect("tcp", 8080, tcpPort),
		redirect("udp", 8080, udpPort),
		{Type: C.RuleTypeDefault, DefaultOptions: option.DefaultRule{
			RawDefaultRule: option.RawDefaultRule{Inbound: []string{"peer"}},
			RuleAction: option.RuleAction{
				Action: C.RuleActionTypeReject, RejectOptions: option.RejectActionOptions{Method: C.RuleActionRejectMethodDrop},
			},
		}},
	}
}

type wireGuardSessionDNSProbe struct {
	port    uint16
	mu      sync.Mutex
	queries []string
	qtypes  []uint16
}

func (p *wireGuardSessionDNSProbe) types() []uint16 {
	p.mu.Lock()
	defer p.mu.Unlock()
	return append([]uint16(nil), p.qtypes...)
}

func (p *wireGuardSessionDNSProbe) names() []string {
	p.mu.Lock()
	defer p.mu.Unlock()
	return append([]string(nil), p.queries...)
}

func newWireGuardSessionDNSProbe(t *testing.T, address netip.Addr, rejectName string) *wireGuardSessionDNSProbe {
	t.Helper()
	socket, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	probe := &wireGuardSessionDNSProbe{port: uint16(socket.LocalAddr().(*net.UDPAddr).Port)}
	server := &mDNS.Server{PacketConn: socket, Handler: mDNS.HandlerFunc(func(w mDNS.ResponseWriter, query *mDNS.Msg) {
		question := query.Question[0]
		probe.mu.Lock()
		probe.queries = append(probe.queries, question.Name)
		probe.qtypes = append(probe.qtypes, question.Qtype)
		probe.mu.Unlock()
		response := new(mDNS.Msg).SetReply(query)
		if question.Name == rejectName {
			response.Rcode = mDNS.RcodeNameError
			_ = w.WriteMsg(response)
			return
		}
		if question.Qtype == mDNS.TypeA {
			response.Answer = []mDNS.RR{&mDNS.A{
				Hdr: mDNS.RR_Header{Name: question.Name, Rrtype: mDNS.TypeA, Class: mDNS.ClassINET, Ttl: 10},
				A:   net.IP(address.AsSlice()),
			}}
		}
		_ = w.WriteMsg(response)
	})}
	go func() { _ = server.ActivateAndServe() }()
	t.Cleanup(func() { _ = socket.Close(); _ = server.Shutdown() })
	return probe
}

func wireGuardSessionUDPResponder(t *testing.T) uint16 {
	t.Helper()
	socket, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = socket.Close() })
	go func() {
		payload := make([]byte, 512)
		n, address, err := socket.ReadFrom(payload)
		if err == nil {
			_, _ = socket.WriteTo(payload[:n], address)
		}
	}()
	return uint16(socket.LocalAddr().(*net.UDPAddr).Port)
}

func wireGuardSessionTCPResponder(t *testing.T, reply string) uint16 {
	t.Helper()
	socket, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = socket.Close() })
	go func() {
		for {
			conn, err := socket.Accept()
			if err != nil {
				return
			}
			_ = conn.SetDeadline(time.Now().Add(5 * time.Second))
			_, _ = io.WriteString(conn, reply)
			_ = conn.Close()
		}
	}()
	return uint16(socket.Addr().(*net.TCPAddr).Port)
}
