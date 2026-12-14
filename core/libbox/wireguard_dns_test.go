package libbox

import (
	"context"
	"encoding/json"
	"fmt"
	"net"
	"net/netip"
	"reflect"
	"testing"
	"time"

	mDNS "github.com/miekg/dns"
	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/adapter/outbound"
	C "github.com/sagernet/sing-box/constant"
	"github.com/sagernet/sing-box/log"
	M "github.com/sagernet/sing/common/metadata"
	"github.com/sagernet/sing/service"
)

type wireGuardDNSFixtureManager struct {
	adapter.OutboundManager
	line adapter.Outbound
}

func (m wireGuardDNSFixtureManager) Outbound(tag string) (adapter.Outbound, bool) {
	if tag == "wg-fixture" {
		return m.line, true
	}
	return nil, false
}

type wireGuardDNSFixtureOutbound struct {
	outbound.Adapter
	calls []string
	codes map[string]int
}

func (o *wireGuardDNSFixtureOutbound) DialContext(ctx context.Context, network string, address M.Socksaddr) (net.Conn, error) {
	ip := address.Addr.String()
	o.calls = append(o.calls, ip)
	code, ok := o.codes[ip]
	if !ok || network != "udp" || address.Port != 53 {
		return nil, fmt.Errorf("unexpected WireGuard DNS destination")
	}
	client, server := net.Pipe()
	go func() {
		defer server.Close()
		var packet [2048]byte
		n, err := server.Read(packet[:])
		if err != nil {
			return
		}
		if code < 0 {
			_, _ = server.Read(packet[:]) // The first resolver can stay silent.
			return
		}
		var request, response mDNS.Msg
		if request.Unpack(packet[:n]) != nil {
			return
		}
		response.SetRcode(&request, code)
		message, err := response.Pack()
		if err == nil {
			_, _ = server.Write(message)
		}
		_, _ = server.Read(packet[:])
	}()
	return client, nil
}

func (o *wireGuardDNSFixtureOutbound) ListenPacket(context.Context, M.Socksaddr) (net.PacketConn, error) {
	return nil, fmt.Errorf("unexpected unconnected WireGuard DNS packet socket")
}

func TestWireGuardDNSUsesOrderedResolversOnExactLine(t *testing.T) {
	const first, second = "192.0.2.53", "198.51.100.53"
	for _, tc := range []struct {
		name       string
		codes      map[string]int
		want       []string
		resultCode int
	}{
		{"timeout", map[string]int{first: -1, second: mDNS.RcodeSuccess}, []string{first, second}, mDNS.RcodeSuccess},
		{"server failure", map[string]int{first: mDNS.RcodeServerFailure, second: mDNS.RcodeSuccess}, []string{first, second}, mDNS.RcodeSuccess},
		{"both fail", map[string]int{first: mDNS.RcodeServerFailure, second: mDNS.RcodeRefused}, []string{first, second}, -1},
		{"valid negative answer", map[string]int{first: mDNS.RcodeNameError}, []string{first}, mDNS.RcodeNameError},
	} {
		t.Run(tc.name, func(t *testing.T) {
			fixture := &wireGuardDNSFixtureOutbound{
				Adapter: outbound.NewAdapter("wireguard", "wg-fixture", []string{"tcp", "udp"}, nil),
				codes:   tc.codes,
			}
			ctx := service.ContextWith[adapter.OutboundManager](context.Background(), wireGuardDNSFixtureManager{line: fixture})
			registry := dnsTransportRegistry()
			options, ok := registry.CreateOptions("xdial-wireguard-dns")
			if !ok {
				t.Fatal("app did not register a WireGuard DNS transport")
			}
			if err := json.Unmarshal([]byte(`{"detour":"wg-fixture","servers":["192.0.2.53","198.51.100.53"]}`), options); err != nil {
				t.Fatal(err)
			}
			transport, err := registry.CreateDNSTransport(ctx, log.NewNOPFactory().NewLogger("wireguard-dns-fixture"), "proxy-dns-wg-fixture", "xdial-wireguard-dns", options)
			if err != nil {
				t.Fatal(err)
			}
			defer transport.Close()
			if err := transport.Start(adapter.StartStateStart); err != nil {
				t.Fatal(err)
			}
			ctx, cancel := context.WithTimeout(ctx, 500*time.Millisecond)
			defer cancel()
			request := new(mDNS.Msg).SetQuestion("example.test.", mDNS.TypeA)
			response, err := transport.Exchange(ctx, request)
			if tc.resultCode < 0 {
				if response != nil || err == nil {
					t.Fatal("exhausted same-line resolvers did not fail")
				}
			} else if err != nil || response == nil || response.Rcode != tc.resultCode {
				t.Fatalf("unexpected DNS answer or failure: %v", err)
			}
			if !reflect.DeepEqual(fixture.calls, tc.want) {
				t.Errorf("resolver attempt order = %v, want %v", fixture.calls, tc.want)
			}
		})
	}
}

type wireGuardFlowDNSRouter struct {
	adapter.DNSRouter
	calls   int
	options adapter.DNSQueryOptions
	err     error
}

func (r *wireGuardFlowDNSRouter) Lookup(_ context.Context, _ string, options adapter.DNSQueryOptions) ([]netip.Addr, error) {
	r.calls++
	r.options = options
	return []netip.Addr{netip.MustParseAddr("203.0.113.99")}, r.err
}

type wireGuardFlowDNSTransports struct {
	adapter.DNSTransportManager
	resolver *wireGuardDNS
}

func (m wireGuardFlowDNSTransports) Transport(tag string) (adapter.DNSTransport, bool) {
	if tag != "proxy-dns-wg-fixture" {
		return nil, false
	}
	return m.resolver, true
}

func TestWireGuardDNSSelectedDomainDiscardsUnderlayClassification(t *testing.T) {
	resolver := &wireGuardDNS{detour: "wg-fixture", strategy: C.DomainStrategyIPv4Only}
	transports := wireGuardFlowDNSTransports{resolver: resolver}
	router := &wireGuardFlowDNSRouter{}
	original := netip.MustParseAddr("192.0.2.4")
	flow := adapter.InboundContext{Destination: M.ParseSocksaddr("target.example.test:443"), DestinationAddresses: []netip.Addr{original}}
	if err := resolveSelectedWireGuardDomain(context.Background(), router, transports, "wg-fixture", &flow); err != nil {
		t.Fatal(err)
	}
	if router.options.Transport != resolver || router.options.Strategy != C.DomainStrategyIPv4Only ||
		len(flow.DestinationAddresses) != 1 || flow.DestinationAddresses[0] == original {
		t.Fatal("egress reused classification addresses or did not use the Line's explicit resolver")
	}
	flow.DestinationAddresses = []netip.Addr{original}
	router.err = fmt.Errorf("same-line lookup failed")
	if err := resolveSelectedWireGuardDomain(context.Background(), router, transports, "wg-fixture", &flow); err == nil ||
		len(flow.DestinationAddresses) != 0 || router.calls != 2 {
		t.Fatal("failed post-selection lookup retained stale Underlay addresses or retried through another resolver")
	}
	flow.Destination = M.SocksaddrFrom(original, 443)
	flow.DestinationAddresses = []netip.Addr{netip.MustParseAddr("198.51.100.5")}
	if err := resolveSelectedWireGuardDomain(context.Background(), router, transports, "wg-fixture", &flow); err != nil ||
		router.calls != 2 || flow.Destination.Addr != original || len(flow.DestinationAddresses) != 0 {
		t.Fatal("literal IP destination unexpectedly required resolution")
	}
}
