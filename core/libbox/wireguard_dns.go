package libbox

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"time"

	"github.com/kafeifei/xdial/core/config"
	mDNS "github.com/miekg/dns"
	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/common/dialer"
	C "github.com/sagernet/sing-box/constant"
	"github.com/sagernet/sing-box/dns"
	"github.com/sagernet/sing-box/dns/transport"
	"github.com/sagernet/sing-box/log"
	"github.com/sagernet/sing-box/option"
	M "github.com/sagernet/sing/common/metadata"
	"github.com/sagernet/sing/service"
)

const wireGuardDNSTryNextAfter = 1500 * time.Millisecond

type wireGuardDNSOptions struct {
	Detour   string                `json:"detour"`
	Servers  []string              `json:"servers"`
	Strategy option.DomainStrategy `json:"strategy,omitempty"`
}

type wireGuardDNS struct {
	dns.TransportAdapter
	outbounds adapter.OutboundManager
	detour    string
	strategy  C.DomainStrategy
	servers   []*transport.UDPTransport
}

func registerWireGuardDNS(registry *dns.TransportRegistry) {
	dns.RegisterTransport(registry, config.WireGuardDNSTransportType, newWireGuardDNS)
}

func newWireGuardDNS(ctx context.Context, logger log.ContextLogger, tag string, options wireGuardDNSOptions) (adapter.DNSTransport, error) {
	outbounds := service.FromContext[adapter.OutboundManager](ctx)
	if outbounds == nil || options.Detour == "" ||
		tag != config.TransparentWireGuardDNSTag(options.Detour) || len(options.Servers) == 0 {
		return nil, fmt.Errorf("WireGuard DNS requires its Line detour and at least one resolver")
	}
	t := &wireGuardDNS{
		TransportAdapter: dns.NewTransportAdapter(config.WireGuardDNSTransportType, tag, nil),
		outbounds:        outbounds,
		detour:           options.Detour,
		strategy:         C.DomainStrategy(options.Strategy),
	}
	d := dialer.NewDetour(outbounds, options.Detour, false)
	for i, raw := range options.Servers {
		ip, err := netip.ParseAddr(raw)
		if err != nil || ip.IsUnspecified() || ip.IsMulticast() || ip.Zone() != "" || ip.Is4In6() {
			return nil, fmt.Errorf("invalid WireGuard DNS server at index %d", i+1)
		}
		t.servers = append(t.servers, transport.NewUDPRaw(logger,
			dns.NewTransportAdapter(C.DNSTypeUDP, tag, nil), d, M.SocksaddrFrom(ip, 53)))
	}
	return t, nil
}

func (t *wireGuardDNS) Start(stage adapter.StartStage) error {
	if stage != adapter.StartStateStart {
		return nil
	}
	line, found := t.outbounds.Outbound(t.detour)
	if !found || line.Type() != C.TypeWireGuard {
		return fmt.Errorf("WireGuard DNS detour is not a WireGuard Line")
	}
	for _, server := range t.servers {
		if err := server.Start(stage); err != nil {
			return err
		}
	}
	return nil
}

func (t *wireGuardDNS) Close() error {
	var err error
	for _, server := range t.servers {
		err = errors.Join(err, server.Close())
	}
	return err
}

func (t *wireGuardDNS) Reset() {
	for _, server := range t.servers {
		server.Reset()
	}
}

func (t *wireGuardDNS) Exchange(ctx context.Context, message *mDNS.Msg) (*mDNS.Msg, error) {
	// Spend at most a share of the remaining deadline on each non-final
	// resolver, including silent UDP drops. NXDOMAIN and NOERROR are real
	// answers. Other failures may be retried only through this same Line.
	ctx, cancel := context.WithTimeout(ctx, C.DNSTimeout)
	defer cancel()
	deadline, _ := ctx.Deadline()
	for i, server := range t.servers {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		attempt := ctx
		stop := func() {}
		if remaining := len(t.servers) - i; remaining > 1 {
			budget := min(wireGuardDNSTryNextAfter, time.Until(deadline)/time.Duration(remaining))
			attempt, stop = context.WithTimeout(ctx, budget)
		}
		response, err := server.Exchange(attempt, message)
		stop()
		if err == nil && response != nil &&
			(response.Rcode == mDNS.RcodeSuccess || response.Rcode == mDNS.RcodeNameError) {
			return response, nil
		}
	}
	return nil, fmt.Errorf("all WireGuard Line DNS resolvers failed")
}

func (t *wireGuardDNS) ExchangeAsync(ctx context.Context, message *mDNS.Msg, callback func(*mDNS.Msg, error)) {
	go func() {
		callback(t.Exchange(ctx, message))
	}()
}

// resolveSelectedWireGuardDomain replaces any pre-route classification
// addresses once the router has committed to this outbound. Literal IP flows
// retain their destination and never require DNS.
func resolveSelectedWireGuardDomain(ctx context.Context, router adapter.DNSRouter, manager adapter.DNSTransportManager, outboundTag string, metadata *adapter.InboundContext) error {
	metadata.DestinationAddresses = nil
	if !metadata.Destination.IsDomain() {
		return nil
	}
	if router == nil || manager == nil {
		return fmt.Errorf("WireGuard Line DNS is unavailable")
	}
	transport, found := manager.Transport(config.TransparentWireGuardDNSTag(outboundTag))
	resolver, owned := transport.(*wireGuardDNS)
	if !found || !owned || resolver.detour != outboundTag {
		return fmt.Errorf("WireGuard Line DNS is unavailable")
	}
	addresses, err := router.Lookup(adapter.OverrideContext(ctx), metadata.Destination.Fqdn, adapter.DNSQueryOptions{
		Transport: resolver,
		Strategy:  resolver.strategy,
	})
	if err != nil || len(addresses) == 0 {
		if cancelled := ctx.Err(); cancelled != nil {
			return cancelled
		}
		return fmt.Errorf("WireGuard Line DNS lookup failed")
	}
	metadata.DestinationAddresses = addresses
	return nil
}
