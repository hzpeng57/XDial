package libbox

import (
	"context"
	"crypto/ecdh"
	"encoding/base64"
	stdjson "encoding/json"
	"fmt"
	"net"
	"net/netip"
	"sync"

	"github.com/kafeifei/xdial/core/config"
	box "github.com/sagernet/sing-box"
	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/adapter/outbound"
	C "github.com/sagernet/sing-box/constant"
	"github.com/sagernet/sing-box/log"
	"github.com/sagernet/sing-box/option"
	"github.com/sagernet/sing/common/bufio"
	"github.com/sagernet/sing/common/json"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
	"github.com/sagernet/sing/service"
)

const typeWireGuardRuntime = "xdial-wireguard-runtime"
const lineRuntimeCapabilityWireGuard lineRuntimeCapabilityKind = C.TypeWireGuard

// Each consumer keeps its own tag and DNS router. The tunnel and underlay
// socket belong to the capability and survive retirement of the first Box.
type wireGuardRuntimeOutbounds map[string]*wireGuardRuntime

// Hostname flows resolve on the final selected WireGuard Line. Keep the
// existing route-level address correction for intercepted IP flows, and
// leave classifiers which use Underlay DNS in their original positions.
func deferWireGuardDomainResolution(options *option.Options, borrowed wireGuardRuntimeOutbounds) {
	if len(borrowed) == 0 || options.Route == nil {
		return
	}
	resolvers := make(map[string]bool, len(borrowed))
	for tag := range borrowed {
		resolvers[config.TransparentWireGuardDNSTag(tag)] = true
	}
	for i, rule := range options.Route.Rules {
		var action option.RuleAction
		switch rule.Type {
		case C.RuleTypeDefault:
			action, rule.DefaultOptions.RuleAction = rule.DefaultOptions.RuleAction, option.RuleAction{}
		case C.RuleTypeLogical:
			action, rule.LogicalOptions.RuleAction = rule.LogicalOptions.RuleAction, option.RuleAction{}
		default:
			continue
		}
		if action.Action != C.RuleActionTypeResolve || !resolvers[action.ResolveOptions.Server] {
			continue
		}
		ipOnly := option.Rule{Type: C.RuleTypeLogical, LogicalOptions: option.LogicalRule{
			RawLogicalRule: option.RawLogicalRule{Mode: C.LogicalTypeOr, Rules: []option.Rule{
				{Type: C.RuleTypeDefault, DefaultOptions: option.DefaultRule{RawDefaultRule: option.RawDefaultRule{IPVersion: 4}}},
				{Type: C.RuleTypeDefault, DefaultOptions: option.DefaultRule{RawDefaultRule: option.RawDefaultRule{IPVersion: 6}}},
			}},
		}}
		if !rule.IsValid() {
			ipOnly.LogicalOptions.RuleAction = action
			options.Route.Rules[i] = ipOnly
			continue
		}
		options.Route.Rules[i] = option.Rule{Type: C.RuleTypeLogical, LogicalOptions: option.LogicalRule{
			RawLogicalRule: option.RawLogicalRule{Mode: C.LogicalTypeAnd, Rules: []option.Rule{ipOnly, rule}},
			RuleAction:     action,
		}}
	}
}

type wireGuardRuntimeOutbound struct {
	outbound.Adapter
	endpoint   adapter.Endpoint
	dns        adapter.DNSRouter
	transports adapter.DNSTransportManager
	connection adapter.ConnectionManager
}

func registerWireGuardRuntimeOutbound(registry *outbound.Registry) {
	outbound.Register[option.StubOptions](registry, typeWireGuardRuntime,
		func(ctx context.Context, _ adapter.Router, _ log.ContextLogger, tag string, _ option.StubOptions) (adapter.Outbound, error) {
			runtime := service.FromContext[wireGuardRuntimeOutbounds](ctx)[tag]
			if runtime == nil {
				return nil, fmt.Errorf("WireGuard runtime outbound is unavailable")
			}
			return &wireGuardRuntimeOutbound{
				Adapter:    outbound.NewAdapter(C.TypeWireGuard, tag, []string{N.NetworkTCP, N.NetworkUDP}, nil),
				endpoint:   runtime.endpoint,
				dns:        service.FromContext[adapter.DNSRouter](ctx),
				transports: service.FromContext[adapter.DNSTransportManager](ctx),
				connection: service.FromContext[adapter.ConnectionManager](ctx),
			}, nil
		})
}

func (o *wireGuardRuntimeOutbound) DialContext(ctx context.Context, network string, destination M.Socksaddr) (net.Conn, error) {
	if !destination.IsDomain() {
		return o.endpoint.DialContext(ctx, network, destination)
	}
	addresses, err := o.resolve(ctx, destination)
	if err != nil {
		return nil, err
	}
	return N.DialSerial(ctx, o.endpoint, network, destination, addresses)
}

func (o *wireGuardRuntimeOutbound) ListenPacket(ctx context.Context, destination M.Socksaddr) (net.PacketConn, error) {
	conn, address, err := o.ListenPacketWithDestination(ctx, destination)
	if err != nil {
		return nil, err
	}
	if address.IsValid() && destination != M.SocksaddrFrom(address, destination.Port) {
		return bufio.NewNATPacketConn(bufio.NewPacketConn(conn), M.SocksaddrFrom(address, destination.Port), destination), nil
	}
	return conn, nil
}

func (o *wireGuardRuntimeOutbound) ListenPacketWithDestination(ctx context.Context, destination M.Socksaddr) (net.PacketConn, netip.Addr, error) {
	if !destination.IsDomain() {
		conn, err := o.endpoint.ListenPacket(ctx, destination)
		return conn, destination.Addr, err
	}
	addresses, err := o.resolve(ctx, destination)
	if err != nil {
		return nil, netip.Addr{}, err
	}
	return N.ListenSerial(ctx, o.endpoint, destination, addresses)
}

func (o *wireGuardRuntimeOutbound) resolve(ctx context.Context, destination M.Socksaddr) ([]netip.Addr, error) {
	metadata := adapter.InboundContext{Destination: destination}
	err := resolveSelectedWireGuardDomain(ctx, o.dns, o.transports, o.Tag(), &metadata)
	return metadata.DestinationAddresses, err
}

func (o *wireGuardRuntimeOutbound) NewConnection(ctx context.Context, conn net.Conn, metadata adapter.InboundContext, onClose N.CloseHandlerFunc) {
	if err := resolveSelectedWireGuardDomain(ctx, o.dns, o.transports, o.Tag(), &metadata); err != nil {
		N.CloseOnHandshakeFailure(conn, onClose, err)
		return
	}
	o.connection.NewConnection(ctx, o, conn, metadata, onClose)
}

func (o *wireGuardRuntimeOutbound) NewPacketConnection(ctx context.Context, conn N.PacketConn, metadata adapter.InboundContext, onClose N.CloseHandlerFunc) {
	if err := resolveSelectedWireGuardDomain(ctx, o.dns, o.transports, o.Tag(), &metadata); err != nil {
		N.CloseOnHandshakeFailure(conn, onClose, err)
		return
	}
	o.connection.NewPacketConnection(ctx, o, conn, metadata, onClose)
}

func (o *wireGuardRuntimeOutbound) PreferredDomain(_ *adapter.InboundContext, _ string) bool {
	return false
}

func (o *wireGuardRuntimeOutbound) PreferredAddress(metadata *adapter.InboundContext, address netip.Addr) bool {
	preferred, ok := o.endpoint.(adapter.OutboundWithPreferredRoutes)
	return ok && preferred.PreferredAddress(metadata, address)
}

type wireGuardRuntime struct {
	instance  *box.Box
	endpoint  adapter.Endpoint
	platform  *xdPlatformInterface
	cancel    context.CancelFunc
	conflicts []string

	mu      sync.Mutex
	stopped bool
}

func (r *wireGuardRuntime) kind() lineRuntimeCapabilityKind { return lineRuntimeCapabilityWireGuard }

func (r *wireGuardRuntime) stop() {
	r.mu.Lock()
	defer r.mu.Unlock()
	if !r.stopped {
		r.stopped = true
		r.cancel()
		_ = r.instance.Close()
		releaseWireGuardPeers(r.conflicts)
	}
}

func (r *wireGuardRuntime) observeUnderlay(platform *xdPlatformInterface, epoch string) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.stopped {
		return
	}
	r.platform.observeLineNetwork(platform, epoch)
}

// This guard outlives pool reservation removal and stays held through device
// Close. Independent Libbox instances also share the same WireGuard peer slots.
var wireGuardPeerLeases = struct {
	sync.Mutex
	active map[string]bool
}{active: make(map[string]bool)}

func reserveWireGuardPeers(keys []string) error {
	wireGuardPeerLeases.Lock()
	defer wireGuardPeerLeases.Unlock()
	for _, key := range keys {
		if wireGuardPeerLeases.active[key] {
			return fmt.Errorf("WireGuard peer already has an active runtime: %w", errLineRuntimeExclusive)
		}
	}
	for _, key := range keys {
		wireGuardPeerLeases.active[key] = true
	}
	return nil
}

func releaseWireGuardPeers(keys []string) {
	wireGuardPeerLeases.Lock()
	defer wireGuardPeerLeases.Unlock()
	for _, key := range keys {
		delete(wireGuardPeerLeases.active, key)
	}
}

func wireGuardRuntimeKeys(options *option.WireGuardEndpointOptions) (string, []string, error) {
	private, err := base64.StdEncoding.DecodeString(options.PrivateKey)
	if err != nil || len(private) != 32 || [32]byte(private) == [32]byte{} {
		return "", nil, fmt.Errorf("invalid WireGuard private key")
	}
	// WireGuard clamps the scalar before use. Equivalent scalar encodings
	// must agree both on device reuse and on the peer's actual client identity.
	private[0] &= 248
	private[31] = (private[31] & 127) | 64
	key, err := ecdh.X25519().NewPrivateKey(private)
	if err != nil {
		return "", nil, fmt.Errorf("invalid WireGuard private key")
	}
	options.PrivateKey = base64.StdEncoding.EncodeToString(private)
	if options.MTU == 0 {
		options.MTU = 1408 // sing-box's default for a WireGuard endpoint
	}
	conflicts := make([]string, 0, len(options.Peers))
	for i := range options.Peers {
		peer := &options.Peers[i]
		public, err := base64.StdEncoding.DecodeString(peer.PublicKey)
		if err != nil || len(public) != 32 {
			return "", nil, fmt.Errorf("invalid WireGuard peer[%d] public key", i)
		}
		peer.PublicKey = base64.StdEncoding.EncodeToString(public)
		if peer.Address != "" {
			address, err := netip.ParseAddr(peer.Address)
			if err != nil {
				return "", nil, fmt.Errorf("WireGuard peer[%d] needs a numeric Underlay address", i)
			}
			peer.Address = address.Unmap().String()
		}
		conflict, err := opaqueLineRuntimeIdentity(struct {
			Kind         string
			Client, Peer []byte
		}{"wireguard-peer", key.PublicKey().Bytes(), public})
		if err != nil {
			return "", nil, err
		}
		conflicts = append(conflicts, conflict)
	}
	identity, err := opaqueLineRuntimeIdentity(struct {
		Kind    string
		Options *option.WireGuardEndpointOptions
	}{"wireguard-device", options})
	return identity, conflicts, err
}

// prepareWireGuardRuntimes extracts standard endpoint options before opening
// the consumer Box. Only the exact endpoint tags are rewritten. All routing
// rules, DNS detours and selectors keep referencing the same tags.
func (l *Libbox) prepareWireGuardRuntimes(
	ctx context.Context, configJSON string, generation uint64, platform *xdPlatformInterface, network *lineNetworkGeneration,
) (string, wireGuardRuntimeOutbounds, error) {
	var document map[string]stdjson.RawMessage
	if err := stdjson.Unmarshal([]byte(configJSON), &document); err != nil {
		return "", nil, fmt.Errorf("invalid sing-box configuration")
	}
	var endpoints, outbounds []stdjson.RawMessage
	if raw := document["endpoints"]; len(raw) > 0 {
		if err := stdjson.Unmarshal(raw, &endpoints); err != nil {
			return "", nil, fmt.Errorf("invalid sing-box endpoints")
		}
	}
	remaining := make([]stdjson.RawMessage, 0, len(endpoints))
	wireGuardEndpoints := make([]stdjson.RawMessage, 0, len(endpoints))
	tags := make(map[string]int)
	for _, raw := range endpoints {
		var header tailscaleRuntimeConfigEndpoint
		if err := stdjson.Unmarshal(raw, &header); err != nil {
			return "", nil, fmt.Errorf("invalid sing-box endpoint")
		}
		tags[header.Tag]++
		if header.Type == C.TypeWireGuard {
			wireGuardEndpoints = append(wireGuardEndpoints, raw)
		} else {
			remaining = append(remaining, raw)
		}
	}
	expected := make(map[string]bool)
	if network != nil {
		for _, requirement := range network.requirements {
			if requirement.kind == C.TypeWireGuard {
				if expected[requirement.tags[0]] {
					return "", nil, fmt.Errorf("WireGuard Line tag is duplicated")
				}
				expected[requirement.tags[0]] = true
			}
		}
	}
	if len(expected) != len(wireGuardEndpoints) {
		return "", nil, fmt.Errorf("WireGuard endpoints must match the network session's Lines")
	}
	if len(wireGuardEndpoints) == 0 {
		return configJSON, nil, nil
	}
	if raw := document["outbounds"]; len(raw) > 0 {
		if err := stdjson.Unmarshal(raw, &outbounds); err != nil {
			return "", nil, fmt.Errorf("invalid sing-box outbounds")
		}
		for _, raw := range outbounds {
			var header tailscaleRuntimeConfigOutbound
			if err := stdjson.Unmarshal(raw, &header); err != nil {
				return "", nil, fmt.Errorf("invalid sing-box outbound")
			}
			tags[header.Tag]++
		}
	}
	ctx = boxContext(ctx)
	borrowed := make(wireGuardRuntimeOutbounds, len(wireGuardEndpoints))
	for i, raw := range wireGuardEndpoints {
		if err := ctx.Err(); err != nil {
			return "", nil, err
		}
		endpoint, err := json.UnmarshalExtendedContext[option.Endpoint](ctx, raw)
		if err != nil {
			return "", nil, fmt.Errorf("invalid WireGuard endpoint[%d] options", i)
		}
		tag := endpoint.Tag
		if tag == "" || tags[tag] != 1 || !expected[tag] {
			return "", nil, fmt.Errorf("WireGuard endpoint[%d] does not have a unique Line tag", i)
		}
		options := endpoint.Options.(*option.WireGuardEndpointOptions)
		if options.System || options.Detour != "" {
			return "", nil, fmt.Errorf("WireGuard endpoint[%d] requires userspace and a direct Underlay dialer", i)
		}
		identity, conflicts, err := wireGuardRuntimeKeys(options)
		if err != nil {
			return "", nil, err
		}
		capability, _, err := l.lineRuntimes.acquireCandidate(generation, identity, lineRuntimeCapabilityWireGuard, false,
			func() (lineRuntimeCapability, error) {
				return createWireGuardRuntime(ctx, options, platform, network.epoch, conflicts)
			})
		if err != nil {
			return "", nil, err
		}
		borrowed[tag] = capability.(*wireGuardRuntime)
		encoded, _ := stdjson.Marshal(map[string]string{"type": typeWireGuardRuntime, "tag": tag})
		outbounds = append(outbounds, encoded)
	}
	document["endpoints"], _ = stdjson.Marshal(remaining)
	document["outbounds"], _ = stdjson.Marshal(outbounds)
	consumer, err := stdjson.Marshal(document)
	return string(consumer), borrowed, err
}

func (p *lineRuntimePool) observeWireGuardUnderlay(platform *xdPlatformInterface, epoch string) {
	p.mu.Lock()
	runtimes := make([]*wireGuardRuntime, 0, len(p.entries))
	for _, entry := range p.entries {
		if runtime, ok := entry.capability.(*wireGuardRuntime); ok {
			runtimes = append(runtimes, runtime)
		}
	}
	p.mu.Unlock()
	for _, runtime := range runtimes {
		runtime.observeUnderlay(platform, epoch)
	}
}
