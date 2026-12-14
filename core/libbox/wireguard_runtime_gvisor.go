//go:build with_gvisor

package libbox

import (
	"context"
	"fmt"

	box "github.com/sagernet/sing-box"
	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/adapter/endpoint"
	C "github.com/sagernet/sing-box/constant"
	"github.com/sagernet/sing-box/log"
	"github.com/sagernet/sing-box/option"
	"github.com/sagernet/sing-box/protocol/wireguard"
	"github.com/sagernet/sing/service"
)

type wireGuardCapabilityContext bool

func registerWireGuardEndpoint(registry *endpoint.Registry) {
	endpoint.Register[option.WireGuardEndpointOptions](registry, C.TypeWireGuard,
		func(ctx context.Context, router adapter.Router, logger log.ContextLogger, tag string, options option.WireGuardEndpointOptions) (adapter.Endpoint, error) {
			if !bool(service.FromContext[wireGuardCapabilityContext](ctx)) || options.System {
				return nil, fmt.Errorf("WireGuard requires a userspace Line runtime lease")
			}
			return wireguard.NewEndpoint(ctx, router, logger, tag, options)
		})
}

func createWireGuardRuntime(parent context.Context, options *option.WireGuardEndpointOptions, source *xdPlatformInterface, epoch string, conflicts []string) (_ *wireGuardRuntime, err error) {
	if err = reserveWireGuardPeers(conflicts); err != nil {
		return nil, err
	}
	preparation := newLineRuntimeCapabilityPreparation(parent)
	var instance *box.Box
	defer func() {
		if err != nil {
			preparation.abort()
			if instance != nil {
				_ = instance.Close()
			}
			releaseWireGuardPeers(conflicts)
		}
	}()

	platform := source.lineRuntimeCapability()
	platform.lineEpoch = epoch
	ctx := boxContext(preparation.runtimeCtx)
	ctx = service.ContextWith[wireGuardCapabilityContext](ctx, true)
	ctx = service.ContextWith[adapter.PlatformInterface](ctx, platform)
	const deviceTag = "wireguard"
	instance, err = box.New(box.Options{Context: ctx, Options: option.Options{
		Log:       &option.LogOptions{Disabled: true},
		Endpoints: []option.Endpoint{{Type: C.TypeWireGuard, Tag: deviceTag, Options: options}},
		Route: &option.RouteOptions{
			AutoDetectInterface: platform.UsePlatformAutoDetectInterfaceControl(),
			// Some upstream endpoint callbacks translate packets addressed to the
			// local tunnel IP into localhost connections. A Line is outbound-only.
			Rules: []option.Rule{{
				Type: C.RuleTypeDefault,
				DefaultOptions: option.DefaultRule{
					RawDefaultRule: option.RawDefaultRule{Inbound: []string{deviceTag}},
					RuleAction: option.RuleAction{
						Action:        C.RuleActionTypeReject,
						RejectOptions: option.RejectActionOptions{Method: C.RuleActionRejectMethodDrop},
					},
				},
			}},
		},
	}})
	if err != nil {
		return nil, fmt.Errorf("construct WireGuard capability failed")
	}
	if err = instance.Start(); err != nil {
		// sing-box's IPC setup error can contain the full key configuration.
		if cancelled := preparation.runtimeCtx.Err(); cancelled != nil {
			return nil, cancelled
		}
		return nil, fmt.Errorf("start WireGuard capability failed")
	}
	device, found := instance.Endpoint().Get(deviceTag)
	if !found {
		return nil, fmt.Errorf("WireGuard capability endpoint is unavailable")
	}
	if err = preparation.detach(); err != nil {
		return nil, err
	}
	return &wireGuardRuntime{
		instance: instance, endpoint: device, platform: platform,
		cancel: preparation.cancel, conflicts: conflicts,
	}, nil
}
