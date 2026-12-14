//go:build !with_gvisor

package libbox

import (
	"context"
	"fmt"

	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/adapter/endpoint"
	C "github.com/sagernet/sing-box/constant"
	"github.com/sagernet/sing-box/log"
	"github.com/sagernet/sing-box/option"
)

func registerWireGuardEndpoint(registry *endpoint.Registry) {
	endpoint.Register[option.WireGuardEndpointOptions](registry, C.TypeWireGuard,
		func(context.Context, adapter.Router, log.ContextLogger, string, option.WireGuardEndpointOptions) (adapter.Endpoint, error) {
			return nil, fmt.Errorf("WireGuard is unavailable in this build")
		})
}

func createWireGuardRuntime(context.Context, *option.WireGuardEndpointOptions, *xdPlatformInterface, string, []string) (*wireGuardRuntime, error) {
	return nil, fmt.Errorf("WireGuard is unavailable in this build")
}
