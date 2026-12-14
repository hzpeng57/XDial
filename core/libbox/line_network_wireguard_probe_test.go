//go:build !windows

package libbox

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"math/big"
	"net"
	"testing"
	"testing/synctest"
	"time"

	"github.com/kafeifei/xdial/core/config"
	"github.com/sagernet/sing-box/adapter"
	M "github.com/sagernet/sing/common/metadata"
	"github.com/sagernet/sing/service"
)

func TestWireGuardReadinessProbeBlackholedFamily(t *testing.T) {
	for _, tt := range []struct {
		name       string
		available4 bool
		available6 bool
	}{
		{name: "ipv4-only", available4: true},
		{name: "ipv6-only", available6: true},
		{name: "neither-family"},
		{name: "both-families", available4: true, available6: true},
	} {
		t.Run(tt.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				l, g := newWireGuardProbeGeneration(string(config.LineTypeWireGuard))
				ctx, cancel, outbound := newWireGuardProbeFixture(t, tt.available4, tt.available6)
				defer cancel()
				value, err := l.probeNetworkOutbound(ctx, g, "probe", outbound, probeOutboundTLSCapabilities)
				if err != nil {
					t.Errorf("probe returned %v with IPv4=%+v and IPv6=%+v", err, value.IPv4, value.IPv6)
				}
				for family, expected := range map[string]struct {
					capability outboundTLSFamilyCapability
					available  bool
				}{
					"IPv4": {value.IPv4, tt.available4},
					"IPv6": {value.IPv6, tt.available6},
				} {
					got := expected.capability
					if expected.available {
						if !got.Available || got.TLSAuthenticated != 1 {
							t.Errorf("%s lacks an authenticated TLS proof: %+v", family, got)
						}
					} else if got.Available || got.Attempts != 1 || got.FailureCodes[outboundTLSFailureTimeout] != 1 {
						t.Errorf("%s lost the timeout evidence: %+v", family, got)
					}
				}
				err = g.validate(g.epoch)
				if tt.available4 || tt.available6 {
					if err != nil {
						t.Fatalf("authenticated family did not satisfy readiness: %v", err)
					}
					report := g.report().Lines[0]
					if *report.IPv4Available != tt.available4 || *report.IPv6Available != tt.available6 {
						t.Fatalf("readiness reported the wrong address families: %+v", report)
					}
				} else if err == nil || readinessErrorCode(err) != lineReadinessTransient {
					t.Fatalf("two timed-out families did not fail readiness: %v", err)
				}
			})
		})
	}
}

func TestWireGuardReadinessProbeRejectsInvalidatedProof(t *testing.T) {
	for _, tt := range []struct {
		name       string
		invalidate func(context.Context, context.CancelFunc, *Libbox, *lineNetworkGeneration)
		wantCode   string
		wantErr    error
	}{
		{
			name: "caller-cancelled",
			invalidate: func(_ context.Context, cancel context.CancelFunc, _ *Libbox, _ *lineNetworkGeneration) {
				cancel()
			},
			wantCode: lineReadinessCancelled, wantErr: context.Canceled,
		},
		{
			name: "caller-deadline-expired",
			invalidate: func(ctx context.Context, _ context.CancelFunc, _ *Libbox, _ *lineNetworkGeneration) {
				<-ctx.Done()
			},
			wantCode: lineReadinessTransient, wantErr: context.DeadlineExceeded,
		},
		{
			name: "network-superseded",
			invalidate: func(_ context.Context, _ context.CancelFunc, l *Libbox, _ *lineNetworkGeneration) {
				l.mu.Lock()
				l.networkEpoch = "new-network"
				l.mu.Unlock()
			},
			wantCode: lineReadinessSuperseded,
		},
		{
			name: "runtime-revision-changed",
			invalidate: func(_ context.Context, _ context.CancelFunc, _ *Libbox, g *lineNetworkGeneration) {
				g.wireGuard["probe"].platform.observeLineNetwork(&xdPlatformInterface{}, g.epoch)
			},
			wantCode: lineReadinessTransient,
		},
	} {
		t.Run(tt.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				l, g := newWireGuardProbeGeneration(string(config.LineTypeWireGuard))
				ctx, cancel, outbound := newWireGuardProbeFixture(t, true, false)
				defer cancel()
				value, err := l.probeNetworkOutbound(ctx, g, "probe", outbound, func(probeCtx context.Context, outbound adapter.Outbound) outboundTLSCapabilities {
					value := probeOutboundTLSCapabilities(probeCtx, outbound)
					tt.invalidate(ctx, cancel, l, g)
					return value
				})
				if !value.IPv4.Available || value.IPv4.TLSAuthenticated != 1 {
					t.Fatalf("test did not obtain a TLS proof before invalidation: %+v", value.IPv4)
				}
				if err == nil || readinessErrorCode(err) != tt.wantCode || (tt.wantErr != nil && !errors.Is(err, tt.wantErr)) {
					t.Fatalf("invalidated proof returned %v, want %s (%v)", err, tt.wantCode, tt.wantErr)
				}
				if err := g.validate(l.networkEpoch); err == nil {
					t.Fatal("invalidated proof was accepted by readiness")
				}
			})
		})
	}
}

func TestWireGuardReadinessProbeBudgetIsProtocolSpecific(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		l, g := newWireGuardProbeGeneration("trojan")
		ctx, cancel, outbound := newWireGuardProbeFixture(t, true, false)
		defer cancel()
		_, err := l.probeNetworkOutbound(ctx, g, "probe", outbound, probeOutboundTLSCapabilities)
		if !errors.Is(err, context.DeadlineExceeded) {
			t.Fatalf("non-WireGuard readiness accepted an expired deadline: %v", err)
		}
	})
}

func newWireGuardProbeGeneration(kind string) (*Libbox, *lineNetworkGeneration) {
	const epoch = "test-network"
	l := &Libbox{networkEpoch: epoch}
	g := &lineNetworkGeneration{
		libbox: l, epoch: epoch, generation: 1,
		requirements: []lineNetworkRequirement{{id: "probe", kind: kind, tags: []string{"probe"}}},
		proofs:       make(map[string]lineNetworkProof),
		probes:       make(map[string]*lineNetworkProbe),
		wireGuard:    wireGuardRuntimeOutbounds{"probe": {platform: &xdPlatformInterface{}}},
	}
	return l, g
}

func newWireGuardProbeFixture(t *testing.T, available4, available6 bool) (context.Context, context.CancelFunc, adapter.Outbound) {
	t.Helper()
	publicKey, privateKey, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	certificate := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		DNSNames:     []string{"one.one.one.one"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
	}
	der, err := x509.CreateCertificate(rand.Reader, certificate, certificate, publicKey, privateKey)
	if err != nil {
		t.Fatal(err)
	}
	root, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	pool := x509.NewCertPool()
	pool.AddCert(root)
	serverConfig := &tls.Config{
		Certificates: []tls.Certificate{{Certificate: [][]byte{der}, PrivateKey: privateKey}},
	}
	outbound := &outboundTLSProbeTestOutbound{
		dial: func(ctx context.Context, _ string, destination M.Socksaddr) (net.Conn, error) {
			if (destination.Addr.Is4() && !available4) || (destination.Addr.Is6() && !available6) {
				<-ctx.Done()
				return nil, ctx.Err()
			}
			if !destination.IsIP() {
				return nil, errors.New("probe target must be an IP literal")
			}
			client, server := net.Pipe()
			go func() {
				defer server.Close()
				_ = tls.Server(server, serverConfig).HandshakeContext(ctx)
			}()
			return client, nil
		},
	}
	ctx := service.ContextWith[adapter.CertificateStore](
		context.Background(), &outboundTLSProbeTestCertificateStore{pool: pool},
	)
	deadline, cancel := context.WithTimeout(ctx, time.Second)
	return deadline, cancel, outbound
}
