//go:build !windows

package libbox

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"net/netip"
	"reflect"
	"strings"
	"testing"

	"github.com/kafeifei/xdial/core/config"
	"github.com/sagernet/sing-box/option"
	sbjson "github.com/sagernet/sing/common/json"
)

func importedWireGuardSessionProfile(t *testing.T) *config.Profile {
	t.Helper()
	content, _, _ := syntheticWireGuardClash()
	encoded, err := ImportProfile(content, "auto", "wireguard-routes", false)
	if err != nil {
		t.Fatal(err)
	}
	profile, err := config.ParseProfile([]byte(encoded))
	if err != nil {
		t.Fatal(err)
	}
	return profile
}

func wireGuardSessionForTest(t *testing.T, profile *config.Profile, capabilities config.TransparentProxyLineCapabilities) (transparentProxySession, config.SingBoxConfig, error) {
	t.Helper()
	resolver := underlayLocalSubnetsResolver
	underlayLocalSubnetsResolver = func(string) []netip.Prefix { return nil }
	defer func() { underlayLocalSubnetsResolver = resolver }()
	data, err := json.Marshal(profile)
	if err != nil {
		t.Fatal(err)
	}
	raw, err := generateTransparentProxySession(string(data), t.TempDir(), 29876, "fixture", "fixture", "en-fixture", `["192.0.2.53"]`,
		transparentProxyCapabilityInput{legacyDirectIPv6Available: true, lineCapabilities: capabilities}, nil)
	var session transparentProxySession
	var generated config.SingBoxConfig
	if err == nil {
		if err := json.Unmarshal([]byte(raw), &session); err != nil {
			t.Fatal(err)
		}
		if err := json.Unmarshal([]byte(session.ConfigJSON), &generated); err != nil {
			t.Fatal(err)
		}
	}
	return session, generated, err
}

func TestWireGuardSessionCompilesImportedScenario(t *testing.T) {
	profile := importedWireGuardSessionProfile(t)
	dual, single := profile.Lines[1], profile.Lines[2]

	_, imported, err := wireGuardSessionForTest(t, profile, nil)
	if err != nil {
		t.Fatal(err)
	}
	if len(imported.Endpoints) != 1 || imported.Route["final"] != "wg-"+dual.ID ||
		imported.DNS["final"] != "proxy-dns-wg-"+dual.ID {
		t.Fatal("imported MATCH did not activate exactly its own endpoint and resolver")
	}

	profile.Lines = append(profile.Lines, config.Line{ID: "company", Type: config.LineTypeVPN, Enabled: true,
		VPNServer: "vpn.example.test", VPNUsername: "fixture", VPNPassword: "fixture"})
	profile.RuleSets = []config.RuleSet{
		{ID: "alpha", Type: config.RuleSetTypeManual, Enabled: true, Domains: []string{"alpha.example.test"}},
		{ID: "beta", Type: config.RuleSetTypeNative, Enabled: true, NativeRule: json.RawMessage(`{"domain":["beta.example.test"]}`)},
	}
	scenario := profile.ActiveScenario()
	scenario.DefaultLineID = "company"
	scenario.Bindings = []config.RuleBinding{{RuleSetID: "alpha", LineID: dual.ID}, {RuleSetID: "beta", LineID: single.ID}}
	capabilities := config.TransparentProxyLineCapabilities{
		dual.ID: {IPv4Available: true, IPv6Available: true}, single.ID: {IPv4Available: true, IPv6Available: true},
		"company": {IPv4Available: true},
	}
	session, document, err := wireGuardSessionForTest(t, profile, capabilities)
	if err != nil {
		t.Fatal(err)
	}
	if session.AnyConnect == nil || document.Route["final"] != "vpn" || document.DNS["final"] != "proxy-dns-vpn" ||
		len(document.Endpoints) != 2 || document.DNS["independent_cache"] != true {
		t.Fatal("generated scenario lost its AnyConnect default or two independent WireGuard endpoints")
	}
	if _, err := sbjson.UnmarshalExtendedContext[option.Options](boxContext(context.Background()), []byte(session.ConfigJSON)); err != nil {
		t.Fatalf("generated session does not match the app's sing-box registry: %v", err)
	}

	for _, line := range []config.Line{dual, single} {
		tag := "wg-" + line.ID
		dnsTag := "proxy-dns-" + tag
		if session.LineOutbounds[line.ID] != tag || !strings.HasPrefix(session.LineRuntimeIdentities[line.ID], lineRuntimeIdentityPrefix) ||
			strings.Contains(session.LineRuntimeIdentities[line.ID], line.WGPrivateKey) {
			t.Fatal("session has no stable outbound or opaque identity for an active WireGuard line")
		}
		var resolver map[string]any
		for _, raw := range document.DNS["servers"].([]any) {
			server := raw.(map[string]any)
			if server["tag"] == dnsTag {
				resolver = server
				break
			}
		}
		if resolver == nil || resolver["type"] != "xdial-wireguard-dns" || resolver["detour"] != tag ||
			!reflect.DeepEqual(resolver["servers"], []any{line.WGDNS[0], line.WGDNS[1]}) {
			t.Fatal("generated DNS lost an ordered resolver or the exact outbound")
		}
		var foundRoute, foundResolve, foundDNS bool
		for _, raw := range document.Route["rules"].([]any) {
			rule := raw.(map[string]any)
			if rule["outbound"] == tag {
				foundRoute = true
			}
			if rule["server"] == dnsTag {
				foundResolve = rule["xdial_correct_flow_address"] == true &&
					(line.ID == dual.ID || rule["strategy"] == "ipv4_only")
			}
		}
		for _, raw := range document.DNS["rules"].([]any) {
			rule := raw.(map[string]any)
			if rule["server"] == dnsTag {
				foundDNS = line.ID == dual.ID || rule["strategy"] == "ipv4_only"
			}
		}
		if !foundRoute || !foundResolve || !foundDNS {
			t.Fatal("domain routing and DNS lost the line's scoped resolution or address family")
		}
	}
}

func TestWireGuardSessionRejectsSameClientAndPeer(t *testing.T) {
	profile := importedWireGuardSessionProfile(t)
	first, second := &profile.Lines[1], &profile.Lines[2]
	firstKey, _ := base64.StdEncoding.DecodeString(first.WGPrivateKey)
	firstKey[0] ^= 7 // X25519 ignores these bits.
	second.WGPrivateKey = base64.StdEncoding.EncodeToString(firstKey)
	second.WGPublicKey = first.WGPublicKey
	profile.RuleSets = []config.RuleSet{{ID: "second", Type: config.RuleSetTypeManual, Enabled: true, Domains: []string{"second.example.test"}}}
	profile.ActiveScenario().Bindings = []config.RuleBinding{{RuleSetID: "second", LineID: second.ID}}
	_, _, err := wireGuardSessionForTest(t, profile, nil)
	if err == nil || !strings.Contains(err.Error(), "same WireGuard client and peer") || strings.Contains(err.Error(), first.WGPrivateKey) {
		t.Fatalf("expected a redacted same-client, same-peer error, got %v", err)
	}
}

func TestWireGuardSessionRejectsUnsupportedPlatforms(t *testing.T) {
	profile := importedWireGuardSessionProfile(t)
	raw, _ := json.Marshal(profile)
	dns := []string{"192.0.2.53"}
	for name, generate := range map[string]func() ([]byte, error){
		"macOS legacy": func() ([]byte, error) { return config.GenerateSingBox(profile, 0, "") },
		"Apple mobile": func() ([]byte, error) {
			return config.GenerateSingBoxFor(profile, 0, "", config.PlatformNE, t.TempDir())
		},
		"Android": func() ([]byte, error) { return config.GenerateSingBoxAndroid(profile, t.TempDir(), dns) },
		"Apple PacketTunnel bridge": func() ([]byte, error) {
			output, err := GenerateNEConfig(string(raw), "", t.TempDir())
			return []byte(output), err
		},
		"Android PacketTunnel bridge": func() ([]byte, error) {
			output, err := GenerateAndroidConfig(string(raw), `["192.0.2.53"]`, t.TempDir())
			return []byte(output), err
		},
		"Linux": func() ([]byte, error) { return config.GenerateLinuxFlow(profile, t.TempDir(), dns[0], 256) },
		"Android resource acquisition": func() ([]byte, error) {
			output, err := config.GenerateAndroidAcquisition(profile, profile.Lines[1].ID, t.TempDir(), dns)
			if !errors.Is(err, config.ErrAndroidAcquisitionProtocolNeedsLease) {
				t.Errorf("Android acquisition did not return the lease guard: %v", err)
			}
			return output, err
		},
		"resource acquisition": func() ([]byte, error) {
			output, err := config.GenerateAppleResourceAcquisition(profile, profile.Lines[1].ID, t.TempDir(), dns)
			if !errors.Is(err, config.ErrAndroidAcquisitionProtocolNeedsLease) {
				t.Errorf("resource acquisition did not return the lease guard: %v", err)
			}
			return output, err
		},
	} {
		t.Run(name, func(t *testing.T) {
			if out, err := generate(); len(out) != 0 || err == nil || !strings.Contains(err.Error(), "WireGuard") {
				t.Fatalf("expected an explicit WireGuard platform error, got %v", err)
			}
		})
	}
}

func TestWireGuardSessionFingerprintsEffectiveIdentity(t *testing.T) {
	profile := importedWireGuardSessionProfile(t)
	line := profile.FindLine(profile.ActiveScenario().DefaultLineID)
	initial, err := config.BuildConnectionPlan(profile)
	if err != nil {
		t.Fatal(err)
	}
	first, err := lineRuntimeIdentity(profile, line)
	if err != nil {
		t.Fatal(err)
	}
	raw, _ := base64.StdEncoding.DecodeString(line.WGPrivateKey)
	raw[0] ^= 7
	line.WGPrivateKey = base64.StdEncoding.EncodeToString(raw)
	alias, err := config.BuildConnectionPlan(profile)
	if err != nil {
		t.Fatal(err)
	}
	if alias.ConfigurationFingerprint != initial.ConfigurationFingerprint {
		t.Fatal("same effective client key changed the Configuration fingerprint")
	}
	line.ID, line.Name, line.IdentityProfileID = "renamed", "Alias", "different-source"
	second, err := lineRuntimeIdentity(profile, line)
	if err != nil || first != second {
		t.Fatal("same effective WireGuard configuration changed its opaque runtime identity")
	}
	line.WGDNS[0], line.WGDNS[1] = line.WGDNS[1], line.WGDNS[0]
	changed, err := lineRuntimeIdentity(profile, line)
	if err != nil || changed == first {
		t.Fatal("ordered Line DNS settings did not affect the runtime fingerprint")
	}
}

func TestWireGuardSessionRetainsIPClassificationAndNoResolve(t *testing.T) {
	profile := importedWireGuardSessionProfile(t)
	lineID := profile.Lines[2].ID
	profile.RuleSets = []config.RuleSet{
		{ID: "literal-only", Type: config.RuleSetTypeNative, Enabled: true, NoResolve: true,
			NativeRule: json.RawMessage(`{"ip_cidr":["192.0.2.0/24"]}`)},
		{ID: "classify", Type: config.RuleSetTypeManual, Enabled: true, CIDRs: []string{"198.51.100.0/24"}},
	}
	scenario := profile.ActiveScenario()
	scenario.DefaultLineID = "direct"
	scenario.Bindings = []config.RuleBinding{{RuleSetID: "literal-only", LineID: lineID}, {RuleSetID: "classify", LineID: lineID}}

	_, document, err := wireGuardSessionForTest(t, profile, nil)
	if err != nil {
		t.Fatal(err)
	}
	var matches []int
	rules := document.Route["rules"].([]any)
	for i, raw := range rules {
		rule := raw.(map[string]any)
		if rule["outbound"] == "wg-"+lineID {
			matches = append(matches, i)
		}
	}
	if len(matches) != 2 || rules[matches[0]-1].(map[string]any)["action"] == "resolve" ||
		rules[matches[1]-1].(map[string]any)["server"] != "xdial-system-dns" {
		t.Fatal("the WireGuard rules lost no-resolve or the existing Underlay IP-classification step")
	}
}

func TestWireGuardRuleSetResourceRejectsIndependentAcquisition(t *testing.T) {
	profile := importedWireGuardSessionProfile(t)
	scenario := profile.ActiveScenario()
	scenario.DefaultLineID = "direct"
	profile.RuleSets = []config.RuleSet{{ID: "remote", Type: config.RuleSetTypeURL, Enabled: true,
		URL: "https://example.test/fixture.srs", FetchLineID: profile.Lines[2].ID}}
	scenario.Bindings = []config.RuleBinding{{RuleSetID: "remote", LineID: "direct"}}
	raw, _ := json.Marshal(profile)
	base := t.TempDir()
	for name, generate := range map[string]func() (string, error){
		"macOS bootstrap": func() (string, error) {
			return GenerateTransparentProxyRuleSetBootstrap(string(raw), base, 29876, "fixture", "fixture", "en-fixture", `["192.0.2.53"]`)
		},
		"Apple PacketTunnel":   func() (string, error) { return GenerateNEConfig(string(raw), "", base) },
		"Android PacketTunnel": func() (string, error) { return GenerateAndroidConfig(string(raw), `["192.0.2.53"]`, base) },
	} {
		t.Run(name, func(t *testing.T) {
			if output, err := generate(); output != "" || err == nil || !strings.Contains(err.Error(), "WireGuard cannot download RuleSets") {
				t.Fatalf("expected RuleSet fetch to fail before acquisition: %v", err)
			}
		})
	}
}
