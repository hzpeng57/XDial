//go:build !windows

package libbox

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"github.com/kafeifei/xdial/core/config"
	"github.com/sagernet/sing-box/adapter/endpoint"
	"github.com/sagernet/sing-box/option"
	sbjson "github.com/sagernet/sing/common/json"
	"github.com/sagernet/sing/service"
)

func syntheticWireGuardClash() (text, firstPrivateKey, secondPrivateKey string) {
	key := func(fill byte) string {
		return base64.StdEncoding.EncodeToString(bytes.Repeat([]byte{fill}, 32))
	}
	firstPrivateKey, secondPrivateKey = key(17), key(18)
	text = fmt.Sprintf(`proxies:
  - name: Dual stack
    type: wireguard
    ip: 192.0.2.2
    ipv6: 2001:db8::2
    private-key: %s
    udp: true
    mtu: 1280
    persistent-keepalive: 25
    remote-dns-resolve: true
    dns: [192.0.2.53, 198.51.100.53]
    peers:
      - server: 203.0.113.1
        port: 51820
        public-key: %s
        allowed-ips: ["0.0.0.0/0", "::/0"]
  - name: IPv4 only
    type: wireguard
    ip: 192.0.2.3
    private-key: %s
    udp: true
    mtu: 1280
    persistent-keepalive: 25
    remote-dns-resolve: true
    dns: [192.0.2.54, 198.51.100.54]
    peers:
      - server: 203.0.113.2
        port: 51821
        public-key: %s
        allowed-ips: ["0.0.0.0/0"]
rules:
  - MATCH,Dual stack
`, firstPrivateKey, key(19), secondPrivateKey, key(20))
	return
}

func TestWireGuardClashFileImport(t *testing.T) {
	input, private1, private2 := syntheticWireGuardClash()
	path := filepath.Join(t.TempDir(), "wireguard.yaml")
	if err := os.WriteFile(path, []byte(input), 0600); err != nil {
		t.Fatal(err)
	}
	content, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	parse := func(text string) *config.Profile {
		t.Helper()
		p, err := config.ParseProfile([]byte(text))
		if err != nil {
			t.Fatal(err)
		}
		return p
	}
	assertLines := func(p *config.Profile, keys []string) {
		t.Helper()
		if len(p.Lines) != 3 || p.Lines[0].Type != config.LineTypeDirect {
			t.Fatal("import did not preserve two independent lines alongside Direct")
		}
		first, second := p.Lines[1], p.Lines[2]
		if first.ID == second.ID || first.Name != "Dual stack" || second.Name != "IPv4 only" {
			t.Fatal("import lost a line's identity")
		}
		for index, line := range []config.Line{first, second} {
			got, _ := json.Marshal(line)
			var fields map[string]any
			if err := json.Unmarshal(got, &fields); err != nil {
				t.Fatal(err)
			}
			addresses := [][]any{{"192.0.2.2/32", "2001:db8::2/128"}, {"192.0.2.3/32"}}
			allowed := [][]any{{"0.0.0.0/0", "::/0"}, {"0.0.0.0/0"}}
			dns := [][]any{{"192.0.2.53", "198.51.100.53"}, {"192.0.2.54", "198.51.100.54"}}
			want := map[string]any{
				"type": "wireguard", "enabled": true, "udp": true,
				"wg_addresses": addresses[index], "wg_allowed_ips": allowed[index], "wg_dns": dns[index],
				"wg_mtu": float64(1280), "wg_persistent_keepalive": float64(25), "wg_remote_dns_resolve": true,
				"wg_server": fmt.Sprintf("203.0.113.%d", index+1), "wg_port": float64(51820 + index),
				"wg_public_key": base64.StdEncoding.EncodeToString(bytes.Repeat([]byte{byte(19 + index)}, 32)),
			}
			if keys[index] != "" {
				want["wg_private_key"] = keys[index]
			}
			for field, value := range want {
				if !reflect.DeepEqual(fields[field], value) {
					t.Errorf("line %d: unexpected %s", index+1, field)
				}
			}
			if keys[index] == "" && fields["wg_private_key"] != nil {
				t.Errorf("line %d: draft contains a private key", index+1)
			}
		}
	}

	imported, err := ImportProfile(string(content), "auto", "wireguard-source", false)
	if err != nil {
		t.Fatal(err)
	}
	p := parse(imported)
	assertLines(p, []string{private1, private2})
	if p.ActiveScenario().DefaultLineID != p.Lines[1].ID || len(p.ActiveScenario().Bindings) != 0 {
		t.Fatal("MATCH did not bind the first WireGuard line directly")
	}
	secondMatch := strings.ReplaceAll(input, "MATCH,Dual stack", "MATCH,IPv4 only")
	matched, err := ImportProfile(secondMatch, "auto", "explicit-match", false)
	if err != nil {
		t.Fatal(err)
	}
	explicit := parse(matched)
	if explicit.ActiveScenario().DefaultLineID != explicit.Lines[2].ID {
		t.Fatal("explicit MATCH did not override the first line")
	}

	linesOnly, err := ImportProfile(secondMatch, "auto", "lines-only", true)
	if err != nil {
		t.Fatal(err)
	}
	only := parse(linesOnly)
	assertLines(only, []string{private1, private2})
	if only.ActiveScenario().DefaultLineID != only.Lines[1].ID {
		t.Fatal("lines-only import did not use the first node")
	}

	// Use the actual sing-box schema without registering or starting an endpoint
	// constructor in the app's runtime registries.
	registry := endpoint.NewRegistry()
	endpoint.Register[option.WireGuardEndpointOptions](registry, "wireguard", nil)
	ctx := service.ContextWith[option.EndpointOptionsRegistry](context.Background(), registry)
	for i := 1; i < len(p.Lines); i++ {
		line := &p.Lines[i]
		native, err := config.BuildWireGuardEndpoint(line)
		if err != nil {
			t.Fatal(err)
		}
		raw, err := json.Marshal(native)
		if err != nil {
			t.Fatal(err)
		}
		instance, err := sbjson.UnmarshalExtendedContext[option.Endpoint](ctx, raw)
		if err != nil {
			t.Fatal("generated endpoint does not match the sing-box schema")
		}
		options := instance.Options.(*option.WireGuardEndpointOptions)
		if instance.Tag != "wg-"+line.ID || options.System || len(options.Address) != 3-i ||
			len(options.Peers) != 1 || options.Peers[0].PersistentKeepaliveInterval != 25 {
			t.Fatal("generated endpoint lost identity, address families or peer keepalive")
		}
	}

	exported, err := ExportProfile(imported)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(exported, private1) || strings.Contains(exported, private2) ||
		!strings.Contains(exported, `"requires_input": true`) {
		t.Fatal("export must redact both private keys and mark the document as a draft")
	}
	for _, nodesOnly := range []bool{false, true} {
		draft, err := ImportProfile(exported, "auto", "draft", nodesOnly)
		if err != nil {
			t.Fatal(err)
		}
		reopened := parse(draft)
		assertLines(reopened, []string{"", ""})
		if reopened.ActiveScenario().DefaultLineID != reopened.Lines[1].ID {
			t.Fatal("draft lost the WireGuard default")
		}
		if _, err := config.BuildConnectionPlan(reopened); err == nil {
			t.Fatal("a redacted line must not be connectable")
		}
	}
}

func TestWireGuardClashFileErrorsAreAtomicAndRedacted(t *testing.T) {
	input, private1, private2 := syntheticWireGuardClash()
	cases := []struct{ field, old, replacement string }{
		{"private-key", private2, "invalid-private-material"},
		{"private-key", "private-key: " + private2, "private-key: [invalid-private-material]"},
		{"port", "port: 51821", "port: 65536"},
		{"port", "port: 51821", "port: '51821'"},
		{"mtu", "mtu: 1280", "mtu: 1279"},
		{"persistent-keepalive", "persistent-keepalive: 25\n    remote-dns-resolve: true\n    dns: [192.0.2.54", "persistent-keepalive: 65536\n    remote-dns-resolve: true\n    dns: [192.0.2.54"},
		{"unsupported field", "ip: 192.0.2.3", "ip: 192.0.2.3\n    invalid-option: invalid-private-material"},
		{"server", "server: 203.0.113.2", "server: invalid-private-material.example"},
		{"allowed-ips", "allowed-ips: [\"0.0.0.0/0\"]", "allowed-ips: [\"0.0.0.0/0\", \"::/0\"]"},
		{"udp", "ip: 192.0.2.3\n    private-key: " + private2 + "\n    udp: true", "ip: 192.0.2.3\n    private-key: " + private2 + "\n    udp: false"},
		{"dns", "dns: [192.0.2.54, 198.51.100.54]", "dns: [192.0.2.54, invalid-private-material]"},
		{"peers", "peers:\n      - server: 203.0.113.2", "peers:\n      - {}\n      - server: 203.0.113.2"},
	}
	for _, tc := range cases {
		t.Run(tc.field, func(t *testing.T) {
			modified := strings.Replace(input, tc.old, tc.replacement, 1)
			got, err := ImportProfile(modified, "auto", "invalid", false)
			if err == nil || got != "" {
				t.Fatal("invalid second line was silently discarded or returned a partial import")
			}
			for _, secret := range []string{private1, private2, "invalid-private-material"} {
				if strings.Contains(err.Error(), secret) {
					t.Fatal("import error exposed source material")
				}
			}
			index := "proxies[2]"
			if tc.field == "mtu" {
				index = "proxies[1]"
			}
			if !strings.Contains(err.Error(), index) || !strings.Contains(err.Error(), tc.field) {
				t.Errorf("error does not identify the failing line and field: %v", err)
			}
		})
	}
}

func TestWireGuardClashRejectsGroupsUnlessImportingLinesOnly(t *testing.T) {
	input, _, _ := syntheticWireGuardClash()
	input = strings.Replace(input, "rules:", `proxy-groups:
  - {name: Group, type: select, proxies: [Dual stack, IPv4 only]}
rules:`, 1)
	if got, err := ImportProfile(input, "auto", "with-group", false); got != "" || err == nil ||
		!strings.Contains(err.Error(), "WireGuard must be bound directly") {
		t.Fatal("a selector with WireGuard members must produce an explicit import error")
	}
	if _, err := ImportProfile(input, "auto", "without-group", true); err != nil {
		t.Fatal(err)
	}
}

func TestWireGuardClashImportedLinesAcrossLibrarySources(t *testing.T) {
	input, private1, private2 := syntheticWireGuardClash()
	localPrivateKey := base64.StdEncoding.EncodeToString(bytes.Repeat([]byte{21}, 32))
	const existing = `{"profile_id":"enterprise","lines":[{"id":"direct","type":"direct","enabled":true},{"id":"work-vpn","type":"vpn","enabled":true,"vpn_server":"vpn.example.test","vpn_username":"fixture","vpn_password":"fixture"}],"scenarios":[{"id":"work","name":"Work","default_line_id":"work-vpn"}],"active_scenario_id":"work"}`
	library, err := config.NewProfileLibrary(existing)
	if err != nil {
		t.Fatal(err)
	}
	imported, err := ImportProfile(input, "auto", "wg-file", false)
	if err != nil {
		t.Fatal(err)
	}
	update := func(raw, source string, updating bool) string {
		t.Helper()
		preview, err := config.PreviewProfileLibraryImport(raw, source, "WireGuard", "wg-file", updating)
		if err != nil {
			t.Fatal(err)
		}
		saved, err := config.CommitProfileLibraryPreview(raw, preview)
		if err != nil {
			t.Fatal(err)
		}
		return saved
	}
	project := func(raw string) *config.Profile {
		t.Helper()
		snapshot, err := config.ProfileLibraryRuntime(raw)
		if err != nil {
			t.Fatal(err)
		}
		p, err := config.ParseProfile([]byte(snapshot))
		if err != nil {
			t.Fatal(err)
		}
		return p
	}
	fingerprint := func(p *config.Profile) string {
		t.Helper()
		plan, err := config.BuildConnectionPlan(p)
		if err != nil {
			t.Fatal(err)
		}
		encoded, _ := json.Marshal(plan)
		for _, secret := range []string{private1, private2, localPrivateKey} {
			if strings.Contains(string(encoded), secret) {
				t.Fatal("connection plan exposed a private key")
			}
		}
		return plan.ConfigurationFingerprint
	}

	before := fingerprint(project(library))
	library = update(library, imported, false)
	p := project(library)
	if p.ActiveScenario().DefaultLineID != "work-vpn" || fingerprint(p) != before || len(p.Scenarios) != 2 {
		t.Fatal("import rewrote the active company scenario or activated an unreferenced line")
	}

	var ids []string
	for _, line := range p.Lines {
		if line.IdentityProfileID == "wg-file" {
			ids = append(ids, line.ID)
		}
	}
	if len(ids) != 2 {
		t.Fatal("saved library lost independent line identities")
	}
	for i, id := range ids {
		ruleID := fmt.Sprintf("test-domain-%d", i)
		p.RuleSets = append(p.RuleSets, config.RuleSet{ID: ruleID, Type: config.RuleSetTypeManual, Enabled: true, Domains: []string{fmt.Sprintf("example%d.test", i)}})
		p.ActiveScenario().Bindings = append(p.ActiveScenario().Bindings, config.RuleBinding{RuleSetID: ruleID, LineID: id})
	}
	p.FindLine(ids[1]).WGPrivateKey = localPrivateKey
	snapshot, err := config.ProfileLibraryRuntime(library)
	if err != nil {
		t.Fatal(err)
	}
	var revision struct {
		Value string `json:"library_revision"`
	}
	if err := json.Unmarshal([]byte(snapshot), &revision); err != nil {
		t.Fatal(err)
	}
	draft, _ := json.Marshal(struct {
		*config.Profile
		Revision string `json:"library_revision"`
	}{p, revision.Value})
	library, err = config.ApplyProfileLibraryRuntime(library, string(draft))
	if err != nil {
		t.Fatal(err)
	}
	p = project(library)
	if p.ActiveScenario().DefaultLineID != "work-vpn" || len(p.ActiveScenario().Bindings) != 2 {
		t.Fatal("cross-source bindings did not survive saving the scenario")
	}
	line := p.FindLine(ids[1])
	if line == nil {
		t.Fatal("second WireGuard line could not be selected")
	}
	if p.FindLine(ids[0]).WGPrivateKey != private1 || line.WGPrivateKey != localPrivateKey {
		t.Fatal("saved round trip lost configured credentials")
	}

	originalFingerprint := fingerprint(p)
	changedContent := strings.Replace(input, "198.51.100.54", "198.51.100.55", 1)
	changed, err := ImportProfile(changedContent, "auto", "wg-file", false)
	if err != nil {
		t.Fatal(err)
	}
	library = update(library, changed, true)
	p = project(library)
	if fingerprint(p) == originalFingerprint {
		t.Fatal("a changed DNS server on the second active line did not change the fingerprint")
	}
	if p.FindLine(ids[1]).WGPrivateKey != localPrivateKey {
		t.Fatal("file refresh replaced a locally edited private key")
	}
	changedPeer, err := ImportProfile(strings.Replace(changedContent, "port: 51821", "port: 51822", 1), "auto", "wg-file", false)
	if err != nil {
		t.Fatal(err)
	}
	if got, err := config.PreviewProfileLibraryImport(library, changedPeer, "WireGuard", "wg-file", true); got != "" ||
		err == nil || !strings.Contains(err.Error(), "changed a WireGuard peer") || strings.Contains(err.Error(), localPrivateKey) {
		t.Fatal("refresh must reject reusing a local private key with a changed peer")
	}
}

func TestWireGuardDocumentRejectsReservedDirectID(t *testing.T) {
	input, private, _ := syntheticWireGuardClash()
	encoded, err := ImportProfile(input, "auto", "wireguard-document", false)
	if err != nil {
		t.Fatal(err)
	}
	profile, err := config.ParseProfile([]byte(encoded))
	if err != nil {
		t.Fatal(err)
	}
	line := profile.Lines[1]
	line.ID = "direct"
	for _, draft := range []bool{false, true} {
		if draft {
			line.WGPrivateKey = ""
		}
		legacy := config.Profile{
			Lines:            []config.Line{line},
			Scenarios:        []config.Scenario{{ID: "scene", DefaultLineID: "direct"}},
			ActiveScenarioID: "scene",
		}
		if err := config.ValidateDocumentProfile(&legacy); err == nil {
			t.Errorf("document validation accepted a WireGuard line with the reserved Direct ID (draft=%v)", draft)
		}
		portable := map[string]any{
			"xdial": map[string]any{"schema_version": 1, "adapter_lines": []config.Line{line}, "requires_input": draft},
			"route": map[string]string{"final": "direct"},
		}
		for format, document := range map[string]any{"legacy lines": legacy, "portable adapter": portable} {
			raw, err := json.Marshal(document)
			if err != nil {
				t.Fatal(err)
			}
			for _, nodesOnly := range []bool{false, true} {
				got, err := ImportProfile(string(raw), "auto", "import", nodesOnly)
				if got != "" || err == nil {
					t.Errorf("%s accepted a WireGuard line with the reserved Direct ID (draft=%v, lines-only=%v)", format, draft, nodesOnly)
				} else if strings.Contains(err.Error(), private) {
					t.Error("import error exposed the synthetic private key")
				}
			}
		}
	}
}
