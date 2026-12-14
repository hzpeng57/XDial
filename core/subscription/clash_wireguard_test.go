package subscription

import (
	"encoding/base64"
	"strings"
	"testing"
)

func TestParseClashWireGuardDoesNotDiscardInvalidNode(t *testing.T) {
	key := base64.StdEncoding.EncodeToString([]byte(strings.Repeat("a", 32)))
	text := `proxies:
  - {name: Existing, type: trojan, server: 192.0.2.1, port: 443, password: fixture}
  - name: WireGuard
    type: wireguard
    ip: 192.0.2.2
    private-key: ` + key + `
    udp: true
    remote-dns-resolve: true
    dns: [192.0.2.53]
    peers:
      - {server: 203.0.113.2, port: 51820, public-key: invalid-peer-key, allowed-ips: ["0.0.0.0/0"]}
`
	got, err := ParseStrict("", text, "auto")
	if err == nil || got != nil {
		t.Fatal("malformed WireGuard node was discarded from a mixed subscription")
	}
	if strings.Contains(err.Error(), key) || strings.Contains(err.Error(), "invalid-peer-key") ||
		!strings.Contains(err.Error(), "proxies[2]") || !strings.Contains(err.Error(), "public-key") {
		t.Fatal("error should identify the node and field without the user's values")
	}
}
