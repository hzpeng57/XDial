package subscription

import (
	"fmt"
	"net/netip"
	"strings"

	"github.com/kafeifei/xdial/core/config"
)

func clashWireGuardToLine(node map[string]any) (config.Line, error) {
	for field := range node {
		switch field {
		case "name", "type", "ip", "ipv6", "private-key", "udp", "mtu", "persistent-keepalive", "remote-dns-resolve", "dns", "peers":
		default:
			return config.Line{}, fmt.Errorf("unsupported field on WireGuard node")
		}
	}
	name, _ := node["name"].(string)
	if strings.TrimSpace(name) == "" {
		return config.Line{}, fmt.Errorf("name: expected a nonempty string")
	}
	line := config.Line{ID: shortID(), Type: config.LineTypeWireGuard, Enabled: true, Name: name}
	line.WGPrivateKey, _ = node["private-key"].(string)
	line.UDP = true
	if udp, present := node["udp"]; present {
		line.UDP, _ = udp.(bool)
	}
	line.WGRemoteDNSResolve, _ = node["remote-dns-resolve"].(bool)
	line.WGMTU = 1280
	if mtu, present := node["mtu"]; present {
		line.WGMTU, _ = mtu.(int)
	}
	for _, field := range []string{"ip", "ipv6"} {
		value, present := node[field]
		if field == "ipv6" && !present {
			continue
		}
		address, ok := value.(string)
		if !ok || address == "" {
			return config.Line{}, fmt.Errorf("%s: expected an IP address or prefix", field)
		}
		if ip, err := netip.ParseAddr(address); err == nil && ip.Zone() == "" {
			address = netip.PrefixFrom(ip, ip.BitLen()).String()
		}
		line.WGAddresses = append(line.WGAddresses, address)
	}
	var err error
	line.WGDNS, err = clashWireGuardStrings(node["dns"], "dns")
	if err != nil {
		return config.Line{}, err
	}

	peers, _ := node["peers"].([]any)
	if len(peers) != 1 {
		return config.Line{}, fmt.Errorf("peers: expected exactly one WireGuard peer")
	}
	peer, ok := peers[0].(map[string]any)
	if !ok {
		return config.Line{}, fmt.Errorf("peers[1]: expected a mapping")
	}
	for field := range peer {
		switch field {
		case "server", "port", "public-key", "allowed-ips", "persistent-keepalive":
		default:
			return config.Line{}, fmt.Errorf("peers[1]: unsupported field")
		}
	}
	line.WGServer, _ = peer["server"].(string)
	line.WGPort, _ = peer["port"].(int)
	line.WGPublicKey, _ = peer["public-key"].(string)
	line.WGAllowedIPs, err = clashWireGuardStrings(peer["allowed-ips"], "peers[1].allowed-ips")
	if err != nil {
		return config.Line{}, err
	}
	if raw, present := peer["persistent-keepalive"]; present {
		line.WGPersistentKeepalive, ok = raw.(int)
		if !ok {
			return config.Line{}, fmt.Errorf("peers[1].persistent-keepalive: expected an integer")
		}
	}
	if raw, present := node["persistent-keepalive"]; present {
		interval, ok := raw.(int)
		if !ok {
			return config.Line{}, fmt.Errorf("persistent-keepalive: expected an integer")
		}
		if _, peerHasInterval := peer["persistent-keepalive"]; peerHasInterval && line.WGPersistentKeepalive != interval {
			return config.Line{}, fmt.Errorf("persistent-keepalive: node and peer values disagree")
		}
		line.WGPersistentKeepalive = interval
	}
	if _, err := config.BuildWireGuardEndpoint(&line); err != nil {
		return config.Line{}, err
	}
	return line, nil
}

func clashWireGuardStrings(value any, field string) ([]string, error) {
	items, ok := value.([]any)
	if !ok {
		return nil, fmt.Errorf("%s: expected a list of strings", field)
	}
	result := make([]string, 0, len(items))
	for i, item := range items {
		value, ok := item.(string)
		if !ok {
			return nil, fmt.Errorf("%s[%d]: expected a string", field, i+1)
		}
		result = append(result, value)
	}
	return result, nil
}
