package config

import (
	"crypto/ecdh"
	"encoding/base64"
	"fmt"
	"net/netip"
	"strings"
)

const WireGuardDNSTransportType = "xdial-wireguard-dns"

// TransparentWireGuardDNSTag names the DNS transport owned by a WireGuard
// outbound in the current Box generation.
func TransparentWireGuardDNSTag(outboundTag string) string {
	return desktopProxyDNSTag(outboundTag)
}

func validateActiveWireGuardPeers(profile *Profile, active map[string]bool) error {
	type peerIdentity struct {
		clientPublicKey [32]byte
		peerPublicKey   string
	}
	peers := make(map[peerIdentity]bool)
	for i := range profile.Lines {
		line := &profile.Lines[i]
		if !active[line.ID] || !line.Enabled || line.Type != LineTypeWireGuard {
			continue
		}
		// The active reference checks have already validated the key. X25519
		// accounts for bits that WireGuard clamps in its client scalar.
		private, _ := base64.StdEncoding.DecodeString(line.WGPrivateKey)
		client, err := ecdh.X25519().NewPrivateKey(private)
		if err != nil {
			return fmt.Errorf("invalid WireGuard client key")
		}
		identity := peerIdentity{[32]byte(client.PublicKey().Bytes()), line.WGPublicKey}
		if peers[identity] {
			return fmt.Errorf("active lines cannot share the same WireGuard client and peer")
		}
		peers[identity] = true
	}
	return nil
}

// BuildWireGuardEndpoint validates the single-peer Line and emits native
// sing-box endpoint fields. Line-owned DNS is compiled separately.
func BuildWireGuardEndpoint(line *Line) (map[string]any, error) {
	return wireGuardEndpoint(line, false)
}

func wireGuardEndpoint(line *Line, allowMissingPrivateKey bool) (map[string]any, error) {
	if line == nil || line.Type != LineTypeWireGuard {
		return nil, fmt.Errorf("expected a WireGuard line")
	}
	if err := ValidateNativeLineOptions(line); err != nil {
		return nil, err
	}
	if !line.UDP || line.TFO {
		return nil, fmt.Errorf("udp: WireGuard requires UDP and does not support TCP Fast Open")
	}
	if !line.WGRemoteDNSResolve {
		return nil, fmt.Errorf("remote-dns-resolve: WireGuard requires line-owned DNS")
	}
	if line.WGMTU < 1280 || line.WGMTU > 1500 {
		return nil, fmt.Errorf("mtu: expected an integer in 1280..1500")
	}
	privateKey := ""
	if line.WGPrivateKey != "" || !allowMissingPrivateKey {
		key, valid := decodeWireGuardKey(line.WGPrivateKey)
		if !valid {
			return nil, fmt.Errorf("private-key: expected a nonzero 32-byte standard base64 key")
		}
		// Profile spelling remains intact. The effective configuration identity
		// uses the same scalar as the WireGuard device.
		key[0] &= 248
		key[31] = (key[31] & 127) | 64
		privateKey = base64.StdEncoding.EncodeToString(key)
	}
	if _, valid := decodeWireGuardKey(line.WGPublicKey); !valid {
		return nil, fmt.Errorf("peers[1].public-key: expected a nonzero 32-byte standard base64 key")
	}
	server, err := netip.ParseAddr(line.WGServer)
	if err != nil || !validWireGuardIP(server) {
		return nil, fmt.Errorf("peers[1].server: expected an IP literal")
	}
	if line.WGPort < 1 || line.WGPort > 65535 {
		return nil, fmt.Errorf("peers[1].port: expected an integer in 1..65535")
	}
	if line.WGPersistentKeepalive < 0 || line.WGPersistentKeepalive > 65535 {
		return nil, fmt.Errorf("persistent-keepalive: expected an integer in 0..65535 seconds")
	}

	addresses := make([]netip.Prefix, 0, 2)
	if len(line.WGAddresses) < 1 || len(line.WGAddresses) > 2 {
		return nil, fmt.Errorf("ip/ipv6: expected an IPv4 address and at most one IPv6 address")
	}
	for i, raw := range line.WGAddresses {
		prefix, err := netip.ParsePrefix(raw)
		if err != nil || !validWireGuardIP(prefix.Addr()) || prefix.Addr().Is4() != (i == 0) {
			return nil, fmt.Errorf("ip/ipv6: expected IPv4 followed by optional IPv6")
		}
		addresses = append(addresses, prefix)
	}
	dualStack := len(addresses) == 2
	var defaultIPv4, defaultIPv6 bool
	allowed := make([]netip.Prefix, 0, len(line.WGAllowedIPs))
	for _, raw := range line.WGAllowedIPs {
		prefix, err := netip.ParsePrefix(raw)
		if err != nil || prefix.Addr().Is4In6() || prefix != prefix.Masked() ||
			(!prefix.Addr().Is4() && !dualStack) {
			return nil, fmt.Errorf("peers[1].allowed-ips: expected network prefixes for configured address families")
		}
		if prefix.Bits() == 0 {
			defaultIPv4 = defaultIPv4 || prefix.Addr().Is4()
			defaultIPv6 = defaultIPv6 || prefix.Addr().Is6()
		}
		allowed = append(allowed, prefix)
	}
	if !defaultIPv4 || defaultIPv6 != dualStack {
		return nil, fmt.Errorf("peers[1].allowed-ips: expected a default prefix for each configured address family")
	}
	if len(line.WGDNS) == 0 {
		return nil, fmt.Errorf("dns: expected at least one IP literal")
	}
	for _, raw := range line.WGDNS {
		ip, err := netip.ParseAddr(raw)
		if err != nil || !validWireGuardIP(ip) || (!ip.Is4() && !dualStack) {
			return nil, fmt.Errorf("dns: expected IP literals reachable through the configured address families")
		}
	}

	return map[string]any{
		"type": "wireguard", "tag": resolveOutboundTag(line), "system": false,
		"address": addresses, "private_key": privateKey, "mtu": line.WGMTU,
		"peers": []map[string]any{{
			"address": server.String(), "port": line.WGPort, "public_key": line.WGPublicKey,
			"allowed_ips": allowed, "persistent_keepalive_interval": line.WGPersistentKeepalive,
		}},
	}, nil
}

func decodeWireGuardKey(raw string) ([]byte, bool) {
	if len(raw) != base64.StdEncoding.EncodedLen(32) || strings.ContainsAny(raw, "\r\n") {
		return nil, false
	}
	key, err := base64.StdEncoding.Strict().DecodeString(raw)
	return key, err == nil && len(key) == 32 && [32]byte(key) != [32]byte{}
}

func validWireGuardIP(ip netip.Addr) bool {
	return ip.IsValid() && !ip.IsUnspecified() && !ip.IsMulticast() && !ip.Is4In6() && ip.Zone() == ""
}
