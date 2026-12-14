package libbox

import (
	"bytes"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/kafeifei/xdial/core/config"
	"github.com/kafeifei/xdial/core/subscription"
	"github.com/sagernet/sing-box/common/srs"
	C "github.com/sagernet/sing-box/constant"
	"github.com/sagernet/sing-box/option"
)

const maxNEConfigBytes = 2 * 1024 * 1024
const maxNERuleSetBytes int64 = 1 * 1024 * 1024
const neRuleSetCacheFreshFor = 24 * time.Hour

type neRuleSetFetcher func(string, int64) ([]byte, error)

// ConnectionPreparationCallback is the gomobile-safe structured progress
// channel used while Go prepares active RuleSets. Events contain stable task IDs
// from ConnectionPlan and never contain URLs, credentials, or rule contents.
type ConnectionPreparationCallback interface {
	OnPreparationEvent(eventJSON string)
}

type connectionPreparationEvent struct {
	TaskID  string `json:"task_id"`
	State   string `json:"state"`
	Code    string `json:"code,omitempty"`
	Message string `json:"message,omitempty"`
}

type connectionPreparationSink func(connectionPreparationEvent)

type transparentProxyCapabilityInput struct {
	legacyDirectIPv6Available bool
	lineCapabilities          config.TransparentProxyLineCapabilities
}

func (input transparentProxyCapabilityInput) generateConfig(
	profile *config.Profile,
	listenPort int,
	socksUsername string,
	socksPassword string,
	basePath string,
	underlayInterface string,
	systemDNS []string,
) ([]byte, error) {
	if input.lineCapabilities != nil {
		return config.GenerateSingBoxTransparentProxyWithLineCapabilities(
			profile,
			listenPort,
			socksUsername,
			socksPassword,
			basePath,
			underlayInterface,
			systemDNS,
			input.lineCapabilities,
		)
	}
	return config.GenerateSingBoxTransparentProxyWithCapabilities(
		profile,
		listenPort,
		socksUsername,
		socksPassword,
		basePath,
		underlayInterface,
		systemDNS,
		input.legacyDirectIPv6Available,
	)
}

func decodeTransparentProxyLineCapabilities(
	capabilitiesJSON string,
	directIPv6Available bool,
) (config.TransparentProxyLineCapabilities, error) {
	decoder := json.NewDecoder(bytes.NewReader([]byte(capabilitiesJSON)))
	decoder.DisallowUnknownFields()
	var capabilities config.TransparentProxyLineCapabilities
	if err := decoder.Decode(&capabilities); err != nil {
		return nil, fmt.Errorf("decode Transparent Proxy Line address-family capabilities: %w", err)
	}
	if capabilities == nil {
		return nil, fmt.Errorf("decode Transparent Proxy Line address-family capabilities: expected an object")
	}
	if err := decoder.Decode(&struct{}{}); err != io.EOF {
		if err == nil {
			return nil, fmt.Errorf("decode Transparent Proxy Line address-family capabilities: trailing JSON value")
		}
		return nil, fmt.Errorf("decode Transparent Proxy Line address-family capabilities: %w", err)
	}
	direct := config.LineAddressFamilyCapability{
		IPv4Available: true,
		IPv6Available: directIPv6Available,
	}
	if declared, exists := capabilities["direct"]; exists && declared != direct {
		return nil, fmt.Errorf(
			"decode Transparent Proxy Line address-family capabilities: Direct capability conflicts with directIPv6Available",
		)
	}
	capabilities["direct"] = direct
	if err := config.ValidateTransparentProxyLineCapabilities(capabilities); err != nil {
		return nil, err
	}
	return capabilities, nil
}

type transparentProxySession struct {
	ConfigJSON string                 `json:"config_json"`
	Plan       *config.ConnectionPlan `json:"plan"`
	// ApplicationProcessCredentials is the active Scenario's ordered Surge-style
	// process selector → derived SOCKS username list. It is session-only and
	// lets the Provider pick the matching native SOCKS user without reproducing
	// Go's derivation.
	ApplicationProcessCredentials []config.ApplicationSOCKSCredential `json:"application_process_credentials,omitempty"`
	// DirectExcludedNetworks is the Scenario-compiled, bounded set of private/LAN
	// CIDRs that are deterministically routed to Direct and do not overlap any
	// non-Direct rule or system DNS server, so macOS may exclude them from
	// NETransparentProxyProvider and route them directly on the Underlay.
	DirectExcludedNetworks []config.TransparentProxyRemoteNetwork `json:"direct_excluded_networks,omitempty"`
	// LineOutbounds is a capability map for this exact active ConnectionPlan.
	// It contains no endpoint or credential material and intentionally excludes
	// enabled Lines that the active Scenario did not reference.
	LineOutbounds map[string]string `json:"line_outbounds"`
	// LineRuntimeIdentities is a Provider-memory-only capability identity map.
	// Values are opaque hashes over effective connection parameters (including
	// credentials) and intentionally exclude Line ID/name. They never enter the
	// credential-free ConnectionPlan/ConnectionReport or any diagnostics API.
	LineRuntimeIdentities map[string]string `json:"line_runtime_identities"`
	// SubscriptionOutbounds carries the exact route-visible outbound tags
	// returned by the same generator catalog that built this session's data
	// plane. It is restricted to subscription tasks in this exact
	// ConnectionPlan.
	SubscriptionOutbounds map[string][]string         `json:"subscription_outbounds"`
	RuleSetTags           []string                    `json:"rule_set_tags"`
	AnyConnect            *transparentProxyAnyConnect `json:"anyconnect,omitempty"`
	Tailscale             *transparentProxyTailscale  `json:"tailscale,omitempty"`
}

type transparentProxyRuleSetRefresh struct {
	RuleSetID    string `json:"rule_set_id"`
	URL          string `json:"url"`
	LocalPath    string `json:"local_path"`
	InputFormat  string `json:"input_format"`
	StoredFormat string `json:"stored_format"`
	OutboundTag  string `json:"outbound_tag"`
	ResolverTag  string `json:"resolver_tag"`
}

type pendingNERuleSetRefresh struct {
	RuleSetID    string
	URL          string
	LocalPath    string
	InputFormat  string
	StoredFormat string
	FetchLineID  string
}

type transparentProxyRuleSetBootstrap struct {
	PreflightSessions  []transparentProxyRuleSetBootstrapSession `json:"preflight_sessions,omitempty"`
	BackgroundSessions []transparentProxyRuleSetBootstrapSession `json:"background_sessions,omitempty"`
}

type transparentProxyRuleSetBootstrapSession struct {
	ConfigJSON  string                           `json:"config_json"`
	LineID      string                           `json:"line_id"`
	OutboundTag string                           `json:"outbound_tag"`
	Refreshes   []transparentProxyRuleSetRefresh `json:"refreshes"`
	ReuseActive bool                             `json:"reuse_active"`
	AnyConnect  *transparentProxyAnyConnect      `json:"anyconnect,omitempty"`
	Tailscale   *transparentProxyTailscale       `json:"tailscale,omitempty"`
}

type transparentProxyRuleSetBootstrapGroup struct {
	LineID    string
	Preflight bool
	Refreshes []pendingNERuleSetRefresh
}

type transparentProxyAnyConnect struct {
	LineID        string `json:"line_id"`
	Server        string `json:"server"`
	Username      string `json:"username"`
	Password      string `json:"password"`
	AllowInsecure bool   `json:"allow_insecure"`
}

type transparentProxyTailscale struct {
	IdentityProfileID string `json:"identity_profile_id"`
	EndpointTag       string `json:"endpoint_tag"`
	ExitNode          string `json:"exit_node"`
	MagicDNSEnabled   bool   `json:"magic_dns_enabled"`
	DNSServerTag      string `json:"dns_server_tag,omitempty"`
}

// GenerateConnectionPlan compiles the active Scenario into a side-effect-free,
// credential-free connection checklist. The host calls it before starting the
// Network Extension so planning failures cannot leave session resources behind.
func GenerateConnectionPlan(profileJSON string) (string, error) {
	profile, err := config.ParseRuntimeProfile([]byte(profileJSON))
	if err != nil {
		return "", err
	}
	plan, err := config.BuildConnectionPlan(profile)
	if err != nil {
		return "", err
	}
	encoded, err := json.Marshal(plan)
	if err != nil {
		return "", fmt.Errorf("encode connection plan: %w", err)
	}
	return string(encoded), nil
}

// GenerateNEConfig 供 Swift App 侧调用:把当前 Profile(JSON,字段与 core/config.Profile
// 兼容 —— 即 macOS 版 AppState.buildProfileJSON() 同款格式)转换成 NE 模式的 sing-box
// 配置 JSON,产出结果直接传给 Libbox.Start 的 configJSON 参数。
//
// App 侧调用时机:TunnelManager 在把隧道交给系统拉起之前,用当前 AppState.profile
// 序列化出 profileJSON,连同 AnyConnect 凭据一起写进 App Group 共享存储,供
// PacketTunnelProvider.startTunnel 读取。
//
// vpnServerIP 是 AnyConnect 服务端地址,只在生成器的路由排除逻辑里使用(macOS 场景才
// 有意义);NE 模式下没有系统级路由排除概念,传空字符串即可。
// basePath 是 App Group 共享容器的绝对路径(FileManager
// .containerURL(forSecurityApplicationGroupIdentifier:) 拿到的路径),用于拼
// cache_file 的绝对路径,必须是扩展进程可写的目录。
func GenerateNEConfig(profileJSON string, vpnServerIP string, basePath string) (string, error) {
	profile, err := config.ParseRuntimeProfile([]byte(profileJSON))
	if err != nil {
		return "", err
	}
	data, err := generateNEConfigData(profile, vpnServerIP, basePath, true)
	return string(data), err
}

// GenerateTransparentProxySession 供 macOS Transparent Proxy 扩展调用。
// 返回值只存在于本次 NE start options / 扩展内存中；其中的 AnyConnect 凭据不得写入
// NETunnelProviderProtocol.providerConfiguration、日志或诊断接口。
func GenerateTransparentProxySession(
	profileJSON string,
	basePath string,
	listenPort int,
	socksUsername string,
	socksPassword string,
	underlayInterface string,
	systemDNSJSON string,
) (string, error) {
	return generateTransparentProxySession(
		profileJSON,
		basePath,
		listenPort,
		socksUsername,
		socksPassword,
		underlayInterface,
		systemDNSJSON,
		transparentProxyCapabilityInput{legacyDirectIPv6Available: true},
		nil,
	)
}

// GenerateTransparentProxySessionWithCallback is identical to
// GenerateTransparentProxySession, but reports exact RuleSet preparation
// transitions to the Network Extension transaction journal.
func GenerateTransparentProxySessionWithCallback(
	profileJSON string,
	basePath string,
	listenPort int,
	socksUsername string,
	socksPassword string,
	underlayInterface string,
	systemDNSJSON string,
	callback ConnectionPreparationCallback,
) (string, error) {
	return GenerateTransparentProxySessionWithCapabilitiesAndCallback(
		profileJSON,
		basePath,
		listenPort,
		socksUsername,
		socksPassword,
		underlayInterface,
		systemDNSJSON,
		true,
		callback,
	)
}

// GenerateTransparentProxySessionWithCapabilitiesAndCallback includes
// Provider-measured Direct address-family capability in the immutable session
// generated before system network Commit.
func GenerateTransparentProxySessionWithCapabilitiesAndCallback(
	profileJSON string,
	basePath string,
	listenPort int,
	socksUsername string,
	socksPassword string,
	underlayInterface string,
	systemDNSJSON string,
	directIPv6Available bool,
	callback ConnectionPreparationCallback,
) (string, error) {
	return generateTransparentProxySessionWithCallback(
		profileJSON,
		basePath,
		listenPort,
		socksUsername,
		socksPassword,
		underlayInterface,
		systemDNSJSON,
		transparentProxyCapabilityInput{
			legacyDirectIPv6Available: directIPv6Available,
		},
		callback,
	)
}

// GenerateTransparentProxySessionWithLineCapabilitiesAndCallback accepts the
// transaction's non-Direct Line capabilities as a gomobile-safe JSON object.
// Direct remains an explicit argument for source compatibility with the
// Provider's existing underlay probe and is merged into the same Line map.
func GenerateTransparentProxySessionWithLineCapabilitiesAndCallback(
	profileJSON string,
	basePath string,
	listenPort int,
	socksUsername string,
	socksPassword string,
	underlayInterface string,
	systemDNSJSON string,
	directIPv6Available bool,
	lineCapabilitiesJSON string,
	callback ConnectionPreparationCallback,
) (string, error) {
	lineCapabilities, err := decodeTransparentProxyLineCapabilities(
		lineCapabilitiesJSON,
		directIPv6Available,
	)
	if err != nil {
		return "", err
	}
	return generateTransparentProxySessionWithCallback(
		profileJSON,
		basePath,
		listenPort,
		socksUsername,
		socksPassword,
		underlayInterface,
		systemDNSJSON,
		transparentProxyCapabilityInput{lineCapabilities: lineCapabilities},
		callback,
	)
}

func generateTransparentProxySessionWithCallback(
	profileJSON string,
	basePath string,
	listenPort int,
	socksUsername string,
	socksPassword string,
	underlayInterface string,
	systemDNSJSON string,
	capabilities transparentProxyCapabilityInput,
	callback ConnectionPreparationCallback,
) (string, error) {
	var sink connectionPreparationSink
	if callback != nil {
		sink = func(event connectionPreparationEvent) {
			encoded, err := json.Marshal(event)
			if err == nil {
				callback.OnPreparationEvent(string(encoded))
			}
		}
	}
	return generateTransparentProxySession(
		profileJSON,
		basePath,
		listenPort,
		socksUsername,
		socksPassword,
		underlayInterface,
		systemDNSJSON,
		capabilities,
		sink,
	)
}

// GenerateTransparentProxyRuleSetBootstrap returns isolated acquisition
// sessions for active URL RuleSets. Missing caches are fetched before system
// takeover; stale validated caches are refreshed only after the formal traffic
// session commits. A session carries no Scenario bindings, so its Line can never
// become a user-traffic policy by accident.
func GenerateTransparentProxyRuleSetBootstrap(
	profileJSON string,
	basePath string,
	listenPort int,
	socksUsername string,
	socksPassword string,
	underlayInterface string,
	systemDNSJSON string,
) (string, error) {
	return GenerateTransparentProxyRuleSetBootstrapWithCapabilities(
		profileJSON,
		basePath,
		listenPort,
		socksUsername,
		socksPassword,
		underlayInterface,
		systemDNSJSON,
		true,
	)
}

// GenerateTransparentProxyRuleSetBootstrapWithCapabilities gives isolated
// Direct RuleSet acquisition the same address-family view as the formal
// traffic session prepared for this transaction.
func GenerateTransparentProxyRuleSetBootstrapWithCapabilities(
	profileJSON string,
	basePath string,
	listenPort int,
	socksUsername string,
	socksPassword string,
	underlayInterface string,
	systemDNSJSON string,
	directIPv6Available bool,
) (string, error) {
	profile, err := config.ParseRuntimeProfile([]byte(profileJSON))
	if err != nil {
		return "", err
	}
	scenario := profile.ActiveScenario()
	if scenario == nil {
		return "", fmt.Errorf("no active scenario")
	}
	trafficPlan, err := config.BuildConnectionPlan(profile)
	if err != nil {
		return "", err
	}
	trafficLineOutbounds, err := activeLineOutbounds(profile, trafficPlan)
	if err != nil {
		return "", err
	}
	ruleDir, err := prepareNERuleSetDirectory(basePath)
	if err != nil {
		return "", err
	}
	var systemDNS []string
	if err := json.Unmarshal([]byte(systemDNSJSON), &systemDNS); err != nil {
		return "", fmt.Errorf("decode system DNS snapshot: %w", err)
	}

	groups := make(map[string]*transparentProxyRuleSetBootstrapGroup)
	var groupOrder []string
	seenRules := make(map[string]bool)
	for _, binding := range scenario.Bindings {
		rule := profile.FindRuleSet(binding.RuleSetID)
		if rule == nil || !rule.Enabled || rule.Type != config.RuleSetTypeURL || seenRules[rule.ID] {
			continue
		}
		seenRules[rule.ID] = true
		inputFormat := neRuleSetFormat(rule)
		storedFormat := inputFormat
		if storedFormat == "text" {
			storedFormat = "source"
		}
		localPath := neRuleSetCachePath(
			ruleDir,
			"profile",
			rule.ID,
			rule.URL,
			inputFormat,
			storedFormat,
		)
		_, _, cacheInfo, cacheErr := readValidatedNERuleSet(
			localPath,
			storedFormat,
			maxNERuleSetBytes,
		)
		if cacheErr == nil && time.Since(cacheInfo.ModTime()) <= neRuleSetCacheFreshFor {
			continue
		}
		lineID := rule.EffectiveFetchLineID()
		preflight := cacheErr != nil
		key := fmt.Sprintf("%t\x00%s", preflight, lineID)
		group := groups[key]
		if group == nil {
			group = &transparentProxyRuleSetBootstrapGroup{
				LineID:    lineID,
				Preflight: preflight,
			}
			groups[key] = group
			groupOrder = append(groupOrder, key)
		}
		group.Refreshes = append(group.Refreshes, pendingNERuleSetRefresh{
			RuleSetID:    rule.ID,
			URL:          rule.URL,
			LocalPath:    localPath,
			InputFormat:  inputFormat,
			StoredFormat: storedFormat,
			FetchLineID:  lineID,
		})
	}

	bootstrap := transparentProxyRuleSetBootstrap{}
	for _, key := range groupOrder {
		group := groups[key]
		lineID := group.LineID
		encodedProfile, err := json.Marshal(profile)
		if err != nil {
			return "", fmt.Errorf("encode RuleSet bootstrap profile: %w", err)
		}
		var isolated config.Profile
		if err := json.Unmarshal(encodedProfile, &isolated); err != nil {
			return "", fmt.Errorf("clone RuleSet bootstrap profile: %w", err)
		}
		isolatedScenario := isolated.ActiveScenario()
		if isolatedScenario == nil {
			return "", fmt.Errorf("RuleSet bootstrap scenario is unavailable")
		}
		isolatedScenario.Bindings = nil
		isolatedScenario.DefaultLineID = lineID
		isolatedScenario.DefaultSubscriptionID = ""
		isolated.RuleSets = nil
		isolated.Subscriptions = nil
		plan, err := config.BuildConnectionPlan(&isolated)
		if err != nil {
			return "", err
		}
		data, err := config.GenerateSingBoxTransparentProxyWithCapabilities(
			&isolated,
			listenPort,
			socksUsername,
			socksPassword,
			basePath,
			underlayInterface,
			systemDNS,
			directIPv6Available,
		)
		if err != nil {
			return "", err
		}
		data, err = removeTransparentProxyBootstrapIngress(data)
		if err != nil {
			return "", err
		}
		lineOutbounds, err := activeLineOutbounds(&isolated, plan)
		if err != nil {
			return "", err
		}
		outboundTag := lineOutbounds[lineID]
		if outboundTag == "" {
			return "", fmt.Errorf("RuleSet bootstrap Line has no runtime outbound")
		}
		refreshes, err := transparentProxyRuleSetRefreshes(group.Refreshes, lineOutbounds)
		if err != nil {
			return "", err
		}
		session := transparentProxyRuleSetBootstrapSession{
			ConfigJSON:  string(data),
			LineID:      lineID,
			OutboundTag: outboundTag,
			Refreshes:   refreshes,
			ReuseActive: lineID == "direct" ||
				trafficLineOutbounds[lineID] == outboundTag,
		}
		if line := isolated.ActiveVPNLine(); line != nil {
			if strings.TrimSpace(line.VPNServer) == "" ||
				strings.TrimSpace(line.VPNUsername) == "" ||
				line.VPNPassword == "" {
				return "", fmt.Errorf("RuleSet acquisition AnyConnect credentials are missing")
			}
			session.AnyConnect = &transparentProxyAnyConnect{
				LineID:        line.ID,
				Server:        line.VPNServer,
				Username:      line.VPNUsername,
				Password:      line.VPNPassword,
				AllowInsecure: line.AllowInsecure,
			}
		}
		tailscaleLine, err := config.ActiveTailscaleLine(&isolated)
		if err != nil {
			return "", err
		}
		if tailscaleLine != nil {
			exitNode := strings.TrimSpace(tailscaleLine.TailscaleExitNode)
			if exitNode == "" {
				return "", fmt.Errorf("RuleSet acquisition Tailscale exit node is missing")
			}
			endpointTag := ""
			for _, member := range config.BuildLineRuntimeCatalog(&isolated).Lines {
				if member.ID == tailscaleLine.ID {
					endpointTag = member.Tag
					break
				}
			}
			if endpointTag == "" {
				return "", fmt.Errorf("RuleSet acquisition Tailscale endpoint is missing")
			}
			dnsServerTag := ""
			if tailscaleLine.TailscaleMagicDNS {
				dnsServerTag = config.TailscaleMagicDNSDNSServerTag(endpointTag)
			}
			session.Tailscale = &transparentProxyTailscale{
				IdentityProfileID: config.TailscaleIdentityProfileID(profile, tailscaleLine),
				EndpointTag:       endpointTag,
				ExitNode:          exitNode,
				MagicDNSEnabled:   tailscaleLine.TailscaleMagicDNS,
				DNSServerTag:      dnsServerTag,
			}
		}
		if group.Preflight {
			bootstrap.PreflightSessions = append(bootstrap.PreflightSessions, session)
		} else {
			bootstrap.BackgroundSessions = append(bootstrap.BackgroundSessions, session)
		}
	}
	encoded, err := json.Marshal(bootstrap)
	if err != nil {
		return "", fmt.Errorf("encode RuleSet bootstrap sessions: %w", err)
	}
	return string(encoded), nil
}

func removeTransparentProxyBootstrapIngress(data []byte) ([]byte, error) {
	var document map[string]interface{}
	if err := json.Unmarshal(data, &document); err != nil {
		return nil, fmt.Errorf("decode RuleSet acquisition config: %w", err)
	}
	document["inbounds"] = []interface{}{}
	encoded, err := json.Marshal(document)
	if err != nil {
		return nil, fmt.Errorf("encode RuleSet acquisition config: %w", err)
	}
	return encoded, nil
}

func generateTransparentProxySession(
	profileJSON string,
	basePath string,
	listenPort int,
	socksUsername string,
	socksPassword string,
	underlayInterface string,
	systemDNSJSON string,
	capabilities transparentProxyCapabilityInput,
	progress connectionPreparationSink,
) (string, error) {
	profile, err := config.ParseRuntimeProfile([]byte(profileJSON))
	if err != nil {
		return "", err
	}
	plan, err := config.BuildConnectionPlan(profile)
	if err != nil {
		return "", err
	}
	ruleDir, err := prepareNERuleSetDirectory(basePath)
	if err != nil {
		return "", err
	}
	_, err = materializeNERuleSetsWithRefreshEvents(
		profile,
		basePath,
		nil,
		progress,
	)
	if err != nil {
		return "", err
	}
	var systemDNS []string
	if err := json.Unmarshal([]byte(systemDNSJSON), &systemDNS); err != nil {
		return "", fmt.Errorf("decode system DNS snapshot: %w", err)
	}
	data, err := capabilities.generateConfig(
		profile,
		listenPort,
		socksUsername,
		socksPassword,
		basePath,
		underlayInterface,
		systemDNS,
	)
	if err != nil {
		return "", err
	}
	data, err = materializeGeneratedNERuleSetsWithEvents(
		data,
		ruleDir,
		subscription.FetchStrictBytes,
		progress,
	)
	if err != nil {
		return "", err
	}
	if len(data) > maxNEConfigBytes {
		return "", fmt.Errorf("generated NetworkExtension config exceeds %d-byte limit", maxNEConfigBytes)
	}
	applicationProcessCredentials, err := config.ActiveApplicationSOCKSCredentials(profile, socksUsername)
	if err != nil {
		return "", err
	}
	ruleSetIPInfo := collectTransparentProxyRuleSetIPInfo(profile, data)
	directExcludedNetworks, err := config.ComputeTransparentProxyDirectExcludedNetworksWithRuleSetInfo(
		profile,
		systemDNS,
		underlayLocalSubnetsResolver(underlayInterface),
		ruleSetIPInfo,
	)
	if err != nil {
		return "", err
	}

	session := transparentProxySession{
		ConfigJSON:                    string(data),
		Plan:                          plan,
		ApplicationProcessCredentials: applicationProcessCredentials,
		DirectExcludedNetworks:        directExcludedNetworks,
	}
	session.LineOutbounds, err = activeLineOutbounds(profile, plan)
	if err != nil {
		return "", err
	}
	session.LineRuntimeIdentities, err = activeLineRuntimeIdentities(
		profile,
		plan,
	)
	if err != nil {
		return "", err
	}
	session.SubscriptionOutbounds, err = activeSubscriptionOutbounds(profile, plan)
	if err != nil {
		return "", err
	}
	session.RuleSetTags, err = activeRouteRuleSetTags(data)
	if err != nil {
		return "", err
	}
	if line := profile.ActiveVPNLine(); line != nil {
		if strings.TrimSpace(line.VPNServer) == "" {
			return "", fmt.Errorf("AnyConnect server is missing")
		}
		if strings.TrimSpace(line.VPNUsername) == "" || line.VPNPassword == "" {
			return "", fmt.Errorf("AnyConnect credentials are missing")
		}
		session.AnyConnect = &transparentProxyAnyConnect{
			LineID:        line.ID,
			Server:        line.VPNServer,
			Username:      line.VPNUsername,
			Password:      line.VPNPassword,
			AllowInsecure: line.AllowInsecure,
		}
	}
	tailscaleLine, err := config.ActiveTailscaleLine(profile)
	if err != nil {
		return "", err
	}
	if tailscaleLine != nil {
		exitNode := strings.TrimSpace(tailscaleLine.TailscaleExitNode)
		if exitNode == "" {
			return "", fmt.Errorf("Tailscale exit node is missing")
		}
		var endpointTag string
		for _, member := range config.BuildLineRuntimeCatalog(profile).Lines {
			if member.ID == tailscaleLine.ID {
				endpointTag = member.Tag
				break
			}
		}
		if endpointTag == "" {
			return "", fmt.Errorf("Tailscale runtime endpoint is missing")
		}
		dnsServerTag := ""
		if tailscaleLine.TailscaleMagicDNS {
			dnsServerTag = config.TailscaleMagicDNSDNSServerTag(endpointTag)
		}
		session.Tailscale = &transparentProxyTailscale{
			IdentityProfileID: config.TailscaleIdentityProfileID(profile, tailscaleLine),
			EndpointTag:       endpointTag,
			ExitNode:          exitNode,
			MagicDNSEnabled:   tailscaleLine.TailscaleMagicDNS,
			DNSServerTag:      dnsServerTag,
		}
	}
	encoded, err := json.Marshal(session)
	if err != nil {
		return "", fmt.Errorf("encode Transparent Proxy session: %w", err)
	}
	return string(encoded), nil
}

func activeLineOutbounds(
	profile *config.Profile,
	plan *config.ConnectionPlan,
) (map[string]string, error) {
	runtimeTags := make(map[string]string)
	for _, member := range config.BuildLineRuntimeCatalog(profile).Lines {
		runtimeTags[member.ID] = member.Tag
	}

	active := make(map[string]string)
	for _, task := range plan.Tasks {
		if task.Kind != config.ConnectionTaskLine {
			continue
		}
		lineID := strings.TrimSpace(task.ResourceID)
		if lineID == "" {
			return nil, fmt.Errorf("active Line capability is missing an ID")
		}
		tag := runtimeTags[lineID]
		if task.ResourceType == string(config.LineTypeDirect) {
			// BuildConnectionPlan may synthesize the built-in Direct Line when
			// the Profile omits it, so it is not necessarily in the full catalog.
			tag = "direct"
		}
		if tag == "" {
			return nil, fmt.Errorf("active Line %q has no runtime outbound", lineID)
		}
		if existing, loaded := active[lineID]; loaded && existing != tag {
			return nil, fmt.Errorf("active Line %q has conflicting runtime outbounds", lineID)
		}
		active[lineID] = tag
	}
	return active, nil
}

const lineRuntimeIdentityPrefix = "line-runtime-v1:"

var (
	lineRuntimeIdentityKeyOnce sync.Once
	lineRuntimeIdentityKey     [sha256.Size]byte
	lineRuntimeIdentityKeyErr  error
)

type lineRuntimeIdentityMaterial struct {
	ProfileID     string          `json:"profile_id,omitempty"`
	NativeOptions json.RawMessage `json:"native_options,omitempty"`
	Type          config.LineType `json:"type"`
	Configuration interface{}     `json:"configuration,omitempty"`
}

// activeLineRuntimeIdentities derives reuse identities from the same active
// Line task closure used by ConnectionPlan. The digest is keyed by a random
// process-local secret, so even accidental disclosure cannot be used as a
// stable credential verifier outside the Provider process. It does not use
// Line ID as input:
// renaming/reordering a Line or moving identical connection parameters to a new
// ID must not force a protocol reconnect. Conversely, every effective dial,
// authentication and transport field is included so a changed capability can
// never borrow the old live session.
func activeLineRuntimeIdentities(
	profile *config.Profile,
	plan *config.ConnectionPlan,
) (map[string]string, error) {
	identities := make(map[string]string)
	for _, task := range plan.Tasks {
		if task.Kind != config.ConnectionTaskLine {
			continue
		}
		lineID := strings.TrimSpace(task.ResourceID)
		if lineID == "" {
			return nil, fmt.Errorf("active Line identity is missing an ID")
		}
		line := profile.FindLine(lineID)
		if task.ResourceType == string(config.LineTypeDirect) && (line == nil || lineID == "direct") {
			line = &config.Line{Type: config.LineTypeDirect, Enabled: true}
		}
		if line == nil || !line.Enabled {
			return nil, fmt.Errorf(
				"active Line %q has no runtime identity",
				lineID,
			)
		}
		identity, err := lineRuntimeIdentity(profile, line)
		if err != nil {
			return nil, fmt.Errorf(
				"active Line %q runtime identity: %w",
				lineID,
				err,
			)
		}
		identities[lineID] = identity
	}
	return identities, nil
}

func lineRuntimeIdentity(
	profile *config.Profile,
	line *config.Line,
) (string, error) {
	if profile == nil || line == nil {
		return "", fmt.Errorf("Line is unavailable")
	}
	identityProfileID := profile.ID
	if line.IdentityProfileID != "" {
		identityProfileID = line.IdentityProfileID
	}
	material := lineRuntimeIdentityMaterial{Type: line.Type, ProfileID: identityProfileID, NativeOptions: line.NativeOptions}
	switch line.Type {
	case config.LineTypeSelector, config.LineTypeURLTest:
		material.Configuration = config.GroupLineOutbounds(profile, line.ID)
	case config.LineTypeDirect:
		material.Configuration = struct{}{}
	case config.LineTypeVPN:
		material.Configuration = struct {
			Server        string `json:"server"`
			Username      string `json:"username"`
			Password      string `json:"password"`
			AllowInsecure bool   `json:"allow_insecure"`
		}{
			Server:        line.VPNServer,
			Username:      line.VPNUsername,
			Password:      line.VPNPassword,
			AllowInsecure: line.AllowInsecure,
		}
	case config.LineTypeTrojan:
		material.Configuration = struct {
			Server        string `json:"server"`
			Port          int    `json:"port"`
			Password      string `json:"password"`
			SNI           string `json:"sni"`
			AllowInsecure bool   `json:"allow_insecure"`
			TFO           bool   `json:"tfo"`
			UDP           bool   `json:"udp"`
		}{
			Server:        line.TrojanServer,
			Port:          line.TrojanPort,
			Password:      line.TrojanPassword,
			SNI:           line.TrojanSNI,
			AllowInsecure: line.AllowInsecure,
			TFO:           line.TFO,
			UDP:           line.UDP,
		}
	case config.LineTypeShadowsocks:
		material.Configuration = struct {
			Server   string `json:"server"`
			Port     int    `json:"port"`
			Method   string `json:"method"`
			Password string `json:"password"`
			TFO      bool   `json:"tfo"`
			UDP      bool   `json:"udp"`
		}{
			Server:   line.SSServer,
			Port:     line.SSPort,
			Method:   line.SSMethod,
			Password: line.SSPass,
			TFO:      line.TFO,
			UDP:      line.UDP,
		}
	case config.LineTypeVMess:
		material.Configuration = struct {
			Server string `json:"server"`
			Port   int    `json:"port"`
			UUID   string `json:"uuid"`
			AltID  int    `json:"alter_id"`
			TFO    bool   `json:"tfo"`
			UDP    bool   `json:"udp"`
		}{
			Server: line.VMessServer,
			Port:   line.VMessPort,
			UUID:   line.VMessUUID,
			AltID:  line.VMessAltID,
			TFO:    line.TFO,
			UDP:    line.UDP,
		}
	case config.LineTypeAnyTLS:
		material.Configuration = struct {
			Server                   string   `json:"server"`
			Port                     int      `json:"port"`
			Password                 string   `json:"password"`
			SNI                      string   `json:"sni"`
			ClientFingerprint        string   `json:"client_fingerprint"`
			ALPN                     []string `json:"alpn"`
			IdleSessionCheckInterval int      `json:"idle_session_check_interval"`
			IdleSessionTimeout       int      `json:"idle_session_timeout"`
			MinIdleSession           int      `json:"min_idle_session"`
			AllowInsecure            bool     `json:"allow_insecure"`
		}{
			Server:                   line.AnyTLSServer,
			Port:                     line.AnyTLSPort,
			Password:                 line.AnyTLSPassword,
			SNI:                      line.AnyTLSSNI,
			ClientFingerprint:        line.AnyTLSClientFingerprint,
			ALPN:                     line.AnyTLSALPN,
			IdleSessionCheckInterval: line.AnyTLSIdleSessionCheckInterval,
			IdleSessionTimeout:       line.AnyTLSIdleSessionTimeout,
			MinIdleSession:           line.AnyTLSMinIdleSession,
			AllowInsecure:            line.AllowInsecure,
		}
	case config.LineTypeTailscale:
		hostname := profile.Tailscale.Hostname
		if line.IdentityHostname != "" {
			hostname = line.IdentityHostname
		}
		material.Configuration = struct {
			Hostname string `json:"hostname"`
			ExitNode string `json:"exit_node"`
			MagicDNS bool   `json:"magic_dns"`
		}{
			Hostname: hostname,
			ExitNode: line.TailscaleExitNode,
			MagicDNS: line.TailscaleMagicDNS,
		}
	case config.LineTypeWireGuard:
		endpoint, err := config.BuildWireGuardEndpoint(line)
		if err != nil {
			return "", err
		}
		delete(endpoint, "tag")
		material.ProfileID = ""
		material.Configuration = map[string]any{"endpoint": endpoint, "dns": line.WGDNS}
	default:
		return "", fmt.Errorf("unsupported Line type %q", line.Type)
	}
	return opaqueLineRuntimeIdentity(material)
}

func opaqueLineRuntimeIdentity(material interface{}) (string, error) {
	encoded, err := json.Marshal(material)
	if err != nil {
		return "", err
	}
	lineRuntimeIdentityKeyOnce.Do(func() {
		_, lineRuntimeIdentityKeyErr = rand.Read(lineRuntimeIdentityKey[:])
	})
	if lineRuntimeIdentityKeyErr != nil {
		return "", fmt.Errorf("initialize Line runtime identity key: %w", lineRuntimeIdentityKeyErr)
	}
	digest := hmac.New(sha256.New, lineRuntimeIdentityKey[:])
	_, _ = digest.Write(encoded)
	return lineRuntimeIdentityPrefix + hex.EncodeToString(digest.Sum(nil)), nil
}

func transparentProxyRuleSetRefreshes(
	pending []pendingNERuleSetRefresh,
	lineOutbounds map[string]string,
) ([]transparentProxyRuleSetRefresh, error) {
	refreshes := make([]transparentProxyRuleSetRefresh, 0, len(pending))
	for _, item := range pending {
		outboundTag := lineOutbounds[item.FetchLineID]
		if outboundTag == "" {
			return nil, fmt.Errorf(
				"rule set %q update Line has no runtime outbound",
				item.RuleSetID,
			)
		}
		resolverTag := "proxy-dns-" + outboundTag
		if outboundTag == "direct" {
			resolverTag = config.TransparentNativeDNSTag
		}
		refreshes = append(refreshes, transparentProxyRuleSetRefresh{
			RuleSetID:    item.RuleSetID,
			URL:          item.URL,
			LocalPath:    item.LocalPath,
			InputFormat:  item.InputFormat,
			StoredFormat: item.StoredFormat,
			OutboundTag:  outboundTag,
			ResolverTag:  resolverTag,
		})
	}
	return refreshes, nil
}

func activeSubscriptionOutbounds(
	profile *config.Profile,
	plan *config.ConnectionPlan,
) (map[string][]string, error) {
	if profile == nil {
		return nil, fmt.Errorf("active Subscription capability profile is missing")
	}
	if plan == nil {
		return nil, fmt.Errorf("active Subscription capability plan is missing")
	}

	runtimeTags := make(map[string][]string)
	conflictingRuntimeTags := make(map[string]bool)
	for _, subscription := range config.BuildSubscriptionRuntimeCatalog(
		profile,
		config.PlatformTransparentProxy,
	).Subscriptions {
		subscriptionID := strings.TrimSpace(subscription.ID)
		if subscriptionID == "" {
			continue
		}
		tags := append([]string(nil), subscription.ReadinessTags...)
		if existing, loaded := runtimeTags[subscriptionID]; loaded &&
			!reflect.DeepEqual(existing, tags) {
			conflictingRuntimeTags[subscriptionID] = true
			continue
		}
		runtimeTags[subscriptionID] = tags
	}

	active := make(map[string][]string)
	for _, task := range plan.Tasks {
		if task.Kind != config.ConnectionTaskSubscription {
			continue
		}
		subscriptionID := strings.TrimSpace(task.ResourceID)
		if subscriptionID == "" {
			return nil, fmt.Errorf("active Subscription capability is missing an ID")
		}
		if conflictingRuntimeTags[subscriptionID] {
			return nil, fmt.Errorf(
				"active Subscription %q has conflicting runtime outbounds",
				subscriptionID,
			)
		}
		tags := runtimeTags[subscriptionID]
		if len(tags) == 0 {
			return nil, fmt.Errorf(
				"active Subscription %q has no runtime outbound",
				subscriptionID,
			)
		}
		if existing, loaded := active[subscriptionID]; loaded &&
			!reflect.DeepEqual(existing, tags) {
			return nil, fmt.Errorf(
				"active Subscription %q has conflicting runtime outbounds",
				subscriptionID,
			)
		}
		active[subscriptionID] = append([]string(nil), tags...)
	}
	return active, nil
}

func activeRouteRuleSetTags(configJSON []byte) ([]string, error) {
	var document struct {
		Route struct {
			RuleSets []struct {
				Tag string `json:"tag"`
			} `json:"rule_set"`
		} `json:"route"`
	}
	if err := json.Unmarshal(configJSON, &document); err != nil {
		return nil, fmt.Errorf("decode active rule-set capabilities: %w", err)
	}
	tags := make([]string, 0, len(document.Route.RuleSets))
	seen := make(map[string]bool)
	for _, ruleSet := range document.Route.RuleSets {
		tag := strings.TrimSpace(ruleSet.Tag)
		if tag == "" || seen[tag] {
			continue
		}
		seen[tag] = true
		tags = append(tags, tag)
	}
	return tags, nil
}

// neSession is the switch-capable form of GenerateNEConfig. Besides the
// sing-box configuration it carries the opaque Line runtime identities that
// let a Packet Tunnel Provider start pool-owned AnyConnect / Tailscale
// capabilities and later borrow them from a staged Scenario switch.
//
// The identities are Provider-memory-only: the host may keep the whole
// session in the shared Keychain beside the on-demand start envelope, but it
// must never log them or put them into diagnostics.
type neSession struct {
	ConfigJSON            string                           `json:"config_json"`
	LineRuntimeIdentities map[string]string                `json:"line_runtime_identities"`
	AnyConnect            *neSessionLine                   `json:"anyconnect,omitempty"`
	Tailscale             *neSessionLine                   `json:"tailscale,omitempty"`
	RuleSetRefreshes      []transparentProxyRuleSetRefresh `json:"rule_set_refreshes,omitempty"`
}

// neSessionLine names the single AnyConnect or Tailscale Line used by the
// active Scenario. Credentials stay with the host's existing start contract.
type neSessionLine struct {
	LineID          string `json:"line_id"`
	RuntimeIdentity string `json:"runtime_identity"`
}

// GenerateNESession compiles the active Scenario like GenerateNEConfig and
// returns a JSON neSession. iOS uses it for every start so that the running
// generation's Line capabilities are reusable by a later in-tunnel switch.
func GenerateNESession(profileJSON string, vpnServerIP string, basePath string) (string, error) {
	return generateNESession(profileJSON, vpnServerIP, basePath, true)
}

// GenerateCachedNESession prepares a switch while the old tunnel carries traffic.
// Only previously validated caches may be read from the host in this state.
func GenerateCachedNESession(profileJSON, vpnServerIP, basePath string) (string, error) {
	return generateNESession(profileJSON, vpnServerIP, basePath, false)
}

func generateNESession(profileJSON, vpnServerIP, basePath string, allowDownload bool) (string, error) {
	profile, err := config.ParseRuntimeProfile([]byte(profileJSON))
	if err != nil {
		return "", err
	}
	data, pendingRefreshes, err := generateNEConfigDataWithRefreshes(profile, vpnServerIP, basePath, allowDownload)
	if err != nil {
		return "", err
	}
	plan, err := config.BuildConnectionPlan(profile)
	if err != nil {
		return "", err
	}
	identities, err := activeLineRuntimeIdentities(profile, plan)
	if err != nil {
		return "", err
	}
	lineOutbounds, err := activeLineOutbounds(profile, plan)
	if err != nil {
		return "", err
	}
	session := neSession{
		ConfigJSON:            string(data),
		LineRuntimeIdentities: identities,
		RuleSetRefreshes:      neRuleSetRefreshes(profile, pendingRefreshes, lineOutbounds),
	}
	lineFor := func(lineID string) (*neSessionLine, error) {
		identity := identities[lineID]
		if identity == "" {
			return nil, fmt.Errorf("active Line %q has no runtime identity", lineID)
		}
		return &neSessionLine{LineID: lineID, RuntimeIdentity: identity}, nil
	}
	if line := profile.ActiveVPNLine(); line != nil {
		if session.AnyConnect, err = lineFor(line.ID); err != nil {
			return "", err
		}
	}
	tailscaleLine, err := config.ActiveTailscaleLine(profile)
	if err != nil {
		return "", err
	}
	if tailscaleLine != nil {
		if session.Tailscale, err = lineFor(tailscaleLine.ID); err != nil {
			return "", err
		}
	}
	encoded, err := json.Marshal(session)
	if err != nil {
		return "", fmt.Errorf("encode NetworkExtension session: %w", err)
	}
	return string(encoded), nil
}

// GenerateAndroidConfig accepts network facts and reads validated offline caches.
// Network preparation requires Libbox.PrepareAndroidConfig and its protector.
func GenerateAndroidConfig(profileJSON, systemDNSJSON, basePath string) (string, error) {
	var servers []string
	if err := json.Unmarshal([]byte(systemDNSJSON), &servers); err != nil {
		return "", fmt.Errorf("invalid system DNS snapshot")
	}
	return generatePacketTunnelConfigWithFetcher(profileJSON, basePath, func(profile *config.Profile) ([]byte, error) {
		return config.GenerateSingBoxAndroid(profile, basePath, servers)
	}, nil)
}

func generatePacketTunnelConfigWithFetcher(profileJSON, basePath string, generate func(*config.Profile) ([]byte, error), fetch neRuleSetFetcher) (string, error) {
	profile, err := config.ParseRuntimeProfile([]byte(profileJSON))
	if err != nil {
		return "", err
	}
	data, err := generatePacketTunnelConfigData(profile, basePath, generate, func(*config.RuleSet) neRuleSetFetcher { return fetch }, fetch)
	return string(data), err
}

func generateNEConfigData(profile *config.Profile, vpnServerIP, basePath string, allowDownload bool) ([]byte, error) {
	data, _, err := generateNEConfigDataWithRefreshes(profile, vpnServerIP, basePath, allowDownload)
	return data, err
}

func generateNEConfigDataWithRefreshes(profile *config.Profile, vpnServerIP, basePath string, allowDownload bool) ([]byte, []pendingNERuleSetRefresh, error) {
	var direct neRuleSetFetcher
	if allowDownload {
		direct = subscription.FetchStrictBytes
	}
	fetchForRule := func(rule *config.RuleSet) neRuleSetFetcher {
		lineID := rule.EffectiveFetchLineID()
		if !allowDownload || lineID == "direct" {
			return direct
		}
		return func(url string, limit int64) ([]byte, error) {
			return fetchAppleColdRule(profile, lineID, basePath, url, limit)
		}
	}
	return generatePacketTunnelConfigDataWithRefreshes(profile, basePath, func(profile *config.Profile) ([]byte, error) {
		return config.GenerateSingBoxFor(profile, 0, vpnServerIP, config.PlatformNE, basePath)
	}, fetchForRule, direct)
}

func generatePacketTunnelConfigData(profile *config.Profile, basePath string, generate func(*config.Profile) ([]byte, error), fetchForRule func(*config.RuleSet) neRuleSetFetcher, fetch neRuleSetFetcher) ([]byte, error) {
	data, _, err := generatePacketTunnelConfigDataWithRefreshes(profile, basePath, generate, fetchForRule, fetch)
	return data, err
}

func generatePacketTunnelConfigDataWithRefreshes(profile *config.Profile, basePath string, generate func(*config.Profile) ([]byte, error), fetchForRule func(*config.RuleSet) neRuleSetFetcher, fetch neRuleSetFetcher) ([]byte, []pendingNERuleSetRefresh, error) {
	if slices.ContainsFunc(profile.Lines, func(line config.Line) bool { return line.Type == config.LineTypeWireGuard }) {
		// Refuse traffic or fetch dependencies before reading the cache or
		// invoking an independent RuleSet download for the Packet Tunnel.
		plan, err := config.BuildConnectionPlan(profile)
		if err != nil {
			return nil, nil, err
		}
		for _, task := range plan.Tasks {
			if task.Kind == config.ConnectionTaskLine && task.ResourceType == string(config.LineTypeWireGuard) {
				return nil, nil, fmt.Errorf("active WireGuard lines require macOS Transparent Proxy")
			}
		}
	}
	ruleDir, err := prepareNERuleSetDirectory(basePath)
	if err != nil {
		return nil, nil, err
	}
	pendingRefreshes, err := materializeNERuleSetsWithFetchForRule(profile, basePath, fetchForRule, nil)
	if err != nil {
		return nil, nil, err
	}
	// socksPort 在 NE 模式下不生效(vpn 出口固定用自研 type:"vpn",见
	// generator.go 里的 NetworkExtension 分支),这里固定传 0。
	data, err := generate(profile)
	if err != nil {
		return nil, nil, err
	}
	data, err = materializeGeneratedNERuleSets(data, ruleDir, fetch)
	if err != nil {
		return nil, nil, err
	}
	if len(data) > maxNEConfigBytes {
		return nil, nil, fmt.Errorf("generated NetworkExtension config exceeds %d-byte limit", maxNEConfigBytes)
	}
	return data, pendingRefreshes, nil
}

// neRuleSetRefreshes maps stale validated NE caches onto active session
// outbounds and resolvers for post-connect RefreshRuleSet calls. Refreshes
// whose FetchLineID is not present in the active Scenario's outbounds are
// omitted rather than diverted to another Line.
func neRuleSetRefreshes(
	profile *config.Profile,
	pending []pendingNERuleSetRefresh,
	lineOutbounds map[string]string,
) []transparentProxyRuleSetRefresh {
	if len(pending) == 0 {
		return nil
	}
	refreshes := make([]transparentProxyRuleSetRefresh, 0, len(pending))
	for _, item := range pending {
		outboundTag := lineOutbounds[item.FetchLineID]
		if outboundTag == "" && item.FetchLineID == "direct" {
			outboundTag = "direct"
		}
		if outboundTag == "" {
			continue
		}
		resolverTag, _ := config.NEResolverForOutbound(profile, outboundTag, config.MobileDirectDNSTag)
		refreshes = append(refreshes, transparentProxyRuleSetRefresh{
			RuleSetID:    item.RuleSetID,
			URL:          item.URL,
			LocalPath:    item.LocalPath,
			InputFormat:  item.InputFormat,
			StoredFormat: item.StoredFormat,
			OutboundTag:  outboundTag,
			ResolverTag:  resolverTag,
		})
	}
	if len(refreshes) == 0 {
		return nil
	}
	return refreshes
}

// GenerateAndroidTailscaleSetupConfig uses the same compiler-owned Direct DNS
// bootstrap as Android data sessions, with no TUN or plaintext local resolver.
func GenerateAndroidTailscaleSetupConfig(profileJSON, lineID, systemDNSJSON, basePath string) (string, error) {
	setup, err := GenerateTailscaleSetupConfig(profileJSON, lineID, basePath)
	if err != nil {
		return "", err
	}
	var servers []string
	if err = json.Unmarshal([]byte(systemDNSJSON), &servers); err != nil {
		return "", fmt.Errorf("invalid system DNS snapshot")
	}
	direct := &config.Profile{Lines: []config.Line{{ID: "direct", Type: config.LineTypeDirect, Enabled: true}}, Scenarios: []config.Scenario{{ID: "setup", DefaultLineID: "direct"}}, ActiveScenarioID: "setup"}
	data, err := config.GenerateSingBoxAndroid(direct, "", servers)
	if err != nil {
		return "", err
	}
	var source, target map[string]json.RawMessage
	if err = json.Unmarshal(data, &source); err != nil {
		return "", err
	}
	if err = json.Unmarshal([]byte(setup), &target); err != nil {
		return "", err
	}
	target["dns"] = source["dns"]
	target["route"] = source["route"]
	data, err = json.Marshal(target)
	return string(data), err
}

// GenerateTailscaleSetupConfig 生成主 App 登录和发现节点所需的最小配置。
// 它只启动指定 Tailscale endpoint，不创建 TUN，也不启用该线路的出口节点或路由。
func GenerateTailscaleSetupConfig(profileJSON string, lineID string, basePath string) (string, error) {
	return GenerateTailscaleSetupConfigWithAuthKey(profileJSON, lineID, basePath, "")
}

// GenerateTailscaleSetupConfigWithAuthKey 只为一次显式注册请求加入瞬时 Auth Key。
// 调用方不得把 key 写回 Profile；返回配置也只能存在于限时 setup session 的内存中。
func GenerateTailscaleSetupConfigWithAuthKey(profileJSON string, lineID string, basePath string, authKey string) (string, error) {
	profile, err := config.ParseRuntimeProfile([]byte(profileJSON))
	if err != nil {
		return "", err
	}
	lineID = strings.TrimSpace(lineID)
	if lineID == "" {
		return "", fmt.Errorf("Tailscale line is missing")
	}
	line := profile.FindLine(lineID)
	if line == nil {
		return "", fmt.Errorf("Tailscale line is missing")
	}
	if line.Type != config.LineTypeTailscale {
		return "", fmt.Errorf("line is not a Tailscale line")
	}
	identityProfile := &config.Profile{ID: config.TailscaleIdentityProfileID(profile, line)}
	basePath, err = config.ProfileDataPath(identityProfile, basePath)
	if err != nil {
		return "", err
	}
	if basePath == "" || !filepath.IsAbs(basePath) {
		return "", fmt.Errorf("shared Tailscale state directory is unavailable")
	}
	authKey = strings.TrimSpace(authKey)
	if len(authKey) > 4096 {
		return "", fmt.Errorf("Tailscale Auth Key is too long")
	}
	setupLine := *line
	setupLine.Enabled = true

	endpoint := map[string]interface{}{
		"type":             "tailscale",
		"tag":              "tailscale-" + setupLine.ID,
		"state_directory":  config.TailscaleStateDirectory(basePath),
		"system_interface": false,
		"accept_routes":    false,
		// 与 buildTailscaleEndpoint 保持同一身份语义：state 全局单份、
		// 设备名来自全局身份、常驻节点（ephemeral 会在会话切换时丢身份）。
	}
	hostname := line.IdentityHostname
	if hostname == "" {
		hostname = profile.Tailscale.Hostname
	}
	if hostname != "" {
		endpoint["hostname"] = hostname
	}
	if authKey != "" {
		endpoint["auth_key"] = authKey
	}
	document := map[string]interface{}{
		"log": map[string]interface{}{
			"disabled": true,
		},
		"dns": map[string]interface{}{
			"servers": []map[string]interface{}{{
				"type": "local",
				"tag":  "xdial-setup-system-dns",
			}},
			"final": "xdial-setup-system-dns",
		},
		"endpoints": []map[string]interface{}{endpoint},
		"inbounds":  []interface{}{},
		"outbounds": []map[string]interface{}{{
			"type": "direct",
			"tag":  "direct",
		}},
		"route": map[string]interface{}{
			"final":                   "direct",
			"default_domain_resolver": "xdial-setup-system-dns",
		},
	}
	data, err := json.Marshal(document)
	if err != nil {
		return "", fmt.Errorf("encode Tailscale setup config: %w", err)
	}
	return string(data), nil
}

func prepareNERuleSetDirectory(basePath string) (string, error) {
	if basePath == "" || !filepath.IsAbs(basePath) {
		return "", fmt.Errorf("shared rule-set directory is unavailable")
	}
	ruleDir := filepath.Join(basePath, "xdial-rule-sets")
	// 这里保存的是按“规则身份 + 原始 URL + 格式”寻址、且已经完成语义校验的
	// last-known-good 副本。不能在每次生成前清空：Underlay 变化时，当前网络可能正好
	// 无法访问远程规则源；若启动强依赖再次下载，XDial 会在接管流量前自锁。
	//
	// 旧文件不会自动参与配置。只有本次活动 Scenario 明确引用、缓存键完全匹配并再次通过
	// 内容校验的文件才会被写进生成结果。
	if err := os.MkdirAll(ruleDir, 0o700); err != nil {
		return "", fmt.Errorf("prepare local rule-set directory: %w", err)
	}
	return ruleDir, nil
}

// materializeNERuleSets 在系统路由切入扩展前，由 App 进程严格下载活动场景引用的
// 远程规则并写入 App Group。扩展只读本地文件，不再让 sing-box 自行跟随未校验的
// URL/重定向，从而封住 localhost、内网地址和 DNS rebinding 通道。
func materializeNERuleSets(profile *config.Profile, basePath string, fetch neRuleSetFetcher) error {
	_, err := materializeNERuleSetsWithRefreshEvents(profile, basePath, fetch, nil)
	return err
}

func materializeNERuleSetsWithEvents(
	profile *config.Profile,
	basePath string,
	fetch neRuleSetFetcher,
	progress connectionPreparationSink,
) error {
	_, err := materializeNERuleSetsWithRefreshEvents(profile, basePath, fetch, progress)
	return err
}

func materializeNERuleSetsWithRefreshEvents(
	profile *config.Profile,
	basePath string,
	fetch neRuleSetFetcher,
	progress connectionPreparationSink,
) ([]pendingNERuleSetRefresh, error) {
	return materializeNERuleSetsWithFetchForRule(profile, basePath, func(*config.RuleSet) neRuleSetFetcher { return fetch }, progress)
}

func materializeNERuleSetsWithFetchForRule(profile *config.Profile, basePath string, fetchForRule func(*config.RuleSet) neRuleSetFetcher, progress connectionPreparationSink) ([]pendingNERuleSetRefresh, error) {
	scenario := profile.ActiveScenario()
	if scenario == nil {
		return nil, fmt.Errorf("no active scenario")
	}

	type activeRuleSet struct {
		rule    *config.RuleSet
		binding config.RuleBinding
	}
	var rules []activeRuleSet
	seen := make(map[string]bool)
	for _, binding := range scenario.Bindings {
		rule := profile.FindRuleSet(binding.RuleSetID)
		if rule == nil || !rule.Enabled || rule.Type != config.RuleSetTypeURL || seen[rule.ID] {
			continue
		}
		seen[rule.ID] = true
		rules = append(rules, activeRuleSet{rule: rule, binding: binding})
	}
	if len(rules) == 0 {
		return nil, nil
	}
	if basePath == "" || !filepath.IsAbs(basePath) {
		return nil, fmt.Errorf("shared rule-set directory is unavailable")
	}

	ruleDir := filepath.Join(basePath, "xdial-rule-sets")
	if err := os.MkdirAll(ruleDir, 0o700); err != nil {
		return nil, fmt.Errorf("prepare local rule-set directory: %w", err)
	}

	remaining := maxNERuleSetBytes
	var pendingRefreshes []pendingNERuleSetRefresh
	for _, active := range rules {
		rule := active.rule
		taskID := "rule-set:" + rule.ID
		emitConnectionPreparation(
			progress,
			connectionPreparationEvent{
				TaskID: taskID,
				State:  "running",
			},
		)
		if strings.TrimSpace(rule.URL) == "" {
			emitConnectionPreparationFailure(
				progress,
				taskID,
				"rule-set-address-missing",
			)
			return nil, fmt.Errorf("remote rule set is missing an address")
		}
		originalURL := rule.URL
		originalFormat := neRuleSetFormat(rule)
		storedFormat := originalFormat
		if storedFormat == "text" {
			storedFormat = "source"
		}
		localPath := neRuleSetCachePath(
			ruleDir,
			"profile",
			rule.ID,
			originalURL,
			originalFormat,
			storedFormat,
		)
		content, matchKind, cachedInfo, cachedErr := readValidatedNERuleSet(
			localPath,
			storedFormat,
			remaining,
		)
		if cachedErr == nil && time.Since(cachedInfo.ModTime()) > neRuleSetCacheFreshFor {
			pendingRefreshes = append(pendingRefreshes, pendingNERuleSetRefresh{
				RuleSetID:    rule.ID,
				URL:          originalURL,
				LocalPath:    localPath,
				InputFormat:  originalFormat,
				StoredFormat: storedFormat,
				FetchLineID:  rule.EffectiveFetchLineID(),
			})
		}
		if cachedErr != nil {
			fetch := fetchForRule(rule)
			if fetch == nil {
				emitConnectionPreparationFailure(
					progress,
					taskID,
					"rule-set-unavailable",
				)
				return nil, redactedFailure{fmt.Sprintf("rule set %q is unavailable and has no valid local copy", rule.ID), errNERuleCacheMiss}
			}
			var fetchErr error
			content, matchKind, fetchErr = loadOrFetchNERuleSet(
				localPath,
				storedFormat,
				remaining,
				func(limit int64) ([]byte, error) {
					fetched, fetchErr := fetch(originalURL, limit)
					if fetchErr != nil {
						return nil, fetchErr
					}
					if originalFormat == "text" {
						converted, convertErr := convertTextRuleSet(fetched)
						if convertErr != nil {
							return nil, fmt.Errorf("remote text rule set is invalid")
						}
						return converted, nil
					}
					return fetched, nil
				},
			)
			if fetchErr != nil {
				emitConnectionPreparationFailure(
					progress,
					taskID,
					"rule-set-unavailable",
				)
				return nil, redactedFailure{fmt.Sprintf("rule set %q is unavailable and has no valid local copy", rule.ID), fetchErr}
			}
		}
		if cachedErr != nil && len(content) == 0 {
			emitConnectionPreparationFailure(
				progress,
				taskID,
				"rule-set-unavailable",
			)
			return nil, fmt.Errorf("rule set %q is unavailable and has no valid local copy", rule.ID)
		}
		remaining -= int64(len(content))
		rule.URL = "file://" + localPath
		rule.Format = storedFormat
		rule.RuntimeMatchKind = matchKind
		emitConnectionPreparation(
			progress,
			connectionPreparationEvent{
				TaskID: taskID,
				State:  "ready",
			},
		)
	}
	return pendingRefreshes, nil
}

// loadOrFetchNERuleSet is the cold-cache primitive. Warm-cache startup is handled
// before this function so even an expired validated copy never blocks connection.
func loadOrFetchNERuleSet(
	localPath string,
	format string,
	limit int64,
	fetch func(int64) ([]byte, error),
) ([]byte, config.RuleSetMatchKind, error) {
	cached, cachedKind, _, cachedErr := readValidatedNERuleSet(localPath, format, limit)
	if cachedErr == nil {
		return cached, cachedKind, nil
	}

	content, fetchErr := fetch(limit)
	if fetchErr == nil {
		matchKind, validateErr := validateNERuleSet(content, format, limit)
		if validateErr == nil {
			if writeErr := writeNERuleSetCache(localPath, content); writeErr != nil {
				return nil, config.RuleSetMatchUnknown, writeErr
			}
			return content, matchKind, nil
		}
		fetchErr = validateErr
	}

	return nil, config.RuleSetMatchUnknown, fetchErr
}

func readValidatedNERuleSet(
	localPath string,
	format string,
	limit int64,
) ([]byte, config.RuleSetMatchKind, os.FileInfo, error) {
	file, err := openRuleSetFile(localPath)
	if err != nil {
		return nil, config.RuleSetMatchUnknown, nil, err
	}
	defer file.Close()
	info, err := file.Stat()
	if err != nil {
		return nil, config.RuleSetMatchUnknown, nil, err
	}
	if !info.Mode().IsRegular() || info.Size() <= 0 || info.Size() > limit {
		return nil, config.RuleSetMatchUnknown, nil, fmt.Errorf("cached rule set is invalid")
	}
	content, err := io.ReadAll(io.LimitReader(file, limit+1))
	if err != nil {
		return nil, config.RuleSetMatchUnknown, nil, err
	}
	matchKind, err := validateNERuleSet(content, format, limit)
	if err != nil {
		return nil, config.RuleSetMatchUnknown, nil, err
	}
	return content, matchKind, info, nil
}

func validateNERuleSet(
	content []byte,
	format string,
	limit int64,
) (config.RuleSetMatchKind, error) {
	if len(content) == 0 || int64(len(content)) > limit {
		return config.RuleSetMatchUnknown, fmt.Errorf("remote rule sets exceed the total size limit")
	}
	if format == "source" && !json.Valid(content) {
		return config.RuleSetMatchUnknown, fmt.Errorf("remote rule set contains invalid JSON")
	}
	matchKind, err := classifyNERuleSet(content, format)
	if err != nil {
		return config.RuleSetMatchUnknown, fmt.Errorf("remote rule set semantics are invalid")
	}
	return matchKind, nil
}

func writeNERuleSetCache(localPath string, content []byte) error {
	if err := os.MkdirAll(filepath.Dir(localPath), 0o700); err != nil {
		return fmt.Errorf("prepare local rule-set directory: %w", err)
	}
	temp, err := os.CreateTemp(filepath.Dir(localPath), ".xdial-rule-set-*")
	if err != nil {
		return fmt.Errorf("store local rule set: %w", err)
	}
	tempPath := temp.Name()
	defer os.Remove(tempPath)
	if err := temp.Chmod(0o600); err != nil {
		temp.Close()
		return fmt.Errorf("store local rule set: %w", err)
	}
	if _, err := temp.Write(content); err != nil {
		temp.Close()
		return fmt.Errorf("store local rule set: %w", err)
	}
	if err := temp.Sync(); err != nil {
		temp.Close()
		return fmt.Errorf("store local rule set: %w", err)
	}
	if err := temp.Close(); err != nil {
		return fmt.Errorf("store local rule set: %w", err)
	}
	if err := os.Rename(tempPath, localPath); err != nil {
		return fmt.Errorf("store local rule set: %w", err)
	}
	return nil
}

func neRuleSetCachePath(
	ruleDir string,
	namespace string,
	identity string,
	rawURL string,
	inputFormat string,
	storedFormat string,
) string {
	digest := sha256.Sum256([]byte(strings.Join(
		[]string{namespace, identity, rawURL, inputFormat},
		"\x00",
	)))
	extension := ".srs"
	if storedFormat == "source" {
		extension = ".json"
	}
	return filepath.Join(ruleDir, hex.EncodeToString(digest[:12])+extension)
}

func classifyNERuleSet(content []byte, format string) (config.RuleSetMatchKind, error) {
	var compat option.PlainRuleSetCompat
	var err error
	switch format {
	case "binary":
		compat, err = srs.Read(bytes.NewReader(content), true)
	case "source":
		err = json.Unmarshal(content, &compat)
	default:
		return config.RuleSetMatchUnknown, fmt.Errorf("unsupported rule set format")
	}
	if err != nil {
		return config.RuleSetMatchUnknown, err
	}
	plain, err := compat.Upgrade()
	if err != nil {
		return config.RuleSetMatchUnknown, err
	}
	hasDomain, hasIP, ambiguous := classifyHeadlessRules(plain.Rules)
	switch {
	case hasDomain && !hasIP && !ambiguous:
		return config.RuleSetMatchDomain, nil
	case hasIP && !hasDomain && !ambiguous:
		return config.RuleSetMatchIP, nil
	default:
		return config.RuleSetMatchMixed, nil
	}
}

func classifyHeadlessRules(rules []option.HeadlessRule) (hasDomain, hasIP, ambiguous bool) {
	for _, rule := range rules {
		switch rule.Type {
		case "", C.RuleTypeDefault:
			options := rule.DefaultOptions
			domain := len(options.Domain) > 0 ||
				len(options.DomainSuffix) > 0 ||
				len(options.DomainKeyword) > 0 ||
				len(options.DomainRegex) > 0 ||
				len(options.AdGuardDomain) > 0 ||
				options.DomainMatcher != nil ||
				options.AdGuardDomainMatcher != nil
			ip := len(options.IPCIDR) > 0 || options.IPSet != nil
			hasDomain = hasDomain || domain
			hasIP = hasIP || ip
			if options.Invert || hasNonDestinationRuleConditions(options) || (!domain && !ip) {
				ambiguous = true
			}
		case C.RuleTypeLogical:
			domain, ip, nestedAmbiguous := classifyHeadlessRules(rule.LogicalOptions.Rules)
			hasDomain = hasDomain || domain
			hasIP = hasIP || ip
			ambiguous = ambiguous || nestedAmbiguous || rule.LogicalOptions.Invert
		default:
			ambiguous = true
		}
	}
	if len(rules) == 0 {
		ambiguous = true
	}
	return
}

func hasNonDestinationRuleConditions(options option.DefaultHeadlessRule) bool {
	remaining := options
	remaining.Domain = nil
	remaining.DomainSuffix = nil
	remaining.DomainKeyword = nil
	remaining.DomainRegex = nil
	remaining.IPCIDR = nil
	remaining.DomainMatcher = nil
	remaining.IPSet = nil
	remaining.AdGuardDomain = nil
	remaining.AdGuardDomainMatcher = nil
	remaining.Invert = false
	return !reflect.DeepEqual(remaining, option.DefaultHeadlessRule{})
}

// materializeGeneratedNERuleSets catches remote resources introduced during generation
// (currently Clash GEOIP compatibility). They are fetched by the App process through the
// same strict transport and rewritten to local files before the extension ever sees config.
func materializeGeneratedNERuleSets(data []byte, ruleDir string, fetch neRuleSetFetcher) ([]byte, error) {
	return materializeGeneratedNERuleSetsWithEvents(
		data,
		ruleDir,
		fetch,
		nil,
	)
}

func materializeGeneratedNERuleSetsWithEvents(
	data []byte,
	ruleDir string,
	fetch neRuleSetFetcher,
	progress connectionPreparationSink,
) ([]byte, error) {
	var document map[string]interface{}
	if err := json.Unmarshal(data, &document); err != nil {
		return nil, fmt.Errorf("generated configuration is invalid")
	}
	route, _ := document["route"].(map[string]interface{})
	rawSets, _ := route["rule_set"].([]interface{})
	if len(rawSets) == 0 {
		return data, nil
	}

	remaining := maxNERuleSetBytes
	changed := false
	countedPaths := make(map[string]bool)
	for _, rawSet := range rawSets {
		set, _ := rawSet.(map[string]interface{})
		if set == nil || set["type"] != "local" {
			continue
		}
		localPath, _ := set["path"].(string)
		tag, _ := set["tag"].(string)
		format, _ := set["format"].(string)
		generatedTaskID := ""
		if strings.HasPrefix(tag, "sub-geoip-") {
			generatedTaskID = "rule-set:generated:" + tag
			emitConnectionPreparation(
				progress,
				connectionPreparationEvent{
					TaskID: generatedTaskID,
					State:  "running",
				},
			)
		}
		failLocal := func() ([]byte, error) {
			if generatedTaskID != "" {
				emitConnectionPreparationFailure(
					progress,
					generatedTaskID,
					"generated-rule-set-unavailable",
				)
				return nil, fmt.Errorf(
					"generated rule set %q is unavailable or invalid",
					tag,
				)
			}
			return nil, fmt.Errorf(
				"local rule set %q is unavailable or invalid",
				tag,
			)
		}
		if localPath == "" || tag == "" ||
			(format != "source" && format != "binary") {
			return failLocal()
		}

		managedPath := localPath
		if generatedTaskID != "" {
			managedPath = neRuleSetCachePath(
				ruleDir,
				"generated-local",
				tag,
				"file://"+localPath,
				format,
				format,
			)
		}
		limit := remaining
		if countedPaths[managedPath] {
			limit = maxNERuleSetBytes
		}
		content, _, _, readErr := readValidatedNERuleSet(
			localPath,
			format,
			limit,
		)
		if readErr != nil {
			return failLocal()
		}
		if generatedTaskID != "" && managedPath != localPath {
			if err := writeNERuleSetCache(managedPath, content); err != nil {
				return failLocal()
			}
			set["path"] = managedPath
			changed = true
		}
		if !countedPaths[managedPath] {
			countedPaths[managedPath] = true
			remaining -= int64(len(content))
		}
		if generatedTaskID != "" {
			emitConnectionPreparation(
				progress,
				connectionPreparationEvent{
					TaskID: generatedTaskID,
					State:  "ready",
				},
			)
		}
	}
	if remaining < 0 {
		return nil, fmt.Errorf("remote rule sets exceed the total size limit")
	}

	for _, rawSet := range rawSets {
		set, _ := rawSet.(map[string]interface{})
		if set == nil || set["type"] != "remote" {
			continue
		}
		rawURL, _ := set["url"].(string)
		tag, _ := set["tag"].(string)
		format, _ := set["format"].(string)
		if rawURL == "" || tag == "" || (format != "source" && format != "binary") {
			return nil, fmt.Errorf("generated remote rule set is invalid")
		}
		taskID := "rule-set:generated:" + tag
		emitConnectionPreparation(
			progress,
			connectionPreparationEvent{
				TaskID: taskID,
				State:  "running",
			},
		)
		localPath := neRuleSetCachePath(
			ruleDir,
			"generated",
			tag,
			rawURL,
			format,
			format,
		)
		content, _, fetchErr := loadOrFetchNERuleSet(
			localPath,
			format,
			remaining,
			func(limit int64) ([]byte, error) {
				if fetch == nil {
					return nil, errNERuleCacheMiss
				}
				return fetch(rawURL, limit)
			},
		)
		if fetchErr != nil {
			emitConnectionPreparationFailure(
				progress,
				taskID,
				"generated-rule-set-unavailable",
			)
			return nil, redactedFailure{fmt.Sprintf("generated rule set %q is unavailable and has no valid local copy", tag), fetchErr}
		}
		remaining -= int64(len(content))
		set["type"] = "local"
		set["path"] = localPath
		delete(set, "url")
		delete(set, "download_detour")
		changed = true
		emitConnectionPreparation(
			progress,
			connectionPreparationEvent{
				TaskID: taskID,
				State:  "ready",
			},
		)
	}
	if !changed {
		return data, nil
	}
	return json.MarshalIndent(document, "", "  ")
}

func emitConnectionPreparation(
	progress connectionPreparationSink,
	event connectionPreparationEvent,
) {
	if progress != nil {
		progress(event)
	}
}

func emitConnectionPreparationFailure(
	progress connectionPreparationSink,
	taskID string,
	code string,
) {
	emitConnectionPreparation(
		progress,
		connectionPreparationEvent{
			TaskID:  taskID,
			State:   "failed",
			Code:    code,
			Message: "规则准备失败",
		},
	)
}

func neRuleSetFormat(rule *config.RuleSet) string {
	switch strings.ToLower(rule.Format) {
	case "text":
		return "text"
	case "json", "source":
		return "source"
	case "srs", "binary":
		return "binary"
	}
	parsed, err := url.Parse(rule.URL)
	if err == nil && strings.EqualFold(filepath.Ext(parsed.Path), ".json") {
		return "source"
	}
	return "binary"
}

// convertTextRuleSet converts the plain domain/CIDR lists exposed by the desktop
// editor into a native sing-box source rule-set. Unsupported syntax fails closed:
// silently dropping an exclusion or policy token would change routing semantics.
func convertTextRuleSet(content []byte) ([]byte, error) {
	type sourceRule struct {
		Domain       []string `json:"domain,omitempty"`
		DomainSuffix []string `json:"domain_suffix,omitempty"`
		IPCIDR       []string `json:"ip_cidr,omitempty"`
	}
	type sourceRuleSet struct {
		Version int          `json:"version"`
		Rules   []sourceRule `json:"rules"`
	}

	var exactDomains []string
	var domainSuffixes []string
	var cidrs []string
	exactSeen := make(map[string]struct{})
	suffixSeen := make(map[string]struct{})
	cidrSeen := make(map[string]struct{})

	appendUnique := func(target *[]string, seen map[string]struct{}, value string) {
		if _, exists := seen[value]; exists {
			return
		}
		seen[value] = struct{}{}
		*target = append(*target, value)
	}
	appendDomain := func(target *[]string, seen map[string]struct{}, raw string) error {
		domain, ok := normalizeRuleDomain(raw)
		if !ok {
			return fmt.Errorf("invalid domain")
		}
		appendUnique(target, seen, domain)
		return nil
	}
	appendCIDR := func(raw string) error {
		if prefix, err := netip.ParsePrefix(raw); err == nil {
			appendUnique(&cidrs, cidrSeen, prefix.Masked().String())
			return nil
		}
		if address, err := netip.ParseAddr(raw); err == nil {
			bits := 128
			if address.Is4() {
				bits = 32
			}
			appendUnique(&cidrs, cidrSeen, netip.PrefixFrom(address, bits).String())
			return nil
		}
		return fmt.Errorf("invalid network")
	}

	for lineIndex, rawLine := range strings.Split(string(content), "\n") {
		line := strings.TrimSpace(strings.TrimSuffix(rawLine, "\r"))
		if lineIndex == 0 {
			line = strings.TrimPrefix(line, "\uFEFF")
		}
		if line == "" || strings.HasPrefix(line, "#") || strings.HasPrefix(line, "!") || strings.HasPrefix(line, ";") {
			continue
		}
		if strings.HasPrefix(line, "@@") {
			return nil, fmt.Errorf("exclusion rules are unsupported")
		}

		// Import the domain selectors. The Scenario determines the DNS server.
		if selectors, ok := strings.CutPrefix(line, "server=/"); ok {
			separator := strings.LastIndexByte(selectors, '/')
			if separator < 0 {
				return nil, fmt.Errorf("invalid dnsmasq rule")
			}
			upstream := strings.TrimSpace(selectors[separator+1:])
			if upstream == "" || upstream == "#" {
				return nil, fmt.Errorf("unsupported dnsmasq upstream")
			}
			for domain := range strings.SplitSeq(selectors[:separator], "/") {
				if appendDomain(&domainSuffixes, suffixSeen, domain) != nil {
					return nil, fmt.Errorf("invalid dnsmasq rule")
				}
			}
			continue
		}

		if parts := strings.Split(line, ","); len(parts) > 1 {
			kind := strings.ToUpper(strings.TrimSpace(parts[0]))
			value := strings.TrimSpace(parts[1])
			switch kind {
			case "DOMAIN":
				if len(parts) != 2 || appendDomain(&exactDomains, exactSeen, value) != nil {
					return nil, fmt.Errorf("invalid domain rule")
				}
			case "DOMAIN-SUFFIX":
				if len(parts) != 2 || appendDomain(&domainSuffixes, suffixSeen, value) != nil {
					return nil, fmt.Errorf("invalid domain suffix rule")
				}
			case "IP-CIDR", "IP-CIDR6":
				if len(parts) != 2 || appendCIDR(value) != nil {
					return nil, fmt.Errorf("invalid network rule")
				}
			default:
				return nil, fmt.Errorf("unsupported policy rule")
			}
			continue
		}

		fields := strings.Fields(line)
		if len(fields) == 2 {
			if _, err := netip.ParseAddr(fields[0]); err == nil {
				if appendDomain(&exactDomains, exactSeen, fields[1]) != nil {
					return nil, fmt.Errorf("invalid hosts entry")
				}
				continue
			}
			return nil, fmt.Errorf("unsupported text rule")
		}
		if len(fields) != 1 {
			return nil, fmt.Errorf("unsupported text rule")
		}

		if appendCIDR(line) == nil {
			continue
		}
		if strings.HasPrefix(line, "||") && strings.HasSuffix(line, "^") {
			line = strings.TrimSuffix(strings.TrimPrefix(line, "||"), "^")
		}
		line = strings.TrimPrefix(strings.TrimPrefix(line, "*."), ".")
		if appendDomain(&domainSuffixes, suffixSeen, line) != nil {
			return nil, fmt.Errorf("invalid plain rule")
		}
	}

	if len(exactDomains) == 0 && len(domainSuffixes) == 0 && len(cidrs) == 0 {
		return nil, fmt.Errorf("empty rule set")
	}
	return json.Marshal(sourceRuleSet{
		Version: 3,
		Rules: []sourceRule{{
			Domain:       exactDomains,
			DomainSuffix: domainSuffixes,
			IPCIDR:       cidrs,
		}},
	})
}

func normalizeRuleDomain(raw string) (string, bool) {
	domain := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(raw), "."))
	if domain == "" || len(domain) > 253 || strings.ContainsAny(domain, "/:@[]") {
		return "", false
	}
	for _, label := range strings.Split(domain, ".") {
		if label == "" || len(label) > 63 || label[0] == '-' || label[len(label)-1] == '-' {
			return "", false
		}
		for _, char := range label {
			if (char >= 'a' && char <= 'z') || (char >= '0' && char <= '9') || char == '-' || char == '_' {
				continue
			}
			return "", false
		}
	}
	return domain, true
}
