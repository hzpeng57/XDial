import CloudKit
import CryptoKit
import SwiftUI

/// The runtime profile is shared by every platform. Desktop source ownership and
/// subscription baselines travel alongside it, including through a mobile edit.
struct CloudConfiguration: Codable, Equatable {
    var version = 1
    var profile: Profile
    var library: Data?
    var settings: [String: String]
    var profileUpdatedAt: TimeInterval?
    var settingsUpdatedAt: [String: TimeInterval]?
    var sourceDeviceID: String?

    init(
        version: Int = 1,
        profile: Profile,
        library: Data? = nil,
        settings: [String: String],
        profileUpdatedAt: TimeInterval? = nil,
        settingsUpdatedAt: [String: TimeInterval]? = nil,
        sourceDeviceID: String? = nil
    ) {
        self.version = version
        self.profile = profile
        self.library = library
        self.settings = settings
        self.profileUpdatedAt = profileUpdatedAt
        self.settingsUpdatedAt = settingsUpdatedAt
        self.sourceDeviceID = sourceDeviceID
    }

    private struct LibraryHeader: Decodable {
        let schemaVersion: Int
    }

    private enum CodingKeys: String, CodingKey {
        case version, profile, library, settings, profileUpdatedAt, settingsUpdatedAt, sourceDeviceID
    }

    func encode(to encoder: Encoder) throws {
        let librarySchema = library.flatMap { try? JSONDecoder().decode(LibraryHeader.self, from: $0).schemaVersion }
        let requiresWireGuard = profile.containsWireGuard || librarySchema == WireGuardProfileFormat.libraryVersion
        var container = encoder.container(keyedBy: CodingKeys.self)
        // Old clients reject archive versions other than 1 before merging or uploading.
        try container.encode(requiresWireGuard ? WireGuardProfileFormat.cloudArchiveVersion : version, forKey: .version)
        try container.encode(profile, forKey: .profile)
        try container.encodeIfPresent(library, forKey: .library)
        try container.encode(settings, forKey: .settings)
        try container.encodeIfPresent(profileUpdatedAt, forKey: .profileUpdatedAt)
        try container.encodeIfPresent(settingsUpdatedAt, forKey: .settingsUpdatedAt)
        try container.encodeIfPresent(sourceDeviceID, forKey: .sourceDeviceID)
    }

    static func encode<T: Encodable>(_ value: T) throws -> Data {
        let encoder = JSONEncoder()
        encoder.outputFormatting = [.sortedKeys]
        return try encoder.encode(value)
    }
}

extension Line {
    fileprivate var forCloud: Line {
        var line = self
        line.verified = line.type == "direct"
        line.tailscaleAuthenticated = false
        line.identityHostname = ""
        return line
    }

    /// Removes per-device and desktop runtime-ownership projections so identical lines
    /// hash identically across macOS, iOS, and tvOS.
    fileprivate var canonicalForCloudSync: Line {
        var line = forCloud
        line.identityProfileID = ""
        return line
    }

    /// Whether this line carries user-entered credentials or a usable endpoint beyond
    /// an unconfigured template/preset.
    var hasConfiguredAccess: Bool {
        switch type {
        case "direct":
            return false
        case "vpn":
            return !vpnUsername.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty
                || !vpnPassword.isEmpty
        case "trojan":
            return !trojanServer.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty
                && !trojanPassword.isEmpty
        case "shadowsocks", "ss":
            return !ssServer.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty
                && !ssPassword.isEmpty
        case "vmess":
            return !vmessServer.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty
                && !vmessUUID.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty
        case "anytls":
            return !anytlsServer.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty
                && !anytlsPassword.isEmpty
        case "wireguard":
            return wgPrivateKey?.isEmpty == false
        case "tailscale":
            return !tailscaleExitNode.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty
        default:
            return false
        }
    }
}

extension Profile {
    var containsWireGuard: Bool {
        lines.contains { $0.type == "wireguard" }
            || subscriptions.contains { $0.lines.contains { $0.type == "wireguard" } }
    }

    var forCloud: Profile {
        var result = self
        result.tailscale = TailscaleIdentity()
        result.lines = lines.map(\.forCloud)
        for index in result.subscriptions.indices {
            result.subscriptions[index].lines = result.subscriptions[index].lines.map(\.forCloud)
        }
        #if !os(macOS)
        result.ruleSets.removeAll { $0.isConnectivityTestRule }
        for index in result.scenarios.indices {
            result.scenarios[index].matchOrder.removeAll(where: RuleSet.isConnectivityTestRuleID)
            result.scenarios[index].bindings.removeAll { RuleSet.isConnectivityTestRuleID($0.ruleSetID) }
        }
        #endif
        return result
    }

    /// Canonical profile representation for sync change detection and equality checks.
    /// Excludes per-device active scenario selection and desktop projection IDs so
    /// switching scenarios on one device never triggers spurious uploads or conflicts.
    var canonicalForCloudSync: Profile {
        var result = forCloud
        result.profileID = ""
        result.activeScenarioID = ""
        result.lines = result.lines.map(\.canonicalForCloudSync)
        for index in result.subscriptions.indices {
            result.subscriptions[index].lines = result.subscriptions[index].lines.map(\.canonicalForCloudSync)
        }
        return result
    }

    /// Whether this profile contains user-configured credentials, proxy endpoints,
    /// or subscriptions beyond an unconfigured starter or company preset.
    var hasConfiguredAccess: Bool {
        if lines.contains(where: \.hasConfiguredAccess) { return true }
        return subscriptions.contains { sub in
            !sub.url.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty
                || sub.lines.contains(where: \.hasConfiguredAccess)
        }
    }

    func restoringDeviceState(from local: Profile?) -> Profile {
        var result = self
        result.tailscale = local?.tailscale ?? TailscaleIdentity()
        func restore(_ lines: [Line], from previous: [Line]) -> [Line] {
            let old = Dictionary(previous.map { ($0.id, $0) }, uniquingKeysWith: { first, _ in first })
            return lines.map { incoming in
                var line = incoming.forCloud
                guard let previous = old[line.id], previous.type == line.type,
                      previous.identityProfileID == line.identityProfileID else { return line }
                line.tailscaleAuthenticated = previous.tailscaleAuthenticated
                if previous.forCloud == line.forCloud { line.verified = previous.verified }
                return line
            }
        }
        result.lines = restore(lines, from: local?.lines ?? [])
        for i in result.subscriptions.indices {
            let old = local?.subscriptions.first { $0.id == result.subscriptions[i].id }
            result.subscriptions[i].lines = restore(result.subscriptions[i].lines, from: old?.lines ?? [])
        }
        return result
    }
}

struct CloudSyncIssue: LocalizedError, Equatable {
    enum Kind: Equatable {
        case needsDataUseNotice
        case needsLocalRecovery
        case deferredUntilDisconnect
        case missingContainer
        case noCloudResponse
        case missingCloudArchive
        case updateRequired
        case saveUnconfirmed
        case custom(String)
    }

    let kind: Kind

    init(_ kind: Kind) { self.kind = kind }
    init(_ message: String) { self.kind = .custom(message) }

    func localizedText(chinese: Bool) -> String {
        switch kind {
        case .needsDataUseNotice:
            return chinese ? "请先确认数据使用说明" : "Accept the data use notice first"
        case .needsLocalRecovery:
            return chinese ? "请先保存或修复本机配置" : "Save or recover local configuration first"
        case .deferredUntilDisconnect:
            return chinese ? "连接中，断开后将自动同步" : "Connected — sync will resume after disconnect"
        case .missingContainer:
            return chinese ? "当前构建缺少 iCloud 容器配置" : "This build is missing its iCloud container"
        case .noCloudResponse:
            return chinese ? "未收到 iCloud 响应，请稍后重试" : "No response from iCloud. Try again later."
        case .missingCloudArchive:
            return chinese ? "iCloud 中的配置数据不完整" : "Cloud configuration data is incomplete"
        case .updateRequired:
            return chinese ? "iCloud 配置来自更新版本的 XDial，请更新应用" : "Update XDial to read this iCloud configuration"
        case .saveUnconfirmed:
            return chinese ? "iCloud 未确认保存，稍后将自动重试" : "iCloud did not confirm the save; retrying automatically"
        case .custom(let text):
            return text
        }
    }

    var errorDescription: String? {
        localizedText(chinese: true) + " · " + localizedText(chinese: false)
    }
}

@MainActor
final class ConfigurationSync: ObservableObject {
    enum Status: Equatable {
        case idle
        case upToDate(Date?)
        case waitingForCloud
        case accountChanged
        case cloudCopyRemoved
        case issue(CloudSyncIssue.Kind)
        case cloudKitError(CKError.Code)
        case failure(String)

        func localizedText(chinese: Bool) -> String {
            switch self {
            case .idle:
                return ""
            case .upToDate(let date):
                guard let date else {
                    return chinese ? "已同步" : "Up to date"
                }
                let formatted = Self.timeFormatter.string(from: date)
                return chinese ? "已同步 · \(formatted)" : "Up to date · \(formatted)"
            case .waitingForCloud:
                return chinese ? "iCloud 暂无配置，等待其他设备上传" : "No configuration in iCloud yet"
            case .accountChanged:
                return chinese ? "iCloud 账号已更换，请重新开启同步" : "iCloud account changed — re-enable sync to continue"
            case .cloudCopyRemoved:
                return chinese ? "云端配置已删除，请重新开启同步" : "Cloud copy removed — re-enable sync to upload again"
            case .issue(let kind):
                return CloudSyncIssue(kind).localizedText(chinese: chinese)
            case .cloudKitError(let code):
                return Self.localizedCloudKitError(code, chinese: chinese)
            case .failure(let text):
                return text
            }
        }

        private static let timeFormatter: DateFormatter = {
            let formatter = DateFormatter()
            formatter.dateStyle = .none
            formatter.timeStyle = .short
            return formatter
        }()

        static func localizedCloudKitError(_ code: CKError.Code, chinese: Bool) -> String {
            switch code {
            case .notAuthenticated:
                return chinese ? "未登录 iCloud，请在系统设置登录 Apple 账号" : "Sign in to iCloud in System Settings to sync"
            case .networkUnavailable, .networkFailure:
                return chinese ? "当前网络不可用，恢复联网后将自动同步" : "Network unavailable — sync will resume when online"
            case .quotaExceeded:
                return chinese ? "iCloud 储存空间不足" : "iCloud storage is full"
            case .serviceUnavailable, .requestRateLimited, .zoneBusy:
                return chinese ? "iCloud 暂时繁忙，稍后将自动重试" : "iCloud is temporarily busy — retrying automatically"
            case .permissionFailure, .badContainer, .managedAccountRestricted:
                return chinese ? "iCloud 同步受限，请检查系统 iCloud 设置" : "iCloud sync is unavailable — check system iCloud settings"
            default:
                return chinese ? "iCloud 同步暂时失败，稍后将自动重试" : "iCloud sync failed — retrying automatically"
            }
        }
    }

    @Published private(set) var enabled: Bool
    @Published private(set) var noticeAccepted = false
    @Published private(set) var busy = false
    @Published private(set) var status: Status = .idle
    @Published private(set) var message = ""

    private var lastCompletedSyncAt: Date?

    func statusText(chinese: Bool) -> String {
        if busy {
            return chinese ? "正在同步…" : "Syncing…"
        }
        return status.localizedText(chinese: chinese)
    }

    private func setStatus(_ newStatus: Status) {
        status = newStatus
        if case .idle = newStatus {
            message = ""
        } else {
            message = newStatus.localizedText(chinese: true) + " · " + newStatus.localizedText(chinese: false)
        }
    }

    private let defaults: UserDefaults
    private var capture: (() throws -> CloudConfiguration)?
    private var apply: ((CloudConfiguration) throws -> Void)?
    private var validate: ((CloudConfiguration) throws -> Void)?
    private var prepareMergedUpload: (CloudConfiguration) throws -> CloudConfiguration = { $0 }
    private var localIsDefaultOnly: () -> Bool = { false }
    private var localModifiedAt: () -> Date? = { nil }
    private var timer: Task<Void, Never>?
    private var scheduledSyncTask: Task<Void, Never>?
    private var accountChanges: Task<Void, Never>?
    private var generation = UUID()
    private let prefix = "xdial.cloud.v1."
    private let recordID: CKRecord.ID
    private let maxSaveConflictRetries = 2

    init(defaults: UserDefaults = .standard, recordName: String = "configuration") {
        self.defaults = defaults
        enabled = defaults.object(forKey: prefix + "enabled") as? Bool ?? true
        recordID = CKRecord.ID(recordName: recordName)
    }

    deinit {
        timer?.cancel()
        scheduledSyncTask?.cancel()
        accountChanges?.cancel()
    }

    private var marker: [String: String] {
        get { defaults.dictionary(forKey: prefix + "marker") as? [String: String] ?? [:] }
        set { defaults.set(newValue, forKey: prefix + "marker") }
    }

    private var syncedEntities: [String: String] {
        get { defaults.dictionary(forKey: prefix + "syncedEntities") as? [String: String] ?? [:] }
        set { defaults.set(newValue, forKey: prefix + "syncedEntities") }
    }

    private var syncedSettings: [String: String] {
        get { defaults.dictionary(forKey: prefix + "syncedSettings") as? [String: String] ?? [:] }
        set { defaults.set(newValue, forKey: prefix + "syncedSettings") }
    }

    private var observedProfileHash: String? {
        get { defaults.string(forKey: prefix + "observedProfileHash") }
        set { defaults.set(newValue, forKey: prefix + "observedProfileHash") }
    }

    private var localProfileUpdatedAt: TimeInterval {
        get { defaults.double(forKey: prefix + "localProfileUpdatedAt") }
        set { defaults.set(newValue, forKey: prefix + "localProfileUpdatedAt") }
    }

    private var observedSettings: [String: String]? {
        get { defaults.dictionary(forKey: prefix + "observedSettings") as? [String: String] }
        set { defaults.set(newValue, forKey: prefix + "observedSettings") }
    }

    private var localSettingsUpdatedAt: [String: TimeInterval] {
        get { defaults.dictionary(forKey: prefix + "localSettingsUpdatedAt") as? [String: TimeInterval] ?? [:] }
        set { defaults.set(newValue, forKey: prefix + "localSettingsUpdatedAt") }
    }

    private var deviceID: String {
        if let existing = defaults.string(forKey: prefix + "deviceID"), !existing.isEmpty {
            return existing
        }
        let created = UUID().uuidString.lowercased()
        defaults.set(created, forKey: prefix + "deviceID")
        return created
    }

    /// `localIsDefaultOnly` reports that this device only holds the bundled defaults or
    /// untouched company preset. Such a device adopts the cloud copy automatically and
    /// never uploads defaults to an empty iCloud container.
    func configure(
        noticeAccepted: Bool,
        capture: @escaping () throws -> CloudConfiguration,
        apply: @escaping (CloudConfiguration) throws -> Void,
        validate: ((CloudConfiguration) throws -> Void)? = nil,
        localIsDefaultOnly: @escaping () -> Bool = { false },
        localModifiedAt: @escaping () -> Date? = { nil },
        prepareMergedUpload: @escaping (CloudConfiguration) throws -> CloudConfiguration = { $0 }
    ) {
        self.capture = capture
        self.apply = apply
        self.validate = validate
        self.localIsDefaultOnly = localIsDefaultOnly
        self.localModifiedAt = localModifiedAt
        self.prepareMergedUpload = prepareMergedUpload
        self.noticeAccepted = noticeAccepted
        restartSync()
    }

    struct SyncState: Equatable {
        var tag: String?
        var profileHash: String?
        var libraryHash: String?
        var entityHashes: [String: String]
        var syncedSettings: [String: String]

        static let empty = SyncState(
            tag: nil,
            profileHash: nil,
            libraryHash: nil,
            entityHashes: [:],
            syncedSettings: [:]
        )
    }

    struct LocalSnapshot {
        var configuration: CloudConfiguration
        var profileHash: String
        var libraryHash: String?
        var entityHashes: [String: String]
        var isDefaultOnly: Bool
        var profileUpdatedAt: TimeInterval
        var settingsUpdatedAt: [String: TimeInterval]
    }

    struct RemoteSnapshot {
        var tag: String
        var configuration: CloudConfiguration
        var profileHash: String
        var libraryHash: String?
        var entityHashes: [String: String]
        var profileUpdatedAt: TimeInterval
        var settingsUpdatedAt: [String: TimeInterval]
    }

    struct Resolution: Equatable {
        enum Action: Equatable {
            case upToDate
            case waitsForCloud
            case applyLocal(CloudConfiguration)
            case uploadCloud(CloudConfiguration)
            case applyAndUpload(CloudConfiguration)
        }

        var action: Action
        var profileUpdatedAt: TimeInterval
        var settingsUpdatedAt: [String: TimeInterval]
    }

    func acceptNotice() {
        guard !noticeAccepted else { return }
        noticeAccepted = true
        restartSync()
    }

    func setEnabled(_ value: Bool) {
        defaults.set(value, forKey: prefix + "enabled")
        enabled = value
        restartSync()
    }

    /// Triggers an out-of-band sync after local saves, disconnects, wake, or returning to
    /// the foreground instead of waiting for the 60-second background poll.
    /// `force: false` coalesces rapid wake/foreground triggers within 5 seconds of a clean sync.
    func scheduleSync(immediate: Bool = false, force: Bool = false) {
        guard enabled, noticeAccepted, capture != nil else { return }
        if immediate, !force,
           case .upToDate = status,
           let lastCompletedSyncAt,
           Date().timeIntervalSince(lastCompletedSyncAt) < 5 {
            return
        }
        scheduledSyncTask?.cancel()
        scheduledSyncTask = Task { [weak self] in
            if !immediate {
                try? await Task.sleep(for: .seconds(2))
            }
            guard !Task.isCancelled, let self else { return }
            await self.sync()
        }
    }

    private func clearSyncCheckpoint() {
        marker = [:]
        syncedEntities = [:]
        syncedSettings = [:]
    }

    private func restartSync() {
        generation = UUID()
        timer?.cancel()
        scheduledSyncTask?.cancel()
        accountChanges?.cancel()
        lastCompletedSyncAt = nil
        setStatus(.idle)
        guard enabled, noticeAccepted, capture != nil else { return }
        accountChanges = Task { [weak self] in
            for await _ in NotificationCenter.default.notifications(named: .CKAccountChanged) {
                guard let self, !Task.isCancelled else { return }
                // Re-verify the live owner record on account change notifications instead of
                // disabling sync on transient iCloud token refreshes. If the actual Apple
                // Account changed, `sync()` disables sync and clears the checkpoint.
                self.scheduleSync(immediate: true, force: true)
            }
        }
        timer = Task { [weak self] in
            while !Task.isCancelled {
                await self?.sync()
                try? await Task.sleep(for: .seconds(60))
            }
        }
    }

    func sync() async {
        guard enabled, noticeAccepted, !busy, let capture, let apply else { return }
        busy = true
        defer { busy = false }
        let request = generation
        do {
            // Capture checks consent and local persistence before any network access.
            let initialLocal = try capture()
            let now = Date().timeIntervalSince1970
            refreshLocalObservation(for: initialLocal, now: now)

            guard let identifier = Bundle.main.object(forInfoDictionaryKey: "XDialCloudContainer") as? String,
                  identifier.hasPrefix("iCloud.") else {
                throw CloudSyncIssue(.missingContainer)
            }
            let container = CKContainer(identifier: identifier)
            let owner = try await container.userRecordID().recordName
            guard generation == request else { return }
            if let previousOwner = marker["owner"], previousOwner != owner {
                setEnabled(false)
                clearSyncCheckpoint()
                setStatus(.accountChanged)
                return
            }
            var checkpoint = marker
            checkpoint["owner"] = owner
            marker = checkpoint
            let database = container.privateCloudDatabase

            var attempt = 0
            while true {
                let record: CKRecord
                do {
                    let metadata = try await database.records(for: [recordID], desiredKeys: [])
                    guard let result = metadata[recordID] else {
                        throw CloudSyncIssue(.noCloudResponse)
                    }
                    let header = try result.get()
                    guard generation == request else { return }
                    let currentLocal = try capture()
                    refreshLocalObservation(for: currentLocal, now: Date().timeIntervalSince1970)
                    let currentSnapshot = try makeLocalSnapshot(currentLocal)
                    if isFastPathUpToDate(headerTag: header.recordChangeTag, local: currentSnapshot) {
                        let syncedAt = Date()
                        lastCompletedSyncAt = syncedAt
                        setStatus(.upToDate(syncedAt))
                        return
                    }
                    record = try await database.record(for: recordID)
                } catch let error as CKError where error.code == .unknownItem {
                    record = CKRecord(recordType: "XDialConfiguration", recordID: recordID)
                }
                guard generation == request else { return }

                let local = try capture()
                refreshLocalObservation(for: local, now: Date().timeIntervalSince1970)
                let localSnapshot = try makeLocalSnapshot(local)
                let tag = record.recordChangeTag

                if tag == nil && marker["tag"] != nil {
                    setEnabled(false)
                    clearSyncCheckpoint()
                    setStatus(.cloudCopyRemoved)
                    return
                }

                let remoteSnapshot: RemoteSnapshot?
                if let tag {
                    guard let asset = record["archive"] as? CKAsset, let url = asset.fileURL else {
                        throw CloudSyncIssue(.missingCloudArchive)
                    }
                    let decoded = try JSONDecoder().decode(CloudConfiguration.self, from: Data(contentsOf: url))
                    guard [1, WireGuardProfileFormat.cloudArchiveVersion].contains(decoded.version),
                          !decoded.profile.lines.isEmpty else {
                        throw CloudSyncIssue(.updateRequired)
                    }
                    remoteSnapshot = try Self.makeRemoteSnapshot(
                        tag: tag,
                        configuration: decoded,
                        recordModifiedAt: record.modificationDate?.timeIntervalSince1970 ?? 0
                    )
                } else {
                    remoteSnapshot = nil
                }

                let syncState = currentSyncState()
                let resolution = try Self.resolve(
                    state: syncState,
                    local: localSnapshot,
                    remote: remoteSnapshot,
                    sourceDeviceID: deviceID,
                    validate: validate
                )

                switch resolution.action {
                case .waitsForCloud:
                    setStatus(.waitingForCloud)
                    return

                case .upToDate:
                    if let tag {
                        recordCheckpoint(
                            owner: owner,
                            tag: tag,
                            localSnapshot: localSnapshot,
                            syncedSettings: remoteSnapshot?.configuration.settings ?? local.settings,
                            profileUpdatedAt: resolution.profileUpdatedAt,
                            settingsUpdatedAt: resolution.settingsUpdatedAt
                        )
                    }
                    let syncedAt = Date()
                    lastCompletedSyncAt = syncedAt
                    setStatus(.upToDate(syncedAt))
                    return

                case .applyLocal(let resolved):
                    try apply(resolved)
                    let afterApply = try capture()
                    rememberLocalObservation(afterApply, profileUpdatedAt: resolution.profileUpdatedAt,
                                             settingsUpdatedAt: resolution.settingsUpdatedAt)
                    let appliedSnapshot = try makeLocalSnapshot(afterApply)
                    recordCheckpoint(
                        owner: owner,
                        tag: tag!,
                        localSnapshot: appliedSnapshot,
                        syncedSettings: resolved.settings,
                        profileUpdatedAt: resolution.profileUpdatedAt,
                        settingsUpdatedAt: resolution.settingsUpdatedAt
                    )
                    let syncedAt = Date()
                    lastCompletedSyncAt = syncedAt
                    setStatus(.upToDate(syncedAt))
                    return

                case .uploadCloud(let resolved):
                    do {
                        let newTag = try await upload(resolved, to: record, in: database)
                        guard generation == request else { return }
                        recordCheckpoint(
                            owner: owner,
                            tag: newTag,
                            localSnapshot: localSnapshot,
                            syncedSettings: resolved.settings,
                            profileUpdatedAt: resolution.profileUpdatedAt,
                            settingsUpdatedAt: resolution.settingsUpdatedAt
                        )
                        let syncedAt = Date()
                        lastCompletedSyncAt = syncedAt
                        setStatus(.upToDate(syncedAt))
                        return
                    } catch let error as CKError where error.code == .serverRecordChanged && attempt < maxSaveConflictRetries {
                        attempt += 1
                        continue
                    }

                case .applyAndUpload(let resolved):
                    guard let tag else { throw CloudSyncIssue(.saveUnconfirmed) }
                    do {
                        let applied = try await uploadAndApplyMerge(
                            resolved, basedOn: localSnapshot, owner: owner, readTag: tag, request: request
                        ) { archive in
                            try await self.upload(archive, to: record, in: database)
                        }
                        guard applied else { return }
                        let syncedAt = Date()
                        lastCompletedSyncAt = syncedAt
                        setStatus(.upToDate(syncedAt))
                        return
                    } catch let error as CKError where error.code == .serverRecordChanged && attempt < maxSaveConflictRetries {
                        attempt += 1
                        continue
                    }
                }
            }
        } catch let issue as CloudSyncIssue {
            guard generation == request else { return }
            setStatus(.issue(issue.kind))
        } catch let error as CKError {
            guard generation == request else { return }
            setStatus(.cloudKitError(error.code))
        } catch {
            guard generation == request else { return }
            setStatus(.failure(error.localizedDescription))
        }
    }

    func uploadAndApplyMerge(
        _ resolution: CloudConfiguration, basedOn sentLocal: LocalSnapshot, owner: String, readTag: String,
        request: UUID? = nil, upload: (CloudConfiguration) async throws -> String
    ) async throws -> Bool {
        guard let capture, let apply else { return false }
        let request = request ?? generation
        let archive = try prepareMergedUpload(resolution)
        let newTag = try await upload(archive)
        guard generation == request else { return false }

        storeCheckpoint(owner: owner, tag: readTag, localSnapshot: sentLocal, syncedSettings: sentLocal.configuration.settings)
        let current = try capture()
        let currentSnapshot = try makeLocalSnapshot(current)
        guard currentSnapshot.profileHash == sentLocal.profileHash,
              currentSnapshot.libraryHash == sentLocal.libraryHash,
              current.settings == sentLocal.configuration.settings else {
            setStatus(.idle)
            scheduleSync()
            return false
        }

        try apply(archive)
        let afterApply = try capture()
        let profileTime = archive.profileUpdatedAt ?? sentLocal.profileUpdatedAt
        let settingsTimes = archive.settingsUpdatedAt ?? [:]
        rememberLocalObservation(afterApply, profileUpdatedAt: profileTime, settingsUpdatedAt: settingsTimes)
        recordCheckpoint(owner: owner, tag: newTag, localSnapshot: try makeLocalSnapshot(afterApply),
                         syncedSettings: archive.settings, profileUpdatedAt: profileTime, settingsUpdatedAt: settingsTimes)
        return true
    }

    private func upload(
        _ archive: CloudConfiguration,
        to record: CKRecord,
        in database: CKDatabase
    ) async throws -> String {
        let dir = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
        try FileManager.default.createDirectory(
            at: dir,
            withIntermediateDirectories: false,
            attributes: [.posixPermissions: 0o700]
        )
        defer { try? FileManager.default.removeItem(at: dir) }
        let url = dir.appendingPathComponent("configuration")
        try CloudConfiguration.encode(archive).write(to: url, options: [.completeFileProtection])
        record["archive"] = CKAsset(fileURL: url)
        let result = try await database.modifyRecords(
            saving: [record],
            deleting: [],
            savePolicy: .ifServerRecordUnchanged,
            atomically: false
        )
        guard let saved = try result.saveResults[recordID]?.get(),
              let newTag = saved.recordChangeTag else {
            throw CloudSyncIssue(.saveUnconfirmed)
        }
        return newTag
    }

    private func currentSyncState() -> SyncState {
        SyncState(
            tag: marker["tag"],
            profileHash: marker["profileHash"],
            libraryHash: marker["libraryHash"],
            entityHashes: syncedEntities,
            syncedSettings: syncedSettings
        )
    }

    private func isFastPathUpToDate(headerTag: String?, local: LocalSnapshot) -> Bool {
        guard let headerTag,
              headerTag == marker["tag"],
              let storedProfileHash = marker["profileHash"],
              storedProfileHash == local.profileHash else {
            return false
        }
        if let localLibraryHash = local.libraryHash {
            guard marker["libraryHash"] == localLibraryHash else { return false }
        }
        let synced = syncedSettings
        for (key, value) in local.configuration.settings {
            if synced[key] != value { return false }
        }
        return true
    }

    func refreshLocalObservation(for configuration: CloudConfiguration, now: TimeInterval) {
        let combined = (try? Self.combinedProfileDigest(configuration)) ?? ""
        let explicitModifiedAt = localModifiedAt()?.timeIntervalSince1970 ?? 0
        if observedProfileHash == nil {
            observedProfileHash = combined
            if explicitModifiedAt > 0 {
                localProfileUpdatedAt = max(localProfileUpdatedAt, explicitModifiedAt)
            }
        } else if observedProfileHash != combined {
            observedProfileHash = combined
            localProfileUpdatedAt = explicitModifiedAt > 0 ? explicitModifiedAt : now
        }

        observeLocalPreferences(configuration.settings, now: now)
    }

    func observeLocalPreferences(_ settings: [String: String], now: TimeInterval = Date().timeIntervalSince1970) {
        if let previous = observedSettings {
            guard previous != settings else { return }
            var timestamps = localSettingsUpdatedAt
            for (key, value) in settings where previous[key] != value {
                timestamps[key] = now
            }
            localSettingsUpdatedAt = timestamps
        }
        observedSettings = settings
    }

    func recordCheckpoint(
        owner: String,
        tag: String,
        localSnapshot: LocalSnapshot,
        syncedSettings: [String: String],
        profileUpdatedAt: TimeInterval,
        settingsUpdatedAt: [String: TimeInterval]
    ) {
        storeCheckpoint(owner: owner, tag: tag, localSnapshot: localSnapshot, syncedSettings: syncedSettings)
        observedProfileHash = try? Self.combinedProfileDigest(localSnapshot.configuration)
        localProfileUpdatedAt = profileUpdatedAt
        let observed = observedSettings ?? [:]
        var timestamps = localSettingsUpdatedAt
        for (key, value) in localSnapshot.configuration.settings
            where observed[key] == value && timestamps[key] == localSnapshot.settingsUpdatedAt[key] {
            if let confirmedTime = settingsUpdatedAt[key], syncedSettings[key] == value {
                timestamps[key] = confirmedTime
            }
        }
        localSettingsUpdatedAt = timestamps
    }

    private func storeCheckpoint(owner: String, tag: String, localSnapshot: LocalSnapshot, syncedSettings: [String: String]) {
        var nextMarker: [String: String] = [
            "owner": owner,
            "tag": tag,
            "profileHash": localSnapshot.profileHash,
        ]
        if let libraryHash = localSnapshot.libraryHash {
            nextMarker["libraryHash"] = libraryHash
        }
        marker = nextMarker
        syncedEntities = localSnapshot.entityHashes
        self.syncedSettings = syncedSettings
    }

    func rememberLocalObservation(_ configuration: CloudConfiguration, profileUpdatedAt: TimeInterval,
                                 settingsUpdatedAt: [String: TimeInterval]) {
        observedProfileHash = try? Self.combinedProfileDigest(configuration)
        localProfileUpdatedAt = profileUpdatedAt
        observedSettings = configuration.settings
        var nextLocalSettingsTS = localSettingsUpdatedAt
        for key in configuration.settings.keys {
            if let timestamp = settingsUpdatedAt[key] { nextLocalSettingsTS[key] = timestamp }
        }
        localSettingsUpdatedAt = nextLocalSettingsTS
    }

    private func makeLocalSnapshot(_ configuration: CloudConfiguration) throws -> LocalSnapshot {
        let profileHash = try Self.profileDigest(configuration.profile)
        let libraryHash = try configuration.library.map(Self.libraryDigest)
        let entityHashes = try Self.entityDigests(for: configuration)
        return LocalSnapshot(
            configuration: configuration,
            profileHash: profileHash,
            libraryHash: libraryHash,
            entityHashes: entityHashes,
            isDefaultOnly: localIsDefaultOnly(),
            profileUpdatedAt: localProfileUpdatedAt,
            settingsUpdatedAt: localSettingsUpdatedAt
        )
    }

    static func makeRemoteSnapshot(
        tag: String,
        configuration: CloudConfiguration,
        recordModifiedAt: TimeInterval
    ) throws -> RemoteSnapshot {
        let profileHash = try profileDigest(configuration.profile)
        let libraryHash = try configuration.library.map(libraryDigest)
        let entityHashes = try entityDigests(for: configuration)
        let profileTS = configuration.profileUpdatedAt ?? recordModifiedAt
        var settingsTS = configuration.settingsUpdatedAt ?? [:]
        if configuration.settingsUpdatedAt == nil {
            for key in configuration.settings.keys {
                settingsTS[key] = recordModifiedAt
            }
        }
        return RemoteSnapshot(
            tag: tag,
            configuration: configuration,
            profileHash: profileHash,
            libraryHash: libraryHash,
            entityHashes: entityHashes,
            profileUpdatedAt: profileTS,
            settingsUpdatedAt: settingsTS
        )
    }

    // MARK: - Automatic Sync Resolution

    /// Resolves local and cloud state deterministically without prompting the user.
    static func resolve(
        state: SyncState,
        local: LocalSnapshot,
        remote: RemoteSnapshot?,
        sourceDeviceID: String? = nil,
        validate: ((CloudConfiguration) throws -> Void)? = nil
    ) throws -> Resolution {
        guard let remote else {
            if local.isDefaultOnly && !local.configuration.profile.hasConfiguredAccess {
                return Resolution(
                    action: .waitsForCloud,
                    profileUpdatedAt: local.profileUpdatedAt,
                    settingsUpdatedAt: local.settingsUpdatedAt
                )
            }
            var archive = local.configuration
            archive.profileUpdatedAt = local.profileUpdatedAt
            archive.settingsUpdatedAt = local.settingsUpdatedAt
            archive.sourceDeviceID = sourceDeviceID
            return Resolution(
                action: .uploadCloud(archive),
                profileUpdatedAt: local.profileUpdatedAt,
                settingsUpdatedAt: local.settingsUpdatedAt
            )
        }

        let firstSync = state.tag == nil
        let (mergedSettings, mergedSettingsTS) = mergeSettings(
            local: local.configuration.settings,
            remote: remote.configuration.settings,
            synced: state.syncedSettings,
            localTimestamps: local.settingsUpdatedAt,
            remoteTimestamps: remote.settingsUpdatedAt,
            localIsDefaultOnly: firstSync && local.isDefaultOnly && !local.configuration.profile.hasConfiguredAccess
        )
        let localSettingsDiffer = local.configuration.settings.contains { key, value in
            mergedSettings[key] != value
        }
        let remoteSettingsDiffer = mergedSettings != remote.configuration.settings

        let sameProfile = local.profileHash == remote.profileHash
        let hasValidCheckpoint = !firstSync && state.profileHash != nil
        let localLibraryChanged = hasValidCheckpoint
            && local.libraryHash != nil
            && state.libraryHash != nil
            && local.libraryHash != state.libraryHash
        let remoteLibraryChanged = hasValidCheckpoint
            && local.libraryHash != nil
            && remote.libraryHash != nil
            && state.libraryHash != nil
            && remote.libraryHash != state.libraryHash

        let localProfileChanged: Bool
        let remoteProfileChanged: Bool
        if hasValidCheckpoint {
            localProfileChanged = (local.profileHash != state.profileHash) || localLibraryChanged
            remoteProfileChanged = (remote.profileHash != state.profileHash) || remoteLibraryChanged
        } else {
            localProfileChanged = !(local.isDefaultOnly && !local.configuration.profile.hasConfiguredAccess)
            remoteProfileChanged = true
        }

        var winningProfile: Profile
        var winningLibrary: Data?
        var winningProfileTS: TimeInterval
        var needsLocalProfileApply = false
        var needsCloudProfileUpload = false

        let concurrentLibraryChanges = localLibraryChanged && remoteLibraryChanged && local.libraryHash != remote.libraryHash
        if sameProfile && !concurrentLibraryChanges {
            winningProfile = remote.configuration.profile
            winningProfileTS = max(local.profileUpdatedAt, remote.profileUpdatedAt)
            if local.configuration.library != nil && remote.configuration.library == nil {
                winningProfile = local.configuration.profile
                winningLibrary = local.configuration.library
                needsCloudProfileUpload = true
            } else if local.configuration.library == nil {
                winningLibrary = remote.configuration.library
            } else if local.libraryHash == remote.libraryHash {
                winningLibrary = remote.configuration.library
            } else if hasValidCheckpoint && !localLibraryChanged && remoteLibraryChanged {
                winningLibrary = remote.configuration.library
                needsLocalProfileApply = true
            } else if hasValidCheckpoint && localLibraryChanged && !remoteLibraryChanged {
                winningProfile = local.configuration.profile
                winningLibrary = local.configuration.library
                needsCloudProfileUpload = true
            } else if local.profileUpdatedAt > remote.profileUpdatedAt {
                winningProfile = local.configuration.profile
                winningLibrary = local.configuration.library
                winningProfileTS = local.profileUpdatedAt
                needsCloudProfileUpload = true
            } else {
                winningLibrary = remote.configuration.library
                winningProfileTS = remote.profileUpdatedAt
                needsLocalProfileApply = true
            }
        } else if !localProfileChanged && remoteProfileChanged {
            winningProfile = remote.configuration.profile
            winningLibrary = remote.configuration.library
            winningProfileTS = remote.profileUpdatedAt
            needsLocalProfileApply = true
        } else if localProfileChanged && !remoteProfileChanged {
            winningProfile = local.configuration.profile
            winningLibrary = local.configuration.library ?? remote.configuration.library
            winningProfileTS = local.profileUpdatedAt
            needsCloudProfileUpload = true
        } else if !hasValidCheckpoint {
            // First sync (or upgrading from an older checkpoint format without profileHash)
            // where both sides have different profiles.
            let localConfigured = local.configuration.profile.hasConfiguredAccess
            let localWins: Bool
            if local.isDefaultOnly && !localConfigured {
                localWins = false
            } else if local.profileUpdatedAt > 0 || remote.profileUpdatedAt > 0 {
                localWins = local.profileUpdatedAt > remote.profileUpdatedAt
            } else {
                localWins = configurationRichness(local.configuration) > configurationRichness(remote.configuration)
            }
            if localWins {
                winningProfile = local.configuration.profile
                winningLibrary = local.configuration.library ?? remote.configuration.library
                winningProfileTS = local.profileUpdatedAt
                needsCloudProfileUpload = true
            } else {
                winningProfile = remote.configuration.profile
                winningLibrary = remote.configuration.library
                winningProfileTS = remote.profileUpdatedAt
                needsLocalProfileApply = true
            }
        } else {
            // Both local and remote changed since the last synced checkpoint:
            // attempt validated 3-way entity merge first, falling back to LWW if contradictory.
            let localNewer = local.profileUpdatedAt > remote.profileUpdatedAt
            let chosenLibrary: Data?
            if local.configuration.library == nil {
                chosenLibrary = remote.configuration.library
            } else if remote.configuration.library == nil {
                chosenLibrary = local.configuration.library
            } else if !localLibraryChanged && remoteLibraryChanged {
                chosenLibrary = remote.configuration.library
            } else if localLibraryChanged && !remoteLibraryChanged {
                chosenLibrary = local.configuration.library
            } else {
                chosenLibrary = localNewer ? local.configuration.library : remote.configuration.library
            }

            let mergedProfile = try mergeProfiles(
                local: local.configuration.profile,
                remote: remote.configuration.profile,
                baseHashes: state.entityHashes,
                localNewer: localNewer
            )
            var mergedCandidate = CloudConfiguration(
                profile: mergedProfile,
                library: chosenLibrary,
                settings: mergedSettings,
                profileUpdatedAt: max(local.profileUpdatedAt, remote.profileUpdatedAt),
                settingsUpdatedAt: mergedSettingsTS,
                sourceDeviceID: sourceDeviceID
            )
            var mergeValid = true
            do {
                #if os(macOS)
                if concurrentLibraryChanges, let localData = local.configuration.library,
                   let remoteData = remote.configuration.library {
                    let library = try mergeLibraries(localData, remoteData, draft: mergedProfile,
                                                     baseHashes: state.entityHashes, localNewer: localNewer)
                    mergedCandidate.profile = library.snapshot().forCloud
                    mergedCandidate.library = try CloudConfiguration.encode(library)
                }
                #endif
                try validate?(mergedCandidate)
            } catch {
                mergeValid = false
            }
            if mergeValid {
                let mergedHash = try profileDigest(mergedCandidate.profile)
                let mergedLibraryHash = try mergedCandidate.library.map(libraryDigest)
                winningProfile = mergedCandidate.profile
                winningLibrary = mergedCandidate.library
                winningProfileTS = max(local.profileUpdatedAt, remote.profileUpdatedAt)
                needsLocalProfileApply = (mergedHash != local.profileHash)
                    || (local.configuration.library != nil && mergedLibraryHash != local.libraryHash)
                needsCloudProfileUpload = (mergedHash != remote.profileHash)
                    || (mergedLibraryHash != remote.libraryHash)
            } else if localNewer {
                winningProfile = local.configuration.profile
                winningLibrary = local.configuration.library ?? remote.configuration.library
                winningProfileTS = local.profileUpdatedAt
                needsCloudProfileUpload = true
            } else {
                winningProfile = remote.configuration.profile
                winningLibrary = remote.configuration.library
                winningProfileTS = remote.profileUpdatedAt
                needsLocalProfileApply = true
            }
        }

        let needsApply = needsLocalProfileApply || localSettingsDiffer
        var needsUpload = needsCloudProfileUpload || remoteSettingsDiffer
        #if os(macOS)
        // A phone can change the runtime profile while carrying the desktop
        // library unchanged. Confirm the normalized library with the server
        // before acknowledging a removed WireGuard Line.
        if needsLocalProfileApply, !needsUpload, local.configuration.library != nil, let winningLibrary {
            needsUpload = try ProfileLibrary.needsWireGuardRemovalFromCloudLibrary(winningLibrary, applying: winningProfile)
        }
        #endif
        let finalConfiguration = CloudConfiguration(
            profile: winningProfile,
            library: winningLibrary,
            settings: mergedSettings,
            profileUpdatedAt: winningProfileTS,
            settingsUpdatedAt: mergedSettingsTS,
            sourceDeviceID: sourceDeviceID
        )
        let action: Resolution.Action
        switch (needsApply, needsUpload) {
        case (true, true): action = .applyAndUpload(finalConfiguration)
        case (true, false): action = .applyLocal(finalConfiguration)
        case (false, true): action = .uploadCloud(finalConfiguration)
        case (false, false): action = .upToDate
        }
        return Resolution(
            action: action,
            profileUpdatedAt: winningProfileTS,
            settingsUpdatedAt: mergedSettingsTS
        )
    }

    static func mergeSettings(
        local: [String: String],
        remote: [String: String],
        synced: [String: String],
        localTimestamps: [String: TimeInterval],
        remoteTimestamps: [String: TimeInterval],
        localIsDefaultOnly: Bool
    ) -> ([String: String], [String: TimeInterval]) {
        let allKeys = Set(local.keys).union(remote.keys).sorted()
        var merged: [String: String] = [:]
        var timestamps: [String: TimeInterval] = [:]
        for key in allKeys {
            let lv = local[key]
            let rv = remote[key]
            let bv = synced[key]
            let lt = localTimestamps[key] ?? 0
            let rt = remoteTimestamps[key] ?? 0
            switch (lv, rv) {
            case (nil, let r?):
                merged[key] = r
                timestamps[key] = rt
            case (let l?, nil):
                if !localIsDefaultOnly {
                    merged[key] = l
                    timestamps[key] = lt
                }
            case (let l?, let r?) where l == r:
                merged[key] = l
                timestamps[key] = max(lt, rt)
            case (let l?, let r?):
                if localIsDefaultOnly {
                    merged[key] = r
                    timestamps[key] = rt
                } else if let bv, l == bv {
                    merged[key] = r
                    timestamps[key] = rt
                } else if let bv, r == bv {
                    merged[key] = l
                    timestamps[key] = lt
                } else if lt > rt {
                    merged[key] = l
                    timestamps[key] = lt
                } else {
                    merged[key] = r
                    timestamps[key] = rt
                }
            default:
                break
            }
        }
        return (merged, timestamps)
    }

    static func mergeProfiles(
        local: Profile,
        remote: Profile,
        baseHashes: [String: String],
        localNewer: Bool
    ) throws -> Profile {
        var result = localNewer ? local : remote
        result.lines = try mergeCollection(
            kind: "line",
            local: local.lines,
            remote: remote.lines,
            baseHashes: baseHashes,
            localNewer: localNewer,
            digest: { try sha256($0.canonicalForCloudSync) }
        )
        result.ruleSets = try mergeCollection(
            kind: "rule",
            local: local.ruleSets,
            remote: remote.ruleSets,
            baseHashes: baseHashes,
            localNewer: localNewer,
            digest: sha256
        )
        result.scenarios = try mergeCollection(
            kind: "scenario",
            local: local.scenarios,
            remote: remote.scenarios,
            baseHashes: baseHashes,
            localNewer: localNewer,
            digest: sha256
        )
        result.subscriptions = try mergeCollection(
            kind: "sub",
            local: local.subscriptions,
            remote: remote.subscriptions,
            baseHashes: baseHashes,
            localNewer: localNewer,
            digest: { sub in
                var normalized = sub
                normalized.lines = normalized.lines.map(\.canonicalForCloudSync)
                return try sha256(normalized)
            }
        )
        if !result.scenarios.contains(where: { $0.id == result.activeScenarioID }) {
            let fallback = localNewer ? remote.activeScenarioID : local.activeScenarioID
            if result.scenarios.contains(where: { $0.id == fallback }) {
                result.activeScenarioID = fallback
            } else {
                result.activeScenarioID = result.scenarios.first?.id ?? ""
            }
        }
        return result
    }

    static func mergeCollection<T: Identifiable>(
        kind: String,
        local: [T],
        remote: [T],
        baseHashes: [String: String],
        localNewer: Bool,
        digest: (T) throws -> String
    ) throws -> [T] where T.ID == String {
        let localMap = Dictionary(local.map { ($0.id, $0) }, uniquingKeysWith: { first, _ in first })
        let remoteMap = Dictionary(remote.map { ($0.id, $0) }, uniquingKeysWith: { first, _ in first })
        let primaryOrder = (localNewer ? local : remote).map(\.id)
        let secondaryOrder = (localNewer ? remote : local).map(\.id)
        var seen = Set<String>()
        var orderedIDs: [String] = []
        for id in primaryOrder + secondaryOrder where seen.insert(id).inserted {
            orderedIDs.append(id)
        }

        var merged: [T] = []
        for id in orderedIDs {
            let key = "\(kind):\(id)"
            let baseHash = baseHashes[key]
            switch (localMap[id], remoteMap[id]) {
            case (let l?, let r?):
                let lHash = try digest(l)
                let rHash = try digest(r)
                if lHash == rHash {
                    merged.append(localNewer ? l : r)
                } else if let baseHash, lHash == baseHash {
                    merged.append(r)
                } else if let baseHash, rHash == baseHash {
                    merged.append(l)
                } else {
                    merged.append(localNewer ? l : r)
                }
            case (let l?, nil):
                guard let baseHash else {
                    merged.append(l)
                    continue
                }
                let lHash = try digest(l)
                if lHash != baseHash && localNewer {
                    merged.append(l)
                }
            case (nil, let r?):
                guard let baseHash else {
                    merged.append(r)
                    continue
                }
                let rHash = try digest(r)
                if rHash != baseHash && !localNewer {
                    merged.append(r)
                }
            case (nil, nil):
                break
            }
        }
        return merged
    }

    private static func configurationRichness(_ configuration: CloudConfiguration) -> Int {
        let configuredLines = configuration.profile.lines.filter(\.hasConfiguredAccess).count
        let nonDefaultLines = configuration.profile.lines.filter { $0.type != "direct" }.count
        let desktopBonus = configuration.library != nil ? 2 : 0
        return configuredLines * 10
            + nonDefaultLines
            + configuration.profile.ruleSets.count
            + configuration.profile.scenarios.count
            + configuration.profile.subscriptions.count * 5
            + desktopBonus
    }

    // MARK: - Canonical Digests

    static func profileDigest(_ profile: Profile) throws -> String {
        try sha256(profile.canonicalForCloudSync)
    }

    static func libraryDigest(_ data: Data) throws -> String {
        if var object = (try? JSONSerialization.jsonObject(with: data)) as? [String: Any] {
            // Ignore per-device UI/scenario selections in macOS ProfileLibrary so
            // browsing another source tab or switching active scenarios does not
            // create spurious cloud diffs.
            object.removeValue(forKey: "activeScenarioID")
            object.removeValue(forKey: "editingProfileID")
            if let canonical = try? JSONSerialization.data(withJSONObject: object, options: [.sortedKeys]) {
                return Data(SHA256.hash(data: canonical)).base64EncodedString()
            }
        }
        return Data(SHA256.hash(data: data)).base64EncodedString()
    }

    static func combinedProfileDigest(_ configuration: CloudConfiguration) throws -> String {
        let p = try profileDigest(configuration.profile)
        let l = try configuration.library.map(libraryDigest) ?? ""
        return Data(SHA256.hash(data: Data((p + "|" + l).utf8))).base64EncodedString()
    }

    static func entityDigests(for profile: Profile) throws -> [String: String] {
        let canonical = profile.canonicalForCloudSync
        var map: [String: String] = [:]
        for line in canonical.lines {
            map["line:\(line.id)"] = try sha256(line)
        }
        for rule in canonical.ruleSets {
            map["rule:\(rule.id)"] = try sha256(rule)
        }
        for scenario in canonical.scenarios {
            map["scenario:\(scenario.id)"] = try sha256(scenario)
        }
        for sub in canonical.subscriptions {
            map["sub:\(sub.id)"] = try sha256(sub)
        }
        return map
    }

    static func entityDigests(for configuration: CloudConfiguration) throws -> [String: String] {
        var hashes = try entityDigests(for: configuration.profile)
        #if os(macOS)
        if let data = configuration.library,
           let library = try? JSONDecoder().decode(ProfileLibrary.self, from: data).validated() {
            try addLibraryDigests(library, to: &hashes)
        }
        #endif
        return hashes
    }

    static func sha256<T: Encodable>(_ value: T) throws -> String {
        Data(SHA256.hash(data: try CloudConfiguration.encode(value))).base64EncodedString()
    }
}

struct CloudSyncNoticeToggle: View {
    @ObservedObject var sync: ConfigurationSync
    let chinese: Bool

    var body: some View {
        Toggle(chinese ? "通过 iCloud 同步配置和密码" : "Sync configuration and passwords with iCloud",
               isOn: Binding(get: { sync.enabled }, set: sync.setEnabled))
            .accessibilityIdentifier("data-use-icloud-sync")
    }
}

struct CloudConfigurationSettings: View {
    @ObservedObject var sync: ConfigurationSync
    let chinese: Bool
    var showNotice: (() -> Void)? = nil
    @State private var confirm = false

    private var toggleRow: some View {
        Toggle(chinese ? "iCloud 同步" : "iCloud Sync", isOn: Binding(
            get: { sync.enabled }, set: { if $0 { confirm = true } else { sync.setEnabled(false) } }
        ))
        .disabled(sync.busy)
        .alert(chinese ? "通过 iCloud 同步？" : "Sync through iCloud?", isPresented: $confirm) {
            Button(chinese ? "开启同步" : "Enable sync") { sync.setEnabled(true) }
            Button(chinese ? "取消" : "Cancel", role: .cancel) {}
        } message: {
            Text(chinese ? "配置、偏好、VPN 密码和订阅地址将存入你的私人 iCloud，其他开启同步的 XDial 设备可以读取。" : "Your private iCloud will store configuration, preferences, VPN passwords and subscription URLs for your other XDial devices with sync enabled.")
        }
    }

    @ViewBuilder
    private var actionButton: some View {
        if !sync.noticeAccepted, let showNotice {
            Button(chinese ? "查看数据使用说明" : "Review data use notice", action: showNotice)
                .disabled(sync.busy)
        } else {
            Button {
                Task { await sync.sync() }
            } label: {
                #if os(macOS)
                Text(chinese ? "立即同步" : "Sync now")
                #else
                HStack {
                    Text(sync.busy
                         ? (chinese ? "正在同步…" : "Syncing…")
                         : (chinese ? "立即同步" : "Sync now"))
                    if sync.busy {
                        Spacer()
                        ProgressView()
                    }
                }
                #endif
            }
            .disabled(sync.busy)
        }
    }

    var body: some View {
        #if os(macOS)
        VStack(alignment: .leading, spacing: 8) {
            toggleRow
            let text = sync.statusText(chinese: chinese)
            if sync.enabled || !text.isEmpty {
                HStack(spacing: 10) {
                    if sync.enabled {
                        actionButton
                    }
                    if !text.isEmpty {
                        Text(text)
                            .font(.system(size: 11))
                            .foregroundStyle(.secondary)
                            .fixedSize(horizontal: false, vertical: true)
                    }
                }
            }
        }
        #else
        // Inside iOS and tvOS Form Sections, emit sibling rows rather than a VStack
        // so the Apple TV focus engine and iPhone tap targets address each control
        // independently.
        Group {
            toggleRow
            if sync.enabled {
                actionButton
            }
            let text = sync.statusText(chinese: chinese)
            if !sync.busy, !text.isEmpty {
                Text(text)
                    .font(.footnote)
                    .foregroundStyle(.secondary)
            }
        }
        #endif
    }
}
