import CryptoKit
import Darwin
import Foundation
import XCTest

final class WireGuardProfileTests: XCTestCase {
    private let keys = [17, 18].map { Data(repeating: UInt8($0), count: 32).base64EncodedString() }

    private func fixture() throws -> Profile {
        let lines: [[String: Any]] = keys.enumerated().map { index, key in
            [
                "id": "wg-\(index)", "name": index == 0 ? "Dual stack" : "IPv4 only",
                "type": "wireguard", "enabled": true, "udp": true,
                "wg_addresses": index == 0 ? ["192.0.2.2/32", "2001:db8::2/128"] : ["192.0.2.3/32"],
                "wg_allowed_ips": index == 0 ? ["0.0.0.0/0", "::/0"] : ["0.0.0.0/0"],
                "wg_dns": ["192.0.2.53", "198.51.100.53"], "wg_mtu": 1280,
                "wg_persistent_keepalive": 25, "wg_remote_dns_resolve": true,
                "wg_server": "203.0.113.\(index + 1)", "wg_port": 51820 + index,
                "wg_public_key": Data(repeating: UInt8(19 + index), count: 32).base64EncodedString(),
                "wg_private_key": key,
            ]
        }
        return try JSONDecoder().decode(Profile.self, from: JSONSerialization.data(withJSONObject: [
            "profile_id": "wg-file", "lines": lines,
            "scenarios": [["id": "imported", "name": "Imported", "default_line_id": "wg-0"]],
            "active_scenario_id": "imported",
        ]))
    }

    func testGoDocumentFieldsSurviveEncryptedLibraryAndCloudRoundTrip() throws {
        let profile = try fixture()
        let directory = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString, isDirectory: true)
        try FileManager.default.createDirectory(at: directory, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: directory) }
        let key = SymmetricKey(size: .bits256)
        let store = ProfileLibraryStore(directory: directory, keyProvider: { _ in key })
        var library = ProfileLibrary()
        let initialScenario = try XCTUnwrap(library.scenarios.first)
        var draft = library.snapshot()
        let work = Line(id: "work", name: "Work", type: "vpn", vpnServer: "vpn.example.test",
                        vpnUsername: "fixture", vpnPassword: "fixture")
        draft.lines.append(work)
        draft.scenarios[0].defaultLineID = work.id
        library.applyDraft(draft, editingProfileID: library.editingProfileID)
        try library.insert(ProfileRecord(id: "wg-file", name: "WireGuard", profile: profile))
        XCTAssertEqual(library.activeScenarioID, initialScenario.id)
        XCTAssertEqual(library.scenarios.first { $0.id == "imported" }?.defaultLineID, "wg-0")

        draft = library.snapshot()
        let scenarioIndex = try XCTUnwrap(draft.scenarios.firstIndex { $0.id == initialScenario.id })
        for (index, line) in profile.lines.enumerated() {
            let rule = RuleSet(id: "domain-\(index)", name: "Domain \(index)", type: "manual",
                               domains: ["domain\(index).example.test"])
            draft.ruleSets.append(rule)
            draft.scenarios[scenarioIndex].bindings.append(
                RuleBinding(ruleSetID: rule.id, lineID: line.id)
            )
        }
        XCTAssertEqual(draft.scenarios[scenarioIndex].defaultLineID, work.id)
        library.applyDraft(draft, editingProfileID: library.editingProfileID)
        try store.save(library)
        let encrypted = try Data(contentsOf: directory.appendingPathComponent("profiles.enc"))
        XCTAssertFalse(keys.contains { encrypted.range(of: Data($0.utf8)) != nil })
        let reopened = try XCTUnwrap(store.load())
        let saved = reopened.snapshot()
        XCTAssertEqual(saved.scenarios.first { $0.id == initialScenario.id }?.defaultLineID, work.id)
        XCTAssertEqual(saved.scenarios.first { $0.id == initialScenario.id }?.bindings.map(\.lineID), ["wg-0", "wg-1"])
        XCTAssertNil(ConnectionConfigurationBlocker.evaluate(saved.scenarios[scenarioIndex], in: saved))
        let record = try XCTUnwrap(reopened.profiles.first { $0.id == "wg-file" })
        XCTAssertEqual(record.profile.lines, profile.lines)
        XCTAssertTrue(record.profile.hasConfiguredAccess)
        let (cloudSnapshot, cloudLibrary) = try reopened.portableCloudPayload()
        let restored = try JSONDecoder().decode(ProfileLibrary.self, from: cloudLibrary)
        XCTAssertEqual(restored.profiles.first { $0.id == "wg-file" }?.profile.lines, record.profile.lines)
        let cloud = try CloudConfiguration.encode(cloudSnapshot)
        let object = try XCTUnwrap(JSONSerialization.jsonObject(with: cloud) as? [String: Any])
        let lines = try XCTUnwrap(object["lines"] as? [[String: Any]]).filter { $0["type"] as? String == "wireguard" }
        XCTAssertEqual(lines.count, 2)
        for (index, line) in lines.enumerated() {
            XCTAssertEqual(line["wg_addresses"] as? [String], index == 0 ? ["192.0.2.2/32", "2001:db8::2/128"] : ["192.0.2.3/32"])
            XCTAssertEqual(line["wg_allowed_ips"] as? [String], index == 0 ? ["0.0.0.0/0", "::/0"] : ["0.0.0.0/0"])
            XCTAssertEqual(line["wg_dns"] as? [String], ["192.0.2.53", "198.51.100.53"])
            XCTAssertEqual(line["wg_mtu"] as? Int, 1280)
            XCTAssertEqual(line["wg_persistent_keepalive"] as? Int, 25)
            XCTAssertEqual(line["wg_remote_dns_resolve"] as? Bool, true)
            XCTAssertEqual(line["wg_server"] as? String, "203.0.113.\(index + 1)")
            XCTAssertEqual(line["wg_port"] as? Int, 51820 + index)
            XCTAssertEqual(line["wg_public_key"] as? String, Data(repeating: UInt8(19 + index), count: 32).base64EncodedString())
            XCTAssertTrue(line["wg_private_key"] as? String == keys[index])
        }
        XCTAssertEqual(reopened.scenarios.first { $0.id == "imported" }?.defaultLineID, "wg-0")
    }

    func testWireGuardSchemaUpgradeBacksUpOriginalAndDowngradesAfterDeletion() throws {
        let directory = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString, isDirectory: true)
        try FileManager.default.createDirectory(at: directory, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: directory) }
        let key = SymmetricKey(size: .bits256)
        let store = ProfileLibraryStore(directory: directory, keyProvider: { _ in key })
        let file = directory.appendingPathComponent("profiles.enc")
        try store.save(ProfileLibrary())
        let original = try Data(contentsOf: file)
        var library = try XCTUnwrap(store.load())
        XCTAssertEqual(library.schemaVersion, 3)
        let source = try fixture()
        try library.insert(ProfileRecord(id: "wg-file", name: "WireGuard", profile: source, baseline: source))
        try store.save(library)
        let preview = try XCTUnwrap(store.load(readOnly: true))
        XCTAssertEqual(preview.schemaVersion, 5)
        XCTAssertEqual(preview.profiles.first { $0.id == "wg-file" }?.profile.lines, source.lines)
        func backups() throws -> [URL] {
            try FileManager.default.contentsOfDirectory(at: directory, includingPropertiesForKeys: nil)
                .filter { $0.lastPathComponent.hasPrefix("profiles-before-global-") }
        }
        let upgradeBackup = try backups()
        XCTAssertEqual(upgradeBackup.count, 1)
        if let backup = upgradeBackup.first { XCTAssertEqual(try Data(contentsOf: backup), original) }
        try store.save(preview)
        XCTAssertEqual(try backups(), upgradeBackup)
        var removed = preview
        removed.scenarios.removeAll { $0.id == "imported" }
        removed.scenarioSources.removeValue(forKey: "imported")
        try store.save(removed.removingProfile("wg-file"))
        XCTAssertEqual(try store.load()?.schemaVersion, 3)
        XCTAssertEqual(try backups(), upgradeBackup)
    }

    func testSchemaUpgradeWriteFailureRetainsTheOriginalEncryptedFile() throws {
        let directory = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString, isDirectory: true)
        try FileManager.default.createDirectory(at: directory, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: directory) }
        let key = SymmetricKey(size: .bits256)
        let store = ProfileLibraryStore(directory: directory, keyProvider: { _ in key })
        let file = directory.appendingPathComponent("profiles.enc")
        try store.save(ProfileLibrary())
        let original = try Data(contentsOf: file)
        var library = try XCTUnwrap(store.load())
        try library.insert(ProfileRecord(id: "wg-file", name: "WireGuard", profile: fixture()))

        guard chflags(file.path, UInt32(UF_IMMUTABLE)) == 0 else {
            return XCTFail("Could not make the synthetic encrypted file immutable: \(errno)")
        }
        defer { _ = chflags(file.path, 0) }
        XCTAssertThrowsError(try store.save(library))
        XCTAssertEqual(try Data(contentsOf: file), original)
        XCTAssertEqual(try store.load(readOnly: true)?.schemaVersion, 3)
        let entries = try FileManager.default.contentsOfDirectory(at: directory, includingPropertiesForKeys: nil)
        let backup = try XCTUnwrap(entries.first { $0.lastPathComponent.hasPrefix("profiles-before-global-") })
        XCTAssertEqual(try Data(contentsOf: backup), original)
    }

    func testBaselineAndMobileSubscriptionKeepRequiredCloudSchema() throws {
        var library = ProfileLibrary()
        let source = try fixture()
        var baseline = Profile()
        let subscription = Subscription(id: "legacy", name: "Legacy", url: "https://fixture.example")
        var wireGuardSubscription = subscription
        wireGuardSubscription.lines = source.lines
        baseline.subscriptions = [wireGuardSubscription]
        library.profiles[0].baseline = baseline
        let (snapshot, data) = try library.portableCloudPayload()
        XCTAssertFalse(snapshot.lines.contains { $0.type == "wireguard" })
        let portable = try JSONDecoder().decode(ProfileLibrary.self, from: data)
        XCTAssertEqual(portable.schemaVersion, 5)
        XCTAssertEqual(try ProfileLibrary().applyingCloudProfile(snapshot, library: data).schemaVersion, 5)
        let archive = CloudConfiguration(profile: snapshot, library: data, settings: [:])
        XCTAssertEqual(try JSONDecoder().decode(CloudConfiguration.self, from: CloudConfiguration.encode(archive)).version, 2)

        library.profiles[0].baseline = nil
        var draft = library.snapshot()
        draft.subscriptions = [wireGuardSubscription]
        let applied = try library.applyingCloudProfile(draft, library: nil)
        XCTAssertEqual(applied.schemaVersion, 5)
        XCTAssertEqual(applied.mobileSubscriptions[0].lines, source.lines)
        draft.subscriptions = [subscription]
        let removed = try applied.applyingCloudProfile(draft, library: nil)
        XCTAssertEqual(removed.schemaVersion, 4)
        let (removedSnapshot, removedData) = try removed.portableCloudPayload()
        let removedArchive = CloudConfiguration(profile: removedSnapshot, library: removedData, settings: [:])
        XCTAssertEqual(try JSONDecoder().decode(CloudConfiguration.self, from: CloudConfiguration.encode(removedArchive)).version, 1)
    }

    @MainActor
    func testMobileWireGuardDeletionPrunesTheCloudLibraryExactlyOnce() async throws {
        for (keepsSecondLine, keepsBaseline) in [(false, false), (true, false), (false, true)] {
            var source = try fixture()
            source.scenarios = []
            source.activeScenarioID = ""
            if !keepsSecondLine { source.lines.removeLast() }
            var desktop = ProfileLibrary()
            try desktop.insert(ProfileRecord(id: "wg-file", name: "WireGuard", profile: source,
                                             baseline: keepsBaseline ? source : nil))
            let (profile, data) = try desktop.portableCloudPayload()
            let archive = CloudConfiguration(profile: profile, library: data, settings: [:], profileUpdatedAt: 10)
            let common = try ConfigurationSync.makeRemoteSnapshot(tag: "common", configuration: archive, recordModifiedAt: 10)

            var mobile = archive
            mobile.library = nil
            mobile.profile.lines.removeAll { $0.id == "wg-0" }
            let mobileAfterDeletion = try ConfigurationSync.makeRemoteSnapshot(tag: "mobile", configuration: mobile, recordModifiedAt: 20)
            let mobileResolution = try ConfigurationSync.resolve(
                state: checkpoint(common, includesLibrary: false), local: localSnapshot(mobileAfterDeletion, time: 20), remote: common
            )
            guard case let .uploadCloud(staleArchive) = mobileResolution.action else {
                return XCTFail("The phone did not upload its deletion")
            }
            XCTAssertTrue(staleArchive.library == data, "The mobile upload preserves the opaque desktop library")
            let stale = try ConfigurationSync.makeRemoteSnapshot(tag: "mobile", configuration: staleArchive, recordModifiedAt: 20)
            let desktopState = checkpoint(common)
            let desktopLocal = localSnapshot(common, time: 10)
            let desktopResolution = try ConfigurationSync.resolve(state: desktopState, local: desktopLocal, remote: stale)
            guard case let .applyAndUpload(candidate) = desktopResolution.action else {
                return XCTFail("The desktop acknowledged the deletion without pruning its cloud library")
            }

            let suite = "wireguard-sync-" + UUID().uuidString
            let defaults = try XCTUnwrap(UserDefaults(suiteName: suite))
            defer { defaults.removePersistentDomain(forName: suite) }
            let sync = ConfigurationSync(defaults: defaults)
            var captured = archive
            var applied = false
            sync.configure(noticeAccepted: false, capture: { captured }, apply: { incoming in
                applied = true
                captured = incoming
            }, prepareMergedUpload: { incoming in
                var normalized = incoming
                let library = try desktop.applyingCloudProfile(incoming.profile, library: incoming.library)
                normalized.library = try library.portableCloudPayload().1
                return normalized
            })
            do {
                _ = try await sync.uploadAndApplyMerge(candidate, basedOn: desktopLocal, owner: "fixture", readTag: stale.tag) { _ in
                    throw CancellationError()
                }
                XCTFail("An unconfirmed upload was treated as synced")
            } catch is CancellationError {}
            XCTAssertFalse(applied)
            XCTAssertEqual(captured, archive)

            let didApply = try await sync.uploadAndApplyMerge(candidate, basedOn: desktopLocal, owner: "fixture", readTag: stale.tag) { upload in
                let bytes: Data = try CloudConfiguration.encode(upload)
                let decoded = try JSONDecoder().decode(CloudConfiguration.self, from: bytes)
                XCTAssertEqual(decoded.version, keepsSecondLine || keepsBaseline ? 2 : 1)
                let uploadedLibrary = try JSONDecoder().decode(ProfileLibrary.self, from: XCTUnwrap(decoded.library))
                XCTAssertEqual(uploadedLibrary.schemaVersion, keepsSecondLine || keepsBaseline ? 5 : 3)
                XCTAssertFalse(uploadedLibrary.snapshot().lines.contains { $0.id == "wg-0" })
                XCTAssertEqual(uploadedLibrary.snapshot().lines.contains { $0.id == "wg-1" }, keepsSecondLine)
                let record = try XCTUnwrap(uploadedLibrary.profiles.first { $0.id == "wg-file" })
                XCTAssertEqual(record.baseline?.lines.contains { $0.id == "wg-0" } == true, keepsBaseline)
                XCTAssertEqual(String(decoding: try XCTUnwrap(decoded.library), as: UTF8.self).contains(keys[0]), keepsBaseline)
                return "normalized"
            }
            XCTAssertTrue(didApply)
            XCTAssertTrue(applied)
            let saved = try ConfigurationSync.makeRemoteSnapshot(tag: "normalized", configuration: captured, recordModifiedAt: 20)
            let next = try ConfigurationSync.resolve(state: checkpoint(saved), local: localSnapshot(saved, time: 20), remote: saved)
            XCTAssertEqual(next.action, .upToDate)
        }
    }

    private func checkpoint(_ snapshot: ConfigurationSync.RemoteSnapshot, includesLibrary: Bool = true) -> ConfigurationSync.SyncState {
        .init(tag: snapshot.tag, profileHash: snapshot.profileHash, libraryHash: includesLibrary ? snapshot.libraryHash : nil,
              entityHashes: snapshot.entityHashes, syncedSettings: snapshot.configuration.settings)
    }

    private func localSnapshot(_ snapshot: ConfigurationSync.RemoteSnapshot, time: TimeInterval) -> ConfigurationSync.LocalSnapshot {
        .init(configuration: snapshot.configuration, profileHash: snapshot.profileHash, libraryHash: snapshot.libraryHash,
              entityHashes: snapshot.entityHashes, isDefaultOnly: false, profileUpdatedAt: time, settingsUpdatedAt: [:])
    }

    func testDiagnosticRedactionAtEveryNestingLevel() throws {
        let input: [String: Any] = ["lines": [["wg_private_key": keys[0]]],
                                    "subscriptions": [["lines": [["wg_private_key": keys[1]]]]]]
        let redacted = try JSONSerialization.data(withJSONObject: DebugStateRedactor.redactSecrets(input))
        let output = String(decoding: redacted, as: UTF8.self)
        XCTAssertFalse(keys.contains { output.contains($0) })
    }

    @MainActor
    func testWireGuardIsUsableOnlyThroughDirectScenarioBindingsAndCommittedProbes() throws {
        var profile = try fixture()
        let scenario = try XCTUnwrap(profile.scenarios.first)
        let line = try XCTUnwrap(profile.lines.first)
        XCTAssertNil(ConnectionConfigurationBlocker.evaluate(scenario, in: profile))
        profile.lines[0].wgPrivateKey = nil
        XCTAssertEqual(ConnectionConfigurationBlocker.evaluate(scenario, in: profile)?.lineID, line.id)
        profile.lines.append(Line(id: "direct", name: "Direct", type: "direct"))
        profile.ruleSets = [RuleSet(id: "disabled", name: "Disabled", type: "manual", enabled: false)]
        var disabledBinding = scenario
        disabledBinding.defaultLineID = "direct"
        disabledBinding.bindings = [RuleBinding(ruleSetID: "disabled", lineID: line.id)]
        XCTAssertNil(ConnectionConfigurationBlocker.evaluate(disabledBinding, in: profile))
        profile.ruleSets[0].enabled = true
        XCTAssertEqual(ConnectionConfigurationBlocker.evaluate(disabledBinding, in: profile)?.lineID, line.id)
        var draft = profile.lines[0]
        XCTAssertTrue(try draft.keepingCredentials(of: line).wgPrivateKey == line.wgPrivateKey)
        draft.wgPort = 51825
        XCTAssertThrowsError(try draft.keepingCredentials(of: line))
        draft.wgPrivateKey = keys[1]
        XCTAssertTrue(try draft.keepingCredentials(of: line).wgPrivateKey == keys[1])
        profile.lines.append(Line(id: "group", name: "Group", type: "selector"))
        XCTAssertThrowsError(try profile.addLineGroupMember(line.id, to: "group"))

        let store = LineLatencyStore()
        store.standaloneRequest = { _, _ in throw CancellationError() }
        XCTAssertFalse(store.canTest(line, profileID: profile.profileID))
        XCTAssertEqual(store.testRequirement(line, profileID: profile.profileID), .connection)
        store.bind(transactionID: "synthetic", profileID: profile.profileID, lines: [line])
        XCTAssertTrue(store.canTest(line, profileID: profile.profileID))
    }

    func testResourceFetchingRejectsWireGuardBeforeStartingAnotherTunnel() throws {
        let profile = try fixture()
        XCTAssertTrue(ProfileSourceLineFetch.selectableLines(profile.lines).isEmpty)
        var library = ProfileLibrary()
        var resourceProfile = profile
        resourceProfile.ruleSets = [RuleSet(id: "rule-download", name: "Download", type: "url",
                                           url: "https://example.test/rules.srs", fetchLineID: "wg-0")]
        XCTAssertThrowsError(try library.insert(ProfileRecord(id: "wg-file", name: "WireGuard", profile: resourceProfile)))
        for line in profile.lines {
            for transaction: String? in [nil, "synthetic-transaction"] {
                let route = ProfileSourceLineFetch.route(
                    lineID: line.id, lines: profile.lines, committedTransactionID: transaction, transactionInFlight: false
                )
                guard case .reject = route else {
                    XCTFail("WireGuard was selected as a subscription fetch route")
                    continue
                }
            }
        }
    }
}
