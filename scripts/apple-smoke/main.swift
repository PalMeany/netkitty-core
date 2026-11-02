// Exercises the Swift bindings against the built library: objects, async calls, typed
// errors and every foreign trait. Run through scripts/apple-smoke/run.sh.

import Foundation

final class MemorySecrets: SecretStore, @unchecked Sendable {
    private var values: [String: Data] = [:]
    private let lock = NSLock()

    func get(key: String) throws -> Data? {
        lock.lock(); defer { lock.unlock() }
        return values[key]
    }

    func set(key: String, value: Data) throws {
        lock.lock(); defer { lock.unlock() }
        values[key] = value
    }

    func delete(key: String) throws {
        lock.lock(); defer { lock.unlock() }
        values.removeValue(forKey: key)
    }
}

final class Verifier: HostKeyVerifier, @unchecked Sendable {
    func confirmNewHost(key: PresentedHostKey) async -> Bool { false }
}

final class Terminal: TerminalDelegate, @unchecked Sendable {
    func onOutput(bytes: Data) {}
    func onClosed(exitStatus: UInt32?) {}
}

final class Transfer: TransferDelegate, @unchecked Sendable {
    func onProgress(doneBytes: UInt64, totalBytes: UInt64?) {}
}

final class Sync: SyncDelegate, @unchecked Sendable {
    func onSynced(summary: SyncSummary) {}
    func onSyncFailed(message: String) {}
    func onLiveState(state: LiveState) {}
}

func check(_ condition: Bool, _ message: String) {
    if !condition {
        print("FAILED: \(message)")
        exit(1)
    }
    print("ok: \(message)")
}

@main
struct Smoke {
    static func main() async throws {
        let directory = FileManager.default.temporaryDirectory
            .appendingPathComponent(UUID().uuidString)
        try FileManager.default.createDirectory(at: directory, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: directory) }

        check(defaultServerUrl() == "https://api.netkitty.dev", "default server URL")

        let secrets = MemorySecrets()
        let core = try NetKittyCore(
            dbPath: directory.appendingPathComponent("vault.db").path,
            deviceName: "Smoke Mac",
            platform: .macos,
            secretStore: secrets,
            serverUrl: nil,
            allowInsecure: false
        )
        check(try core.status().hasVault == false, "no vault at first")

        try await core.createLocalVault()
        check(try secrets.get(key: "account_key")?.count == 32, "account key in the SecretStore")

        let id = try core.saveHost(record: HostRecord(
            id: nil, label: "web", address: "192.0.2.1", port: 22, groupId: nil, identityId: nil,
            tags: ["a"], notes: nil, keepaliveSecs: nil, jumpHostIds: [], agentForwarding: false,
            startupSnippetId: nil, readOnly: false, extraJson: ""
        ))
        check(try core.listHosts().first?.id == id, "saved host listed")

        core.lock()
        do {
            _ = try core.listHosts()
            check(false, "a locked vault must refuse")
        } catch CoreError.Locked {
            print("ok: locked vault refuses with a typed error")
        }
        try await core.unlock()
        check(try core.listHosts().count == 1, "unlock brings the host back")

        do {
            try checkNewPassword(password: "short")
            check(false, "a weak password must be refused")
        } catch let CoreError.WeakPassword(reason) {
            print("ok: weak password refused: \(reason)")
        }

        do {
            _ = try await validateServer(url: "http://example.com", allowInsecure: false)
            check(false, "plain http must be refused")
        } catch CoreError.InvalidServerUrl {
            print("ok: plain http refused")
        }
        do {
            _ = try await validateServer(url: "http://127.0.0.1:9", allowInsecure: false)
            check(false, "a dead server must fail")
        } catch CoreError.Network {
            print("ok: async call returned a typed network error")
        }

        // A closed port, to prove that the async foreign verifier type-checks and links.
        do {
            _ = try await core.connectDirect(
                details: DirectConnection(
                    host: "127.0.0.1", port: 9, username: "u", password: "p",
                    privateOpenssh: nil, passphrase: nil, keepaliveSecs: nil
                ),
                verifier: Verifier()
            )
            check(false, "nothing listens on this port")
        } catch CoreError.Ssh {
            print("ok: SSH failure surfaces as a typed error")
        }

        _ = CancelHandle()
        _ = Terminal()
        _ = Transfer()
        core.startLive(delegate: Sync())
        core.stopLive()
        print("Swift smoke test passed")
    }
}
