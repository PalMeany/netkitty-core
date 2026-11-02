// Exercises the Swift bindings against the built library: objects, async calls, typed
// errors, every foreign trait and a real SSH sign-in. Run through
// scripts/apple-smoke/run.sh.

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
    func confirmNewHost(key: PresentedHostKey) async -> Bool { true }
}

/// Answers each prompt from the script. `nil` cancels, and so does running out.
final class Prompter: AuthPrompter, @unchecked Sendable {
    private let lock = NSLock()
    private var script: [[String]?]
    private var requests: [AuthPromptRequest] = []

    init(_ script: [[String]?]) { self.script = script }

    var seen: [AuthPromptRequest] {
        lock.lock()
        defer { lock.unlock() }
        return requests
    }

    private func next(_ request: AuthPromptRequest) -> [String]? {
        lock.lock()
        defer { lock.unlock() }
        requests.append(request)
        return script.isEmpty ? nil : script.removeFirst()
    }

    func prompt(request: AuthPromptRequest) async -> AuthPromptResponse {
        if let values = next(request) {
            return .answers(values: values)
        }
        return .cancelled
    }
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

        // A real sign-in through both async foreign traits.
        guard let portText = ProcessInfo.processInfo.environment["NETKITTY_SMOKE_SSH_PORT"],
            let port = UInt16(portText)
        else {
            fatalError("Run this through scripts/apple-smoke/run.sh")
        }
        let details = DirectConnection(
            host: "127.0.0.1", port: port, username: "alice", password: nil,
            privateOpenssh: nil, passphrase: nil, keepaliveSecs: nil
        )
        let answering = Prompter([["fixture-password"], ["123"]])
        let connection = try await core.connectDirect(
            details: details, verifier: Verifier(), prompter: answering
        )
        try await connection.close()
        let seen = answering.seen
        check(seen.count == 2, "both keyboard-interactive rounds reached Swift")
        check(seen[0].kind == .keyboardInteractive, "prompt kind")
        check(seen[0].fields[0].text == "Password: ", "prompt text")
        check(!seen[0].fields[0].echo && seen[1].fields[0].echo, "echo flags")
        check(seen[0].username == "alice" && seen[0].port == port, "prompt target")
        print("ok: keyboard-interactive signed in through AuthPrompter")

        do {
            _ = try await core.connectDirect(
                details: details, verifier: Verifier(), prompter: Prompter([nil])
            )
            check(false, "a cancelled prompt must fail")
        } catch CoreError.AuthCancelled {
            print("ok: cancelling is a typed error")
        }

        do {
            _ = try await core.connectDirect(
                details: details, verifier: Verifier(), prompter: Prompter([["wrong"]])
            )
            check(false, "a wrong answer must fail")
        } catch let CoreError.AuthFailed(attempted, offered, keyUnusable) {
            check(attempted == [.keyboardInteractive], "attempted methods")
            check(offered == [.keyboardInteractive], "offered methods")
            check(!keyUnusable, "no key was involved")
            print("ok: a failed sign-in names what was attempted")
        }

        // A closed port.
        do {
            _ = try await core.connectDirect(
                details: DirectConnection(
                    host: "127.0.0.1", port: 9, username: "u", password: "p",
                    privateOpenssh: nil, passphrase: nil, keepaliveSecs: nil
                ),
                verifier: Verifier(),
                prompter: Prompter([])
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
