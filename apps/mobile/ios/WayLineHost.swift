import Foundation
import NetworkExtension

// Serialize provider operations and discard late replies from an earlier call.
final class WayLineHost {
    private var manager: NETunnelProviderManager?
    private var serial: Int64 = 0
    private var pending: Int64?
    private var complete: ((String?) -> Void)?
    private var observer: NSObjectProtocol?

    private func reply(_ id: Int64, _ value: String?) {
        guard pending == id else { return }
        pending = nil
        if let observer { NotificationCenter.default.removeObserver(observer) }
        observer = nil
        let callback = complete
        complete = nil
        callback?(value)
    }

    func dispatch(_ text: String, completion: @escaping (String?) -> Void) {
        guard pending == nil, let bundle = Bundle.main.bundleIdentifier else {
            completion(nil)
            return
        }
        serial += 1
        let id = serial
        complete = completion
        pending = id
        DispatchQueue.main.asyncAfter(deadline: .now() + 60) { self.reply(id, nil) }
        if let manager, text != "start" {
            execute(id, text, manager)
            return
        }
        let provider = bundle + ".tunnel"
        NETunnelProviderManager.loadAllFromPreferences { managers, error in
            guard self.pending == id else { return }
            guard error == nil else { self.reply(id, nil); return }
            let match = managers?.first {
                ($0.protocolConfiguration as? NETunnelProviderProtocol)?.providerBundleIdentifier == provider
            }
            if let match, text != "start" || match.isEnabled {
                self.manager = match
                self.execute(id, text, match)
                return
            }
            guard text == "start" else {
                self.reply(id, text == "connected" ? "false" : nil)
                return
            }
            let manager = match ?? NETunnelProviderManager()
            let configuration = NETunnelProviderProtocol()
            configuration.providerBundleIdentifier = provider
            configuration.serverAddress = "WayLine"
            manager.protocolConfiguration = configuration
            manager.localizedDescription = "WayLine"
            manager.isEnabled = true
            manager.saveToPreferences { error in
                guard error == nil else { self.reply(id, nil); return }
                manager.loadFromPreferences { error in
                    guard self.pending == id else { return }
                    guard error == nil else { self.reply(id, nil); return }
                    self.manager = manager
                    self.execute(id, text, manager)
                }
            }
        }
    }

    private func execute(_ id: Int64, _ text: String, _ manager: NETunnelProviderManager) {
        guard let session = manager.connection as? NETunnelProviderSession else {
            reply(id, nil)
            return
        }
        do {
            switch text {
            case "connected": reply(id, session.status == .connected ? "true" : "false")
            case "start", "stop":
                let start = text == "start"
                let target: NEVPNStatus = start ? .connected : .disconnected
                if session.status == target { reply(id, "ok"); return }
                observer = NotificationCenter.default.addObserver(forName: .NEVPNStatusDidChange,
                    object: session, queue: .main) { _ in
                    if session.status == target { self.reply(id, "ok") }
                    else if session.status == .invalid || session.status == .disconnected {
                        self.reply(id, nil)
                    }
                }
                if start { try session.startVPNTunnel() } else { session.stopVPNTunnel() }
            default:
                try session.sendProviderMessage(Data(text.utf8)) { response in
                    DispatchQueue.main.async {
                        self.reply(id, response.flatMap { String(data: $0, encoding: .utf8) })
                    }
                }
            }
        } catch { reply(id, nil) }
    }
}
