import Foundation
import Network
import WebKit

/// Dedicated, non-default WKWebsiteDataStore owner guaranteeing every WKWebView
/// (tabs, OAuth popups, and diagnostic probes) shares the exact same proxy
/// configuration without stale HSTS / QUIC / HTTP/3 caches from `.default()`.
@MainActor
final class ProxyDataStoreManager {
    static let shared = ProxyDataStoreManager()
    static let storeUUIDString = "9E4F2C10-7B3A-4D8E-9A11-5C6D7E8F9012"
    static let storeUUID = UUID(uuidString: storeUUIDString)!
    static let safariUserAgentSuffix = "Version/18.0 Safari/605.1.15"

    private(set) var dataStore: WKWebsiteDataStore?
    private(set) var activePort: UInt16 = 0
    private(set) var lastAllowFailover: Bool = false
    private(set) var isUsingDefaultStore: Bool = false

    private init() {}

    /// Verifies the local Go proxy is accepting TCP connections, attaches a
    /// strict ProxyConfiguration (allowFailover = false, excludedDomains = [])
    /// to the dedicated UUID-backed WKWebsiteDataStore ONCE per port, and waits
    /// briefly for XPC sync to `com.apple.WebKit.Networking`.
    func configure(port: UInt16) async throws {
        guard port > 0 else {
            throw NSError(
                domain: "ProxyDataStoreManager",
                code: 1,
                userInfo: [NSLocalizedDescriptionKey: "Invalid proxy port: \(port)"]
            )
        }

        let reachable = await waitForTCPReady(port: port, maxAttempts: 20, intervalMS: 50)
        if !reachable {
            throw NSError(
                domain: "ProxyDataStoreManager",
                code: 2,
                userInfo: [NSLocalizedDescriptionKey: "Local proxy 127.0.0.1:\(port) not accepting TCP"]
            )
        }

        if dataStore != nil && activePort == port {
            return
        }

        let store = WKWebsiteDataStore(forIdentifier: Self.storeUUID)
        guard let nwPort = NWEndpoint.Port(rawValue: port) else {
            throw NSError(
                domain: "ProxyDataStoreManager",
                code: 3,
                userInfo: [NSLocalizedDescriptionKey: "Invalid NWEndpoint.Port: \(port)"]
            )
        }

        let endpoint = NWEndpoint.hostPort(host: .ipv4(.loopback), port: nwPort)
        var proxy = ProxyConfiguration(httpCONNECTProxy: endpoint)
        proxy.allowFailover = false
        proxy.excludedDomains = []

        store.proxyConfigurations = [proxy]
        self.dataStore = store
        self.activePort = port
        self.lastAllowFailover = proxy.allowFailover
        self.isUsingDefaultStore = (store.identifier == nil)

        // Allow XPC propagation to com.apple.WebKit.Networking before any WKWebView loads.
        try? await Task.sleep(nanoseconds: 150_000_000)
    }

    func makeConfiguration(desktopMode: Bool = true) -> WKWebViewConfiguration {
        let config = WKWebViewConfiguration()
        if let store = dataStore {
            config.websiteDataStore = store
        }
        config.allowsInlineMediaPlayback = true
        config.allowsAirPlayForMediaPlayback = true
        config.allowsPictureInPictureMediaPlayback = true
        config.mediaTypesRequiringUserActionForPlayback = []
        config.preferences.javaScriptCanOpenWindowsAutomatically = true
        config.applicationNameForUserAgent = Self.safariUserAgentSuffix
        config.defaultWebpagePreferences.preferredContentMode = desktopMode ? .desktop : .mobile
        return config
    }

    func clearWebsiteData() async {
        guard let store = dataStore else { return }
        let types = WKWebsiteDataStore.allWebsiteDataTypes()
        await withCheckedContinuation { (cont: CheckedContinuation<Void, Never>) in
            store.removeData(ofTypes: types, modifiedSince: .distantPast) {
                cont.resume()
            }
        }
    }

    func auditSnapshot(effectiveUserAgent: String) -> [String: Any] {
        let configsCount = dataStore?.proxyConfigurations.count ?? 0
        return [
            "active_port": Int(activePort),
            "store_identifier_uuid": Self.storeUUIDString,
            "is_using_default_store": isUsingDefaultStore,
            "proxy_configs_count": configsCount,
            "allow_failover": lastAllowFailover,
            "effective_user_agent": effectiveUserAgent,
        ]
    }

    private func waitForTCPReady(port: UInt16, maxAttempts: Int, intervalMS: UInt64) async -> Bool {
        guard let nwPort = NWEndpoint.Port(rawValue: port) else { return false }
        for _ in 0..<maxAttempts {
            let ok = await tcpProbeOnce(port: nwPort)
            if ok { return true }
            try? await Task.sleep(nanoseconds: intervalMS * 1_000_000)
        }
        return false
    }

    private func tcpProbeOnce(port: NWEndpoint.Port) async -> Bool {
        await withCheckedContinuation { cont in
            let queue = DispatchQueue(label: "com.cealer.proxyprobe")
            let conn = NWConnection(host: .ipv4(.loopback), port: port, using: .tcp)
            let resumed = LockedBool(false)

            let finish: (Bool) -> Void = { value in
                if resumed.testAndSet(true) {
                    conn.cancel()
                    cont.resume(returning: value)
                }
            }

            conn.stateUpdateHandler = { state in
                switch state {
                case .ready:
                    finish(true)
                case .failed, .cancelled:
                    finish(false)
                default:
                    break
                }
            }
            conn.start(queue: queue)
            queue.asyncAfter(deadline: .now() + 0.25) {
                finish(false)
            }
        }
    }
}

private final class LockedBool: @unchecked Sendable {
    private let lock = NSLock()
    private var value: Bool

    init(_ initial: Bool) {
        self.value = initial
    }

    func testAndSet(_ newValue: Bool) -> Bool {
        lock.lock()
        defer { lock.unlock() }
        if value == newValue {
            return false
        }
        value = newValue
        return true
    }
}
