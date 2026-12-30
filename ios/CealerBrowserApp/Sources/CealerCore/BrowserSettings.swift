import Foundation

public struct BookmarkItem: Codable, Identifiable, Equatable, Sendable {
    public let id: UUID
    public var title: String
    public var url: String

    public init(id: UUID = UUID(), title: String, url: String) {
        self.id = id
        self.title = title
        self.url = url
    }
}

public struct HistoryItem: Codable, Identifiable, Equatable, Sendable {
    public let id: UUID
    public var url: String
    public var title: String
    public var visitedAt: Date

    public init(id: UUID = UUID(), url: String, title: String, visitedAt: Date = Date()) {
        self.id = id
        self.url = url
        self.title = title
        self.visitedAt = visitedAt
    }
}

public enum HistoryStore {
    private static let maxEntries = 500

    private static func fileURL() -> URL {
        CoreBridge.resolveDataDir().appendingPathComponent("history.json")
    }

    public static func load() -> [HistoryItem] {
        let url = fileURL()
        guard let data = try? Data(contentsOf: url),
              let items = try? JSONDecoder().decode([HistoryItem].self, from: data)
        else {
            return []
        }
        return items
    }

    public static func save(_ items: [HistoryItem]) {
        let trimmed = Array(items.prefix(maxEntries))
        guard let data = try? JSONEncoder().encode(trimmed) else { return }
        try? data.write(to: fileURL(), options: [.atomic])
    }

    public static func clear() {
        try? FileManager.default.removeItem(at: fileURL())
    }
}

public enum SearchEngine: String, Codable, CaseIterable, Identifiable, Sendable {
    case duckduckgo
    case google
    case bing

    public var id: String { rawValue }

    public var displayName: String {
        switch self {
        case .duckduckgo: return "DuckDuckGo（库内直连）"
        case .google: return "Google（库内规则）"
        case .bing: return "Bing"
        }
    }

    public func searchURL(for query: String) -> String {
        var allowed = CharacterSet.urlQueryAllowed
        allowed.remove(charactersIn: "&+=?#/%;")
        let encoded = query.addingPercentEncoding(withAllowedCharacters: allowed) ?? query
        switch self {
        case .duckduckgo: return "https://duckduckgo.com/?q=\(encoded)"
        case .google: return "https://www.google.com/search?q=\(encoded)"
        case .bing: return "https://www.bing.com/search?q=\(encoded)"
        }
    }
}

public struct BrowserSettings: Codable, Equatable, Sendable {
    public static let defaultRuleURLs: [String] = [
        "https://raw.githubusercontent.com/SpaceTimee/Cealing-Host/main/Cealing-Host.json",
        "https://gitlab.com/SpaceTimee/Cealing-Host/-/raw/main/Cealing-Host.json",
        "https://cdn.jsdelivr.net/gh/SpaceTimee/Cealing-Host@main/Cealing-Host.json",
    ]

    /// Matches snirect's anti-pollution defaults first, with AliDNS as fallback.
    public static let defaultNameservers: [String] = [
        "https://dnschina1.soraharu.com/dns-query",
        "tls://223.5.5.5",
        "https://dns.alidns.com/dns-query",
    ]

    public static let defaultBootstrapDNS: [String] = [
        "tls://223.5.5.5",
        "223.5.5.5",
        "119.29.29.29",
    ]

    public static let defaultBookmarks: [BookmarkItem] = [
        BookmarkItem(title: "GitHub", url: "https://github.com"),
        BookmarkItem(title: "X (Twitter)", url: "https://x.com"),
        BookmarkItem(title: "Gemini", url: "https://gemini.google.com"),
        BookmarkItem(title: "Google (无跳区)", url: "https://www.google.com/ncr"),
        BookmarkItem(title: "Gmail", url: "https://mail.google.com"),
        BookmarkItem(title: "Google 账号", url: "https://accounts.google.com"),
        BookmarkItem(title: "Wikipedia", url: "https://zh.wikipedia.org"),
        BookmarkItem(title: "Pixiv", url: "https://www.pixiv.net"),
        BookmarkItem(title: "Pinterest", url: "https://www.pinterest.com"),
        BookmarkItem(title: "Hugging Face", url: "https://huggingface.co"),
        BookmarkItem(title: "Steam 社区", url: "https://steamcommunity.com"),
        BookmarkItem(title: "Reddit", url: "https://www.reddit.com"),
        BookmarkItem(title: "AO3", url: "https://archiveofourown.org"),
        BookmarkItem(title: "XVideos (视频加速)", url: "https://www.xvideos.com"),
    ]

    public var autoSyncOnLaunch: Bool = true
    public var autoSyncIntervalHours: Int = 12
    public var ruleUpdateURLs: [String] = defaultRuleURLs
    public var customRulesJSON: String = ""
    public var excludeDomains: [String] = []
    public var nameservers: [String] = defaultNameservers
    public var bootstrapDNS: [String] = defaultBootstrapDNS
    public var checkHostname: String = "loose"
    public var enableIPv6: Bool = false
    public var logLevel: String = "info"
    public var desktopMode: Bool = true
    public var searchEngine: SearchEngine = .duckduckgo
    public var lastSyncTimestamp: Double = 0
    public var lastSyncSource: String = ""
    public var lastSyncMessage: String = ""
    public var bookmarks: [BookmarkItem] = defaultBookmarks
    public var caBannerDismissed: Bool = false

    // Privacy & security settings (added in v1.1.0)
    public var recordHistory: Bool = true
    public var appLockEnabled: Bool = false
    public var lockTimeoutSeconds: Int = 0
    public var hideContentInSwitcher: Bool = true

    // Auto webpage translation settings (added in v1.7.0)
    public var autoTranslateEnabled: Bool = false
    public var translateTargetLang: String = "zh-CN"

    private static let storageKey = "com.cealer.browser.settings.v1"

    public init() {}

    /// Backward-compatible decoder so upgrading from v1.0.0 preserves existing settings.
    public init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        autoSyncOnLaunch = try c.decodeIfPresent(Bool.self, forKey: .autoSyncOnLaunch) ?? true
        autoSyncIntervalHours = try c.decodeIfPresent(Int.self, forKey: .autoSyncIntervalHours) ?? 12
        ruleUpdateURLs = try c.decodeIfPresent([String].self, forKey: .ruleUpdateURLs) ?? Self.defaultRuleURLs
        customRulesJSON = try c.decodeIfPresent(String.self, forKey: .customRulesJSON) ?? ""
        excludeDomains = try c.decodeIfPresent([String].self, forKey: .excludeDomains) ?? []
        nameservers = try c.decodeIfPresent([String].self, forKey: .nameservers) ?? Self.defaultNameservers
        bootstrapDNS = try c.decodeIfPresent([String].self, forKey: .bootstrapDNS) ?? Self.defaultBootstrapDNS
        checkHostname = try c.decodeIfPresent(String.self, forKey: .checkHostname) ?? "loose"
        enableIPv6 = try c.decodeIfPresent(Bool.self, forKey: .enableIPv6) ?? false
        logLevel = try c.decodeIfPresent(String.self, forKey: .logLevel) ?? "info"
        desktopMode = try c.decodeIfPresent(Bool.self, forKey: .desktopMode) ?? true
        searchEngine = try c.decodeIfPresent(SearchEngine.self, forKey: .searchEngine) ?? .duckduckgo
        lastSyncTimestamp = try c.decodeIfPresent(Double.self, forKey: .lastSyncTimestamp) ?? 0
        lastSyncSource = try c.decodeIfPresent(String.self, forKey: .lastSyncSource) ?? ""
        lastSyncMessage = try c.decodeIfPresent(String.self, forKey: .lastSyncMessage) ?? ""
        bookmarks = try c.decodeIfPresent([BookmarkItem].self, forKey: .bookmarks) ?? Self.defaultBookmarks
        caBannerDismissed = try c.decodeIfPresent(Bool.self, forKey: .caBannerDismissed) ?? false
        recordHistory = try c.decodeIfPresent(Bool.self, forKey: .recordHistory) ?? true
        appLockEnabled = try c.decodeIfPresent(Bool.self, forKey: .appLockEnabled) ?? false
        lockTimeoutSeconds = try c.decodeIfPresent(Int.self, forKey: .lockTimeoutSeconds) ?? 0
        hideContentInSwitcher = try c.decodeIfPresent(Bool.self, forKey: .hideContentInSwitcher) ?? true
        autoTranslateEnabled = try c.decodeIfPresent(Bool.self, forKey: .autoTranslateEnabled) ?? false
        translateTargetLang = try c.decodeIfPresent(String.self, forKey: .translateTargetLang) ?? "zh-CN"
    }

    public static func load() -> BrowserSettings {
        guard let data = UserDefaults.standard.data(forKey: storageKey),
              let decoded = try? JSONDecoder().decode(BrowserSettings.self, from: data)
        else {
            return BrowserSettings()
        }
        return decoded
    }

    public func save() {
        if let data = try? JSONEncoder().encode(self) {
            UserDefaults.standard.set(data, forKey: Self.storageKey)
        }
    }

    public func toEngineConfigJSON() -> String {
        let payload = EngineConfigPayload(
            nameservers: nameservers.isEmpty ? Self.defaultNameservers : nameservers,
            bootstrapDNS: bootstrapDNS.isEmpty ? Self.defaultBootstrapDNS : bootstrapDNS,
            checkHostname: checkHostname,
            ipv6: enableIPv6,
            logLevel: logLevel,
            port: 0,
            customRulesJSON: customRulesJSON.trimmingCharacters(in: .whitespacesAndNewlines),
            excludeDomains: excludeDomains.filter { !$0.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty },
            ruleUpdateURLs: ruleUpdateURLs.filter { !$0.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty }
        )
        guard let data = try? JSONEncoder().encode(payload),
              let str = String(data: data, encoding: .utf8)
        else {
            return "{}"
        }
        return str
    }

    public func toRuleReloadJSON() -> String {
        let payload = RuleReloadPayload(
            customRulesJSON: customRulesJSON.trimmingCharacters(in: .whitespacesAndNewlines),
            excludeDomains: excludeDomains.filter { !$0.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty },
            ruleUpdateURLs: ruleUpdateURLs.filter { !$0.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty }
        )
        guard let data = try? JSONEncoder().encode(payload),
              let str = String(data: data, encoding: .utf8)
        else {
            return "{}"
        }
        return str
    }
}

private struct EngineConfigPayload: Codable {
    let nameservers: [String]
    let bootstrapDNS: [String]
    let checkHostname: String
    let ipv6: Bool
    let logLevel: String
    let port: Int
    let customRulesJSON: String
    let excludeDomains: [String]
    let ruleUpdateURLs: [String]

    enum CodingKeys: String, CodingKey {
        case nameservers, ipv6, port
        case bootstrapDNS = "bootstrap_dns"
        case checkHostname = "check_hostname"
        case logLevel = "log_level"
        case customRulesJSON = "custom_rules_json"
        case excludeDomains = "exclude_domains"
        case ruleUpdateURLs = "rule_update_urls"
    }
}

private struct RuleReloadPayload: Codable {
    let customRulesJSON: String
    let excludeDomains: [String]
    let ruleUpdateURLs: [String]

    enum CodingKeys: String, CodingKey {
        case customRulesJSON = "custom_rules_json"
        case excludeDomains = "exclude_domains"
        case ruleUpdateURLs = "rule_update_urls"
    }
}
