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
        let encoded = query.addingPercentEncoding(withAllowedCharacters: .urlQueryAllowed) ?? query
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

    public static let defaultNameservers: [String] = [
        "https://dns.alidns.com/dns-query",
        "https://doh.pub/dns-query",
    ]

    public static let defaultBootstrapDNS: [String] = [
        "223.5.5.5",
        "119.29.29.29",
    ]

    public static let defaultBookmarks: [BookmarkItem] = [
        BookmarkItem(title: "GitHub", url: "https://github.com"),
        BookmarkItem(title: "Wikipedia", url: "https://zh.wikipedia.org"),
        BookmarkItem(title: "Pixiv", url: "https://www.pixiv.net"),
        BookmarkItem(title: "Pinterest", url: "https://www.pinterest.com"),
        BookmarkItem(title: "Hugging Face", url: "https://huggingface.co"),
        BookmarkItem(title: "Steam 社区", url: "https://steamcommunity.com"),
        BookmarkItem(title: "Reddit", url: "https://www.reddit.com"),
        BookmarkItem(title: "AO3", url: "https://archiveofourown.org"),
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

    private static let storageKey = "com.cealer.browser.settings.v1"

    public init() {}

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
