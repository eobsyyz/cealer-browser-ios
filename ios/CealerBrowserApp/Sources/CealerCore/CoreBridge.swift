import Foundation
import Security
import SnirectCoreGo
import os

public struct StartProxyResult: Codable, Sendable {
    public let ok: Bool
    public let port: Int?
    public let addr: String?
    public let matchDomains: [String]?
    public let error: String?

    enum CodingKeys: String, CodingKey {
        case ok, port, addr, error
        case matchDomains = "match_domains"
    }
}

public struct SimpleResult: Codable, Sendable {
    public let ok: Bool
    public let error: String?
}

public struct CertServerResult: Codable, Sendable {
    public let ok: Bool
    public let url: String?
    public let error: String?
}

public struct ProxyStatus: Codable, Equatable, Sendable {
    public let running: Bool
    public let port: Int
    public let addr: String
    public let uptimeSec: Int64
    public let startedAtUnix: Int64
    public let lastError: String

    enum CodingKeys: String, CodingKey {
        case running, port, addr
        case uptimeSec = "uptime_sec"
        case startedAtUnix = "started_at_unix"
        case lastError = "last_error"
    }

    public init(
        running: Bool = false,
        port: Int = 0,
        addr: String = "",
        uptimeSec: Int64 = 0,
        startedAtUnix: Int64 = 0,
        lastError: String = ""
    ) {
        self.running = running
        self.port = port
        self.addr = addr
        self.uptimeSec = uptimeSec
        self.startedAtUnix = startedAtUnix
        self.lastError = lastError
    }

    public init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        running = try c.decodeIfPresent(Bool.self, forKey: .running) ?? false
        port = try c.decodeIfPresent(Int.self, forKey: .port) ?? 0
        addr = try c.decodeIfPresent(String.self, forKey: .addr) ?? ""
        uptimeSec = try c.decodeIfPresent(Int64.self, forKey: .uptimeSec) ?? 0
        startedAtUnix = try c.decodeIfPresent(Int64.self, forKey: .startedAtUnix) ?? 0
        lastError = try c.decodeIfPresent(String.self, forKey: .lastError) ?? ""
    }
}

public struct RuleReloadResult: Codable, Equatable, Sendable {
    public let ok: Bool
    public let matchDomains: [String]?
    public let error: String?

    enum CodingKeys: String, CodingKey {
        case ok, error
        case matchDomains = "match_domains"
    }

    public init(ok: Bool, matchDomains: [String]? = nil, error: String? = nil) {
        self.ok = ok
        self.matchDomains = matchDomains
        self.error = error
    }
}

public struct RuleSyncResult: Codable, Equatable, Sendable {
    public let ok: Bool
    public let sourceURL: String
    public let hostsCount: Int
    public let alterCount: Int
    public let changed: Bool
    public let matchDomains: [String]?
    public let error: String?

    enum CodingKeys: String, CodingKey {
        case ok, changed, error
        case sourceURL = "source_url"
        case hostsCount = "hosts_count"
        case alterCount = "alter_count"
        case matchDomains = "match_domains"
    }

    public init(
        ok: Bool,
        sourceURL: String = "",
        hostsCount: Int = 0,
        alterCount: Int = 0,
        changed: Bool = false,
        matchDomains: [String]? = nil,
        error: String? = nil
    ) {
        self.ok = ok
        self.sourceURL = sourceURL
        self.hostsCount = hostsCount
        self.alterCount = alterCount
        self.changed = changed
        self.matchDomains = matchDomains
        self.error = error
    }

    public init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        ok = try c.decodeIfPresent(Bool.self, forKey: .ok) ?? false
        sourceURL = try c.decodeIfPresent(String.self, forKey: .sourceURL) ?? ""
        hostsCount = try c.decodeIfPresent(Int.self, forKey: .hostsCount) ?? 0
        alterCount = try c.decodeIfPresent(Int.self, forKey: .alterCount) ?? 0
        changed = try c.decodeIfPresent(Bool.self, forKey: .changed) ?? false
        matchDomains = try c.decodeIfPresent([String].self, forKey: .matchDomains)
        error = try c.decodeIfPresent(String.self, forKey: .error)
    }
}

public struct RuleCatalogEntry: Codable, Identifiable, Equatable, Sendable {
    public var id: String { pattern }
    public let pattern: String
    public let domain: String
    public let url: String
    public let host: String?
    public let alterSNI: String?
    public let hasAlter: Bool
    public let layer: String
    public let category: String

    enum CodingKeys: String, CodingKey {
        case pattern, domain, url, host, layer, category
        case alterSNI = "alter_sni"
        case hasAlter = "has_alter"
    }

    public init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        pattern = try c.decodeIfPresent(String.self, forKey: .pattern) ?? ""
        domain = try c.decodeIfPresent(String.self, forKey: .domain) ?? ""
        url = try c.decodeIfPresent(String.self, forKey: .url) ?? ""
        host = try c.decodeIfPresent(String.self, forKey: .host)
        alterSNI = try c.decodeIfPresent(String.self, forKey: .alterSNI)
        hasAlter = try c.decodeIfPresent(Bool.self, forKey: .hasAlter) ?? false
        layer = try c.decodeIfPresent(String.self, forKey: .layer) ?? "built-in"
        category = try c.decodeIfPresent(String.self, forKey: .category) ?? "其他网站"
    }
}

public struct RuleCatalogResponse: Codable, Equatable, Sendable {
    public let ok: Bool
    public let activeLayers: [String]
    public let hostsCount: Int
    public let alterCount: Int
    public let excludedCount: Int
    public let cacheExists: Bool
    public let cacheUpdatedUnix: Int64
    public let cacheSizeBytes: Int64
    public let cacheSHA256Short: String
    public let excludedPatterns: [String]
    public let entries: [RuleCatalogEntry]
    public let error: String

    enum CodingKeys: String, CodingKey {
        case ok, entries, error
        case activeLayers = "active_layers"
        case hostsCount = "hosts_count"
        case alterCount = "alter_count"
        case excludedCount = "excluded_count"
        case cacheExists = "cache_exists"
        case cacheUpdatedUnix = "cache_updated_unix"
        case cacheSizeBytes = "cache_size_bytes"
        case cacheSHA256Short = "cache_sha256_short"
        case excludedPatterns = "excluded_patterns"
    }

    public init(
        ok: Bool = false,
        activeLayers: [String] = [],
        hostsCount: Int = 0,
        alterCount: Int = 0,
        excludedCount: Int = 0,
        cacheExists: Bool = false,
        cacheUpdatedUnix: Int64 = 0,
        cacheSizeBytes: Int64 = 0,
        cacheSHA256Short: String = "",
        excludedPatterns: [String] = [],
        entries: [RuleCatalogEntry] = [],
        error: String = ""
    ) {
        self.ok = ok
        self.activeLayers = activeLayers
        self.hostsCount = hostsCount
        self.alterCount = alterCount
        self.excludedCount = excludedCount
        self.cacheExists = cacheExists
        self.cacheUpdatedUnix = cacheUpdatedUnix
        self.cacheSizeBytes = cacheSizeBytes
        self.cacheSHA256Short = cacheSHA256Short
        self.excludedPatterns = excludedPatterns
        self.entries = entries
        self.error = error
    }

    public init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        ok = try c.decodeIfPresent(Bool.self, forKey: .ok) ?? false
        activeLayers = try c.decodeIfPresent([String].self, forKey: .activeLayers) ?? []
        hostsCount = try c.decodeIfPresent(Int.self, forKey: .hostsCount) ?? 0
        alterCount = try c.decodeIfPresent(Int.self, forKey: .alterCount) ?? 0
        excludedCount = try c.decodeIfPresent(Int.self, forKey: .excludedCount) ?? 0
        cacheExists = try c.decodeIfPresent(Bool.self, forKey: .cacheExists) ?? false
        cacheUpdatedUnix = try c.decodeIfPresent(Int64.self, forKey: .cacheUpdatedUnix) ?? 0
        cacheSizeBytes = try c.decodeIfPresent(Int64.self, forKey: .cacheSizeBytes) ?? 0
        cacheSHA256Short = try c.decodeIfPresent(String.self, forKey: .cacheSHA256Short) ?? ""
        excludedPatterns = try c.decodeIfPresent([String].self, forKey: .excludedPatterns) ?? []
        entries = try c.decodeIfPresent([RuleCatalogEntry].self, forKey: .entries) ?? []
        error = try c.decodeIfPresent(String.self, forKey: .error) ?? ""
    }
}

public struct DiagnosticStageResult: Codable, Sendable, Identifiable {
    public var id: String { name }
    public let name: String
    public let ok: Bool
    public let skipped: Bool
    public let durationMs: Int64
    public let category: String
    public let detail: String
    public let error: String
    public let hint: String

    enum CodingKeys: String, CodingKey {
        case name, ok, skipped, category, detail, error, hint
        case durationMs = "duration_ms"
    }

    public init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        name = try c.decodeIfPresent(String.self, forKey: .name) ?? ""
        ok = try c.decodeIfPresent(Bool.self, forKey: .ok) ?? false
        skipped = try c.decodeIfPresent(Bool.self, forKey: .skipped) ?? false
        durationMs = try c.decodeIfPresent(Int64.self, forKey: .durationMs) ?? 0
        category = try c.decodeIfPresent(String.self, forKey: .category) ?? ""
        detail = try c.decodeIfPresent(String.self, forKey: .detail) ?? ""
        error = try c.decodeIfPresent(String.self, forKey: .error) ?? ""
        hint = try c.decodeIfPresent(String.self, forKey: .hint) ?? ""
    }
}

public struct HostTestResult: Codable, Sendable {
    public let host: String
    public let port: String
    public let ok: Bool
    public let sniAction: String
    public let effectiveSNI: String
    public let certPolicy: String
    public let resolvedIP: String
    public let dnsSource: String
    public let tlsVersion: String
    public let alpn: String
    public let totalDurationMs: Int64
    public let stages: [DiagnosticStageResult]
    public let error: String

    enum CodingKeys: String, CodingKey {
        case host, port, ok, alpn, stages, error
        case sniAction = "sni_action"
        case effectiveSNI = "effective_sni"
        case certPolicy = "cert_policy"
        case resolvedIP = "resolved_ip"
        case dnsSource = "dns_source"
        case tlsVersion = "tls_version"
        case totalDurationMs = "total_duration_ms"
    }

    public init(host: String = "", ok: Bool = false, error: String = "") {
        self.host = host
        self.port = "443"
        self.ok = ok
        self.sniAction = ""
        self.effectiveSNI = ""
        self.certPolicy = ""
        self.resolvedIP = ""
        self.dnsSource = ""
        self.tlsVersion = ""
        self.alpn = ""
        self.totalDurationMs = 0
        self.stages = []
        self.error = error
    }

    public init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        host = try c.decodeIfPresent(String.self, forKey: .host) ?? ""
        port = try c.decodeIfPresent(String.self, forKey: .port) ?? "443"
        ok = try c.decodeIfPresent(Bool.self, forKey: .ok) ?? false
        sniAction = try c.decodeIfPresent(String.self, forKey: .sniAction) ?? ""
        effectiveSNI = try c.decodeIfPresent(String.self, forKey: .effectiveSNI) ?? ""
        certPolicy = try c.decodeIfPresent(String.self, forKey: .certPolicy) ?? ""
        resolvedIP = try c.decodeIfPresent(String.self, forKey: .resolvedIP) ?? ""
        dnsSource = try c.decodeIfPresent(String.self, forKey: .dnsSource) ?? ""
        tlsVersion = try c.decodeIfPresent(String.self, forKey: .tlsVersion) ?? ""
        alpn = try c.decodeIfPresent(String.self, forKey: .alpn) ?? ""
        totalDurationMs = try c.decodeIfPresent(Int64.self, forKey: .totalDurationMs) ?? 0
        stages = try c.decodeIfPresent([DiagnosticStageResult].self, forKey: .stages) ?? []
        error = try c.decodeIfPresent(String.self, forKey: .error) ?? ""
    }
}

public enum CATrustStatus: Equatable, Sendable {
    case unknown
    case notGenerated
    case untrusted
    case trusted

    public var displayName: String {
        switch self {
        case .unknown: return "检测中"
        case .notGenerated: return "未生成"
        case .untrusted: return "仅内置信任（未装描述文件）"
        case .trusted: return "系统已完全信任"
        }
    }

    public var needsSystemSetup: Bool {
        self == .untrusted || self == .notGenerated
    }
}

public enum CoreBridge {
    private static let logger = Logger(subsystem: "com.cealer.browser", category: "CoreBridge")
    private static let caLock = NSLock()
    private static var cachedLocalCACert: SecCertificate?
    private static var cachedLocalCAPEM: String = ""

    /// Uses the app's own Application Support directory — NO App Group entitlement required!
    public static func resolveDataDir() -> URL {
        let fm = FileManager.default
        let base = fm.urls(for: .applicationSupportDirectory, in: .userDomainMask).first
            ?? fm.temporaryDirectory
        let dir = base.appendingPathComponent("CealerBrowser", isDirectory: true)
        try? fm.createDirectory(at: dir, withIntermediateDirectories: true)
        return dir
    }

    @discardableResult
    public static func configureDataDir() -> URL {
        let dir = resolveDataDir()
        withMutableCString(dir.path) { cPath in
            SnirectSetDataDir(cPath)
        }
        return dir
    }

    public static func startProxy(configJSON: String = "{}") -> StartProxyResult {
        configureDataDir()
        let raw = withMutableCString(configJSON) { cJSON in
            takeCString(SnirectStartProxy(cJSON))
        }
        invalidateCachedCA()
        return decode(StartProxyResult.self, from: raw)
            ?? StartProxyResult(ok: false, port: nil, addr: nil, matchDomains: nil, error: "无效核心响应: \(raw)")
    }

    public static func stopProxy() -> SimpleResult {
        let raw = takeCString(SnirectStopProxy())
        return decode(SimpleResult.self, from: raw)
            ?? SimpleResult(ok: false, error: "无效核心响应: \(raw)")
    }

    public static func onSleep() {
        SnirectOnSleep()
    }

    public static func onWake() {
        SnirectOnWake()
    }

    public static func onNetworkChange() {
        SnirectOnNetworkChange()
    }

    public static func getCACertPEM() -> String {
        configureDataDir()
        return takeCString(SnirectGetCACertPEM())
    }

    public static func getStatus() -> ProxyStatus {
        let raw = takeCString(SnirectGetStatus())
        return decode(ProxyStatus.self, from: raw) ?? ProxyStatus()
    }

    public static func getLogs(maxLines: Int = 200) -> String {
        takeCString(SnirectGetLogs(Int32(maxLines)))
    }

    public static func clearLogs() {
        SnirectClearLogs()
    }

    public static func startCertServer() -> CertServerResult {
        configureDataDir()
        let raw = takeCString(SnirectStartCertServer())
        return decode(CertServerResult.self, from: raw)
            ?? CertServerResult(ok: false, url: nil, error: "无效核心响应: \(raw)")
    }

    public static func stopCertServer() -> SimpleResult {
        let raw = takeCString(SnirectStopCertServer())
        return decode(SimpleResult.self, from: raw)
            ?? SimpleResult(ok: false, error: "无效核心响应: \(raw)")
    }

    public static func reloadRules(configJSON: String) -> RuleReloadResult {
        configureDataDir()
        let raw = withMutableCString(configJSON) { cJSON in
            takeCString(SnirectReloadRules(cJSON))
        }
        return decode(RuleReloadResult.self, from: raw)
            ?? RuleReloadResult(ok: false, error: "无效核心响应: \(raw)")
    }

    public static func syncRules(urls: [String] = []) -> RuleSyncResult {
        configureDataDir()
        let urlsJSON: String
        if urls.isEmpty {
            urlsJSON = ""
        } else if let data = try? JSONEncoder().encode(urls),
                  let s = String(data: data, encoding: .utf8)
        {
            urlsJSON = s
        } else {
            urlsJSON = ""
        }
        let raw = withMutableCString(urlsJSON) { cURLs in
            takeCString(SnirectSyncRules(cURLs))
        }
        return decode(RuleSyncResult.self, from: raw)
            ?? RuleSyncResult(ok: false, error: "无效核心响应: \(raw)")
    }

    public static func resetUpstreamRules() -> RuleReloadResult {
        configureDataDir()
        let raw = takeCString(SnirectResetUpstreamRules())
        return decode(RuleReloadResult.self, from: raw)
            ?? RuleReloadResult(ok: false, error: "无效核心响应: \(raw)")
    }

    public static func getRulesCatalog() -> RuleCatalogResponse {
        configureDataDir()
        let raw = takeCString(SnirectGetRulesCatalog())
        return decode(RuleCatalogResponse.self, from: raw)
            ?? RuleCatalogResponse(ok: false, error: "无效核心响应: \(raw)")
    }

    public static func testHost(_ host: String, configJSON: String) -> HostTestResult {
        configureDataDir()
        let raw = withMutableCString(host) { cHost in
            withMutableCString(configJSON) { cJSON in
                takeCString(SnirectTestHost(cHost, cJSON))
            }
        }
        return decode(HostTestResult.self, from: raw)
            ?? HostTestResult(host: host, ok: false, error: "无效核心响应: \(raw)")
    }

    public static func runFullDiagnostics(caTrustStatus: String, appVersion: String, wkErrorsJSON: String) -> String {
        configureDataDir()
        return withMutableCString(caTrustStatus) { cTrust in
            withMutableCString(appVersion) { cVer in
                withMutableCString(wkErrorsJSON) { cErrs in
                    takeCString(SnirectRunFullDiagnostics(cTrust, cVer, cErrs))
                }
            }
        }
    }

    // MARK: - Root CA Trust Helpers

    public static func invalidateCachedCA() {
        caLock.lock()
        cachedLocalCACert = nil
        cachedLocalCAPEM = ""
        caLock.unlock()
    }

    public static func loadLocalCACertificate() -> SecCertificate? {
        caLock.lock()
        if let cert = cachedLocalCACert {
            caLock.unlock()
            return cert
        }
        caLock.unlock()

        let pem = getCACertPEM()
        guard let der = extractDER(fromPEM: pem),
              let cert = SecCertificateCreateWithData(nil, der as CFData)
        else {
            return nil
        }

        caLock.lock()
        cachedLocalCACert = cert
        cachedLocalCAPEM = pem
        caLock.unlock()
        return cert
    }

    public struct DiagnosticLeafExportResponse: Codable, Sendable {
        public let ok: Bool
        public let host: String?
        public let leafB64: String?
        public let rootB64: String?
        public let rootSHA256: String?
        public let error: String?

        enum CodingKeys: String, CodingKey {
            case ok, host, error
            case leafB64 = "leaf_b64"
            case rootB64 = "root_b64"
            case rootSHA256 = "root_sha256"
        }
    }

    public struct SystemSSLTrustAudit: Sendable {
        public let trusted: Bool
        public let host: String
        public let rootSHA256: String
        public let errorDescription: String
        public let trustResultDetails: String

        public func toDictionary() -> [String: Any] {
            [
                "trusted": trusted,
                "host": host,
                "root_sha256": rootSHA256,
                "error_description": errorDescription,
                "trust_result_details": trustResultDetails,
            ]
        }
    }

    public static func exportDiagnosticLeafDER(host: String = "github.com") -> DiagnosticLeafExportResponse {
        configureDataDir()
        let raw = withMutableCString(host) { cHost in
            takeCString(SnirectExportDiagnosticLeafDER(cHost))
        }
        return decode(DiagnosticLeafExportResponse.self, from: raw)
            ?? DiagnosticLeafExportResponse(ok: false, host: host, leafB64: nil, rootB64: nil, rootSHA256: nil, error: "无效核心响应: \(raw)")
    }

    /// Evaluates [leafCert, rootCert] strictly with SecPolicyCreateSSL(true, host)
    /// WITHOUT SecTrustSetAnchorCertificates — matching the exact system `trustd`
    /// verification enforced for HSTS-preloaded/locked domains (github.com, google.com).
    public static func auditSystemSSLTrust(host: String = "github.com") -> SystemSSLTrustAudit {
        let exported = exportDiagnosticLeafDER(host: host)
        let rootHash = exported.rootSHA256 ?? ""
        guard exported.ok,
              let leafB64 = exported.leafB64, let leafDER = Data(base64Encoded: leafB64),
              let rootB64 = exported.rootB64, let rootDER = Data(base64Encoded: rootB64),
              let leafCert = SecCertificateCreateWithData(nil, leafDER as CFData),
              let rootCert = SecCertificateCreateWithData(nil, rootDER as CFData)
        else {
            return SystemSSLTrustAudit(
                trusted: false,
                host: host,
                rootSHA256: rootHash,
                errorDescription: exported.error ?? "无法导出测试叶证书或根证书",
                trustResultDetails: ""
            )
        }

        let policy = SecPolicyCreateSSL(true, host as CFString)
        var trust: SecTrust?
        let status = SecTrustCreateWithCertificates([leafCert, rootCert] as CFArray, policy, &trust)
        guard status == errSecSuccess, let secTrust = trust else {
            return SystemSSLTrustAudit(
                trusted: false,
                host: host,
                rootSHA256: rootHash,
                errorDescription: "SecTrustCreateWithCertificates failed: OSStatus \(status)",
                trustResultDetails: ""
            )
        }

        var cfError: CFError?
        let ok = SecTrustEvaluateWithError(secTrust, &cfError)
        let details = (SecTrustCopyResult(secTrust) as NSDictionary?)?.description ?? ""
        let errDesc = cfError.map { "\(($0 as Error).localizedDescription) (\($0))" } ?? "none"
        return SystemSSLTrustAudit(
            trusted: ok,
            host: host,
            rootSHA256: rootHash,
            errorDescription: errDesc,
            trustResultDetails: details
        )
    }

    public static func checkSystemCATrust() -> CATrustStatus {
        guard loadLocalCACertificate() != nil else {
            return .notGenerated
        }
        let audit = auditSystemSSLTrust(host: "github.com")
        return audit.trusted ? .trusted : .untrusted
    }

    /// Anchor-pinned verification against this app's locally generated Root CA
    /// while preserving system trust evaluation (SecTrustSetAnchorCertificatesOnly = false).
    public static func isTrustSignedByLocalCA(_ serverTrust: SecTrust) -> Bool {
        guard let localCA = loadLocalCACertificate() else {
            return false
        }
        let anchorStatus = SecTrustSetAnchorCertificates(serverTrust, [localCA] as CFArray)
        guard anchorStatus == errSecSuccess else {
            logger.error("SecTrustSetAnchorCertificates failed: \(anchorStatus)")
            return false
        }
        let onlyStatus = SecTrustSetAnchorCertificatesOnly(serverTrust, false)
        guard onlyStatus == errSecSuccess else {
            logger.error("SecTrustSetAnchorCertificatesOnly failed: \(onlyStatus)")
            return false
        }
        var error: CFError?
        let ok = SecTrustEvaluateWithError(serverTrust, &error)
        if !ok, let errDesc = error.map({ String(describing: $0) }) {
            logger.error("Local CA trust evaluation failed: \(errDesc)")
        }
        return ok
    }

    private static func extractDER(fromPEM pem: String) -> Data? {
        let beginMarker = "-----BEGIN CERTIFICATE-----"
        let endMarker = "-----END CERTIFICATE-----"
        guard let beginRange = pem.range(of: beginMarker),
              let endRange = pem.range(of: endMarker, range: beginRange.upperBound..<pem.endIndex)
        else {
            return nil
        }
        let body = pem[beginRange.upperBound..<endRange.lowerBound]
            .components(separatedBy: .whitespacesAndNewlines)
            .joined()
        return body.isEmpty ? nil : Data(base64Encoded: body)
    }

    public struct TranslateBatchResult: Codable, Sendable {
        public let ok: Bool
        public let translations: [String]?
        public let detectedLang: String?
        public let gfeIP: String?
        public let cacheHits: Int?
        public let error: String?

        enum CodingKeys: String, CodingKey {
            case ok, translations, error
            case detectedLang = "detected_lang"
            case gfeIP = "gfe_ip"
            case cacheHits = "cache_hits"
        }
    }

    public static func translateBatch(texts: [String], targetLang: String) -> TranslateBatchResult {
        struct Payload: Encodable {
            let texts: [String]
            let targetLang: String

            enum CodingKeys: String, CodingKey {
                case texts
                case targetLang = "target_lang"
            }
        }
        guard let data = try? JSONEncoder().encode(Payload(texts: texts, targetLang: targetLang)),
              let jsonStr = String(data: data, encoding: .utf8)
        else {
            return TranslateBatchResult(ok: false, translations: nil, detectedLang: nil, gfeIP: nil, cacheHits: nil, error: "编码翻译请求失败")
        }
        let raw = withMutableCString(jsonStr) { cReq in
            takeCString(SnirectTranslateBatch(cReq))
        }
        return decode(TranslateBatchResult.self, from: raw)
            ?? TranslateBatchResult(ok: false, translations: nil, detectedLang: nil, gfeIP: nil, cacheHits: nil, error: "解码翻译响应失败")
    }

    // MARK: - C String Helpers

    private static func withMutableCString<T>(_ string: String, _ body: (UnsafeMutablePointer<CChar>) -> T) -> T {
        var bytes = Array(string.utf8CString)
        return bytes.withUnsafeMutableBufferPointer { buffer in
            body(buffer.baseAddress!)
        }
    }

    private static func takeCString(_ ptr: UnsafeMutablePointer<CChar>?) -> String {
        guard let ptr else { return "" }
        defer { SnirectFreeString(ptr) }
        return String(cString: ptr)
    }

    private static func decode<T: Decodable>(_ type: T.Type, from json: String) -> T? {
        guard let data = json.data(using: .utf8) else { return nil }
        return try? JSONDecoder().decode(type, from: data)
    }
}
