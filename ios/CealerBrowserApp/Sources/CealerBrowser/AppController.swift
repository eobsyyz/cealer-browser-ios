import CealerCore
import Foundation
import Network
import UIKit
import WebKit

struct BrowserTab: Identifiable, Equatable {
    static let homeSpecialURL = "about:cealer"

    let id: UUID
    var urlString: String
    var title: String
    var canGoBack: Bool = false
    var canGoForward: Bool = false
    var isLoading: Bool = false
    var progress: Double = 0
    var loadTrigger: Int = 0
    var isTranslated: Bool = false
    var isTranslating: Bool = false

    init(id: UUID = UUID(), urlString: String = BrowserTab.homeSpecialURL, title: String = "导航库") {
        self.id = id
        self.urlString = urlString
        self.title = title
    }

    var isHomeDirectory: Bool {
        urlString.isEmpty || urlString == Self.homeSpecialURL
    }
}

private struct WeakWebViewRef {
    weak var webView: WKWebView?
}

struct WKWebViewErrorRecord: Codable, Equatable, Sendable {
    let ts: String
    let url: String
    let domain: String
    let code: Int
    let message: String
    let isPopup: Bool
    let popupDelegateBound: Bool

    enum CodingKeys: String, CodingKey {
        case ts, url, domain, code, message
        case isPopup = "is_popup"
        case popupDelegateBound = "popup_delegate_bound"
    }
}

@MainActor
final class AppController: ObservableObject {
    @Published var settings: BrowserSettings = BrowserSettings.load()
    @Published var proxyRunning: Bool = false
    @Published var proxyPort: Int = 0
    @Published var isProxyReady: Bool = false
    @Published var proxyError: String?
    @Published var webViewEpoch: Int = 0

    @Published var caTrustStatus: CATrustStatus = .unknown
    @Published var caTrustAudit: CoreBridge.SystemSSLTrustAudit?
    @Published var isSyncingRules: Bool = false
    @Published var lastSyncAlert: String?
    @Published var catalog: RuleCatalogResponse = RuleCatalogResponse()
    @Published var logsText: String = ""
    @Published var isTestingHost: Bool = false
    @Published var hostTestResult: HostTestResult?
    @Published var isRunningFullDiag: Bool = false
    @Published var fullDiagReport: String = ""
    @Published var wkWebViewErrors: [WKWebViewErrorRecord] = []
    private var navigationHints: [String] = []
    private var challengeAudit: [String] = []

    @Published var tabs: [BrowserTab] = [BrowserTab()]
    @Published var activeTabID: UUID
    @Published var addressBarText: String = ""
    @Published var isShowingSettings: Bool = false
    @Published var settingsInitialSection: SettingsTab = .rules

    // Browsing history
    @Published var historyItems: [HistoryItem] = HistoryStore.load()
    @Published var isShowingHistory: Bool = false

    // Biometric / background lock
    @Published var isAppLocked: Bool = false
    @Published var isPrivacyShieldActive: Bool = false
    @Published var isAuthenticating: Bool = false
    @Published var lockErrorMessage: String?

    private var backgroundEnteredAt: Date?
    private weak var activeWebView: WKWebView?
    private var webViews: [UUID: WeakWebViewRef] = [:]
    private let lightHaptic = UIImpactFeedbackGenerator(style: .light)
    private let selectionHaptic = UISelectionFeedbackGenerator()
    private var didBootstrap = false

    enum SettingsTab: String, CaseIterable, Identifiable {
        case rules = "规则"
        case custom = "自定义"
        case privacy = "隐私锁"
        case cert = "证书"
        case browser = "浏览"
        case diag = "诊断"

        var id: String { rawValue }
    }

    init() {
        let first = BrowserTab()
        self.tabs = [first]
        self.activeTabID = first.id
    }

    var activeTabIndex: Int? {
        tabs.firstIndex(where: { $0.id == activeTabID })
    }

    var activeTab: BrowserTab {
        if let idx = activeTabIndex {
            return tabs[idx]
        }
        return tabs[0]
    }

    func bootstrapAsync() async {
        guard !didBootstrap else { return }
        didBootstrap = true
        if settings.appLockEnabled {
            isAppLocked = true
        }
        await startProxyAndConfigureDataStore()
        refreshCATrust()
        refreshCatalog()

        if settings.autoSyncOnLaunch && shouldAutoSyncNow() {
            Task {
                await syncRulesFromGitHub(manual: false)
            }
        }
        if isAppLocked {
            unlockWithBiometrics()
        }
    }

    func shouldAutoSyncNow() -> Bool {
        if !catalog.cacheExists || settings.lastSyncTimestamp <= 0 {
            return true
        }
        let elapsedHours = (Date().timeIntervalSince1970 - settings.lastSyncTimestamp) / 3600.0
        return elapsedHours >= Double(max(1, settings.autoSyncIntervalHours))
    }

    func handleSceneInactive() {
        if settings.hideContentInSwitcher || settings.appLockEnabled {
            isPrivacyShieldActive = true
        }
    }

    func handleSceneBackground() {
        backgroundEnteredAt = Date()
        if settings.hideContentInSwitcher || settings.appLockEnabled {
            isPrivacyShieldActive = true
        }
        if settings.appLockEnabled && settings.lockTimeoutSeconds == 0 {
            isAppLocked = true
        }
        if proxyRunning {
            CoreBridge.onSleep()
        }
    }

    func handleSceneActive() {
        isPrivacyShieldActive = false

        if settings.appLockEnabled {
            if let entered = backgroundEnteredAt {
                let elapsed = Date().timeIntervalSince(entered)
                if elapsed >= Double(max(0, settings.lockTimeoutSeconds)) {
                    isAppLocked = true
                }
            }
        } else {
            isAppLocked = false
        }
        backgroundEnteredAt = nil

        if proxyRunning && isProxyReady {
            CoreBridge.onWake()
        } else if didBootstrap {
            Task {
                await startProxyAndConfigureDataStore()
            }
        }
        refreshCATrust()
        if settings.autoSyncOnLaunch && shouldAutoSyncNow() && !isSyncingRules {
            Task {
                await syncRulesFromGitHub(manual: false)
            }
        }
        if isAppLocked && !isAuthenticating {
            unlockWithBiometrics()
        }
    }

    func lockNow() {
        guard settings.appLockEnabled else { return }
        lockErrorMessage = nil
        isAppLocked = true
        unlockWithBiometrics()
    }

    func unlockWithBiometrics() {
        guard !isAuthenticating else { return }
        isAuthenticating = true
        lockErrorMessage = nil
        BiometricHelper.authenticate(reason: "解锁 Cealer 浏览器") { [weak self] success, errMsg in
            guard let self else { return }
            self.isAuthenticating = false
            if success {
                self.isAppLocked = false
                self.lockErrorMessage = nil
            } else {
                self.lockErrorMessage = errMsg
            }
        }
    }

    // MARK: - Browsing History

    func recordVisit(url: String, title: String) {
        guard settings.recordHistory else { return }
        let trimmed = url.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmed.isEmpty,
              trimmed != BrowserTab.homeSpecialURL,
              trimmed.hasPrefix("http://") || trimmed.hasPrefix("https://")
        else { return }

        if let first = historyItems.first, first.url == trimmed {
            if !title.isEmpty && first.title != title {
                historyItems[0].title = title
                HistoryStore.save(historyItems)
            }
            return
        }

        let item = HistoryItem(
            url: trimmed,
            title: title.isEmpty ? (URL(string: trimmed)?.host ?? trimmed) : title,
            visitedAt: Date()
        )
        historyItems.insert(item, at: 0)
        if historyItems.count > 500 {
            historyItems = Array(historyItems.prefix(500))
        }
        HistoryStore.save(historyItems)
    }

    func updateHistoryTitle(url: String, title: String) {
        guard settings.recordHistory, !title.isEmpty else { return }
        if let idx = historyItems.firstIndex(where: { $0.url == url }), idx < 5 {
            if historyItems[idx].title != title {
                historyItems[idx].title = title
                HistoryStore.save(historyItems)
            }
        }
    }

    func deleteHistoryItem(_ id: UUID) {
        historyItems.removeAll(where: { $0.id == id })
        HistoryStore.save(historyItems)
    }

    func clearHistory() {
        historyItems.removeAll()
        HistoryStore.clear()
    }

    // MARK: - Proxy & Rules

    func startProxyAndConfigureDataStore() async {
        if proxyRunning && proxyPort > 0 && isProxyReady {
            return
        }
        let configJSON = settings.toEngineConfigJSON()
        let result = CoreBridge.startProxy(configJSON: configJSON)
        guard result.ok, let port = result.port, port > 0, port <= 65535 else {
            proxyRunning = false
            proxyPort = 0
            isProxyReady = false
            proxyError = result.error ?? "本地代理启动失败"
            return
        }
        proxyRunning = true
        proxyPort = port
        proxyError = nil
        do {
            try await ProxyDataStoreManager.shared.configure(port: UInt16(port))
            isProxyReady = true
            webViewEpoch += 1
        } catch {
            isProxyReady = false
            proxyError = "隔离 DataStore 绑定失败：\(error.localizedDescription)"
        }
    }

    func restartProxy() {
        isProxyReady = false
        _ = CoreBridge.stopProxy()
        proxyRunning = false
        proxyPort = 0
        Task {
            await startProxyAndConfigureDataStore()
            refreshCatalog()
        }
    }

    func recordNavigationHint(_ hint: String) {
        let fmt = DateFormatter()
        fmt.dateFormat = "HH:mm:ss"
        navigationHints.append("[\(fmt.string(from: Date()))] \(hint)")
        if navigationHints.count > 20 {
            navigationHints = Array(navigationHints.suffix(20))
        }
    }

    func syncRulesFromGitHub(manual: Bool) async {
        guard !isSyncingRules else { return }
        isSyncingRules = true
        defer { isSyncingRules = false }

        let urls = settings.ruleUpdateURLs.filter { !$0.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty }
        let res = await Task.detached(priority: .userInitiated) {
            CoreBridge.syncRules(urls: urls)
        }.value

        if res.ok {
            let sourceHost = URL(string: res.sourceURL)?.host ?? res.sourceURL
            let statusMsg = res.changed
                ? "已更新：\(res.hostsCount) 条 Hosts / \(res.alterCount) 条 SNI 规则（来源：\(sourceHost)）"
                : "已是最新：\(res.hostsCount) 条 Hosts / \(res.alterCount) 条 SNI 规则（来源：\(sourceHost)）"
            settings.lastSyncTimestamp = Date().timeIntervalSince1970
            settings.lastSyncSource = res.sourceURL
            settings.lastSyncMessage = statusMsg
            settings.save()
            refreshCatalog()
            if manual {
                lastSyncAlert = statusMsg
            }
        } else {
            let errText = res.error ?? "未知错误"
            settings.lastSyncMessage = "同步失败：\(errText)"
            settings.save()
            if manual {
                lastSyncAlert = "同步失败：\(errText)"
            }
        }
    }

    func resetUpstreamRules() {
        let res = CoreBridge.resetUpstreamRules()
        if res.ok {
            settings.lastSyncTimestamp = 0
            settings.lastSyncSource = ""
            settings.lastSyncMessage = "已恢复为内置规则快照"
            settings.save()
            refreshCatalog()
            lastSyncAlert = "已恢复为内置规则快照"
        } else {
            lastSyncAlert = "恢复失败：\(res.error ?? "未知错误")"
        }
    }

    func applyRuleOverrides() -> String? {
        settings.save()
        let reloadJSON = settings.toRuleReloadJSON()
        let res = CoreBridge.reloadRules(configJSON: reloadJSON)
        if res.ok {
            refreshCatalog()
            return nil
        }
        return res.error ?? "规则格式校验失败"
    }

    func refreshCatalog() {
        let resp = CoreBridge.getRulesCatalog()
        if resp.ok {
            catalog = resp
        }
    }

    func refreshCATrust() {
        Task.detached(priority: .utility) {
            let hasLocal = CoreBridge.loadLocalCACertificate() != nil
            let audit = hasLocal ? CoreBridge.auditSystemSSLTrust(host: "github.com") : nil
            let status: CATrustStatus = !hasLocal ? .notGenerated : ((audit?.trusted == true) ? .trusted : .untrusted)
            await MainActor.run {
                self.caTrustAudit = audit
                self.caTrustStatus = status
            }
        }
    }

    func recordChallengeAudit(host: String, localCAOK: Bool, isPopup: Bool) {
        let fmt = DateFormatter()
        fmt.dateFormat = "HH:mm:ss"
        challengeAudit.append("[\(fmt.string(from: Date()))] host=\(host) local_ca_ok=\(localCAOK) popup=\(isPopup)")
        if challengeAudit.count > 20 {
            challengeAudit = Array(challengeAudit.suffix(20))
        }
    }

    func installCAProfileViaSafari() {
        let res = CoreBridge.startCertServer()
        guard res.ok, let urlStr = res.url, let url = URL(string: urlStr) else {
            lastSyncAlert = "启动证书下载服务失败：\(res.error ?? "未知错误")"
            return
        }
        UIApplication.shared.open(url)
    }

    func refreshLogs() {
        logsText = CoreBridge.getLogs(maxLines: 300)
    }

    func clearLogs() {
        CoreBridge.clearLogs()
        logsText = ""
    }

    func runHostTest(_ host: String) async {
        let trimmed = host.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmed.isEmpty else { return }
        isTestingHost = true
        hostTestResult = nil
        let cfg = settings.toEngineConfigJSON()
        let res = await Task.detached(priority: .userInitiated) {
            CoreBridge.testHost(trimmed, configJSON: cfg)
        }.value
        hostTestResult = res
        isTestingHost = false
    }

    func recordWKWebViewError(
        url: String,
        domain: String,
        code: Int,
        message: String,
        isPopup: Bool = false,
        popupDelegateBound: Bool = false
    ) {
        let fmt = DateFormatter()
        fmt.dateFormat = "HH:mm:ss"
        let rec = WKWebViewErrorRecord(
            ts: fmt.string(from: Date()),
            url: url,
            domain: domain,
            code: code,
            message: message,
            isPopup: isPopup,
            popupDelegateBound: popupDelegateBound
        )
        wkWebViewErrors.append(rec)
        if wkWebViewErrors.count > 10 {
            wkWebViewErrors = Array(wkWebViewErrors.suffix(10))
        }
    }

    func runFullDiagnostics() async {
        guard !isRunningFullDiag else { return }
        isRunningFullDiag = true
        defer { isRunningFullDiag = false }

        if !isProxyReady {
            await startProxyAndConfigureDataStore()
        }

        // Run real WKWebView live probes on the EXACT same ProxyDataStoreManager store
        // used by main browser tabs: /ping, /cookies, and https://github.com/.
        let probeSuite = await WKWebViewLiveProbeRunner.shared.runSuite()
        for item in probeSuite.results {
            if let domain = item["error_domain"] as? String,
               let code = item["error_code"] as? Int,
               let url = item["url"] as? String,
               let msg = item["error"] as? String
            {
                recordWKWebViewError(url: url, domain: domain, code: code, message: msg)
            }
        }

        let hasLocalCA = CoreBridge.loadLocalCACertificate() != nil
        let sslAudit = await Task.detached(priority: .userInitiated) {
            hasLocalCA ? CoreBridge.auditSystemSSLTrust(host: "github.com") : nil
        }.value
        let resolvedTrustStatus: CATrustStatus = !hasLocalCA ? .notGenerated : ((sslAudit?.trusted == true) ? .trusted : .untrusted)
        caTrustAudit = sslAudit
        caTrustStatus = resolvedTrustStatus

        let trustStatus = resolvedTrustStatus.displayName
        let version = Bundle.main.infoDictionary?["CFBundleShortVersionString"] as? String ?? "1.6.0"
        let wkErrorsJSON: String
        if let data = try? JSONEncoder().encode(wkWebViewErrors),
           let s = String(data: data, encoding: .utf8)
        {
            wkErrorsJSON = s
        } else {
            wkErrorsJSON = "[]"
        }

        let baseJSON = await Task.detached(priority: .userInitiated) {
            CoreBridge.runFullDiagnostics(
                caTrustStatus: trustStatus,
                appVersion: version,
                wkErrorsJSON: wkErrorsJSON
            )
        }.value

        // Merge Swift-side system_ssl_trust_audit, datastore_audit, wkwebview_live_probe,
        // challenge_audit, and navigation_hints into a single copy-pasteable report.
        if let data = baseJSON.data(using: .utf8),
           var obj = (try? JSONSerialization.jsonObject(with: data)) as? [String: Any]
        {
            if let sslAudit {
                obj["system_ssl_trust_audit"] = sslAudit.toDictionary()
            }
            obj["datastore_audit"] = ProxyDataStoreManager.shared.auditSnapshot(effectiveUserAgent: probeSuite.effectiveUserAgent)
            obj["wkwebview_live_probe"] = probeSuite.results
            obj["challenge_audit"] = challengeAudit
            obj["navigation_hints"] = navigationHints
            if let merged = try? JSONSerialization.data(withJSONObject: obj, options: [.prettyPrinted, .sortedKeys]),
               let text = String(data: merged, encoding: .utf8)
            {
                fullDiagReport = text
                return
            }
        }
        fullDiagReport = baseJSON
    }

    func clearWebsiteData() {
        Task {
            await ProxyDataStoreManager.shared.clearWebsiteData()
            self.lastSyncAlert = "已清除隔离 DataStore 缓存与 Cookie"
        }
    }

    func openSettings(_ tab: SettingsTab = .rules) {
        settingsInitialSection = tab
        isShowingSettings = true
    }

    // MARK: - Tabs & Navigation

    func hapticLight() {
        lightHaptic.impactOccurred()
    }

    func hapticSelection() {
        selectionHaptic.selectionChanged()
    }

    func registerWebView(_ webView: WKWebView, for tabID: UUID) {
        webViews[tabID] = WeakWebViewRef(webView: webView)
        if tabID == activeTabID {
            activeWebView = webView
        }
    }

    func selectTab(_ id: UUID) {
        hapticSelection()
        activeTabID = id
        activeWebView = webViews[id]?.webView
        syncAddressBarToActiveTab()
    }

    func addTab(urlString: String = BrowserTab.homeSpecialURL) {
        hapticLight()
        let normalized = urlString == BrowserTab.homeSpecialURL
            ? BrowserTab.homeSpecialURL
            : normalizeInputToURL(urlString)
        let title = normalized == BrowserTab.homeSpecialURL ? "导航库" : (URL(string: normalized)?.host ?? normalized)
        let newTab = BrowserTab(urlString: normalized, title: title)
        tabs.append(newTab)
        activeTabID = newTab.id
        activeWebView = webViews[newTab.id]?.webView
        syncAddressBarToActiveTab()
    }

    func closeTab(_ id: UUID) {
        guard let idx = tabs.firstIndex(where: { $0.id == id }) else { return }
        hapticLight()
        webViews.removeValue(forKey: id)
        tabs.remove(at: idx)
        if tabs.isEmpty {
            let fresh = BrowserTab()
            tabs = [fresh]
            activeTabID = fresh.id
        } else if activeTabID == id {
            let newIndex = min(idx, tabs.count - 1)
            activeTabID = tabs[newIndex].id
        }
        activeWebView = webViews[activeTabID]?.webView
        syncAddressBarToActiveTab()
    }

    func navigateActiveTab(to input: String) {
        let trimmed = input.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmed.isEmpty else { return }
        let target = trimmed == BrowserTab.homeSpecialURL
            ? BrowserTab.homeSpecialURL
            : normalizeInputToURL(trimmed)
        if let idx = activeTabIndex {
            tabs[idx].urlString = target
            tabs[idx].loadTrigger += 1
            tabs[idx].isTranslated = false
            tabs[idx].isTranslating = false
            if target == BrowserTab.homeSpecialURL {
                tabs[idx].title = "导航库"
                tabs[idx].isLoading = false
                tabs[idx].progress = 0
            }
            addressBarText = target == BrowserTab.homeSpecialURL ? "" : target
        }
    }

    func goHomeDirectory() {
        hapticSelection()
        navigateActiveTab(to: BrowserTab.homeSpecialURL)
    }

    func goBack() {
        hapticSelection()
        activeWebView?.goBack()
    }

    func goForward() {
        hapticSelection()
        activeWebView?.goForward()
    }

    func reloadOrStop() {
        guard let idx = activeTabIndex, !tabs[idx].isHomeDirectory else { return }
        hapticSelection()
        if tabs[idx].isLoading {
            activeWebView?.stopLoading()
        } else {
            tabs[idx].isTranslated = false
            tabs[idx].isTranslating = false
            activeWebView?.reload()
        }
    }

    func toggleTranslationForActiveTab() {
        guard let idx = activeTabIndex, !tabs[idx].isHomeDirectory else { return }
        let tabID = tabs[idx].id
        guard let wv = webViews[tabID]?.webView ?? activeWebView else { return }
        hapticLight()

        if tabs[idx].isTranslated {
            tabs[idx].isTranslated = false
            tabs[idx].isTranslating = false
            Task {
                _ = try? await wv.evaluateJavaScript("window.__cealerTranslator && window.__cealerTranslator.restoreOriginal()")
            }
            return
        }

        triggerTranslation(forTabID: tabID, isAuto: false, in: wv)
    }

    func triggerTranslation(forTabID tabID: UUID, isAuto: Bool, in webView: WKWebView? = nil) {
        guard let idx = tabs.firstIndex(where: { $0.id == tabID }),
              !tabs[idx].isHomeDirectory,
              !tabs[idx].isTranslating,
              let wv = webView ?? webViews[tabID]?.webView
        else { return }

        let targetLang = settings.translateTargetLang
        tabs[idx].isTranslating = true

        Task { @MainActor in
            defer {
                if let i = self.tabs.firstIndex(where: { $0.id == tabID }) {
                    self.tabs[i].isTranslating = false
                }
            }
            do {
                let res = try await wv.callAsyncJavaScript(
                    """
                    if (!window.__cealerTranslator) {
                        \(PageTranslator.bootstrapScriptSource)
                    }
                    return await window.__cealerTranslator.translatePage(targetLang, isAuto);
                    """,
                    arguments: ["targetLang": targetLang, "isAuto": isAuto],
                    in: nil,
                    contentWorld: .page
                )
                if let dict = res as? [String: Any],
                   let translated = dict["translated"] as? Bool,
                   let i = self.tabs.firstIndex(where: { $0.id == tabID })
                {
                    self.tabs[i].isTranslated = translated
                }
            } catch {
                // Keep UI clean if page navigated mid-translation.
            }
        }
    }

    func updateTabState(
        id: UUID,
        urlString: String? = nil,
        title: String? = nil,
        canGoBack: Bool? = nil,
        canGoForward: Bool? = nil,
        isLoading: Bool? = nil,
        progress: Double? = nil,
        isTranslated: Bool? = nil
    ) {
        guard let idx = tabs.firstIndex(where: { $0.id == id }) else { return }
        if let urlString {
            tabs[idx].urlString = urlString
            if id == activeTabID && urlString != BrowserTab.homeSpecialURL {
                addressBarText = urlString
            }
        }
        if let title, !title.isEmpty {
            tabs[idx].title = title
            updateHistoryTitle(url: tabs[idx].urlString, title: title)
        }
        if let canGoBack { tabs[idx].canGoBack = canGoBack }
        if let canGoForward { tabs[idx].canGoForward = canGoForward }
        if let isLoading { tabs[idx].isLoading = isLoading }
        if let progress { tabs[idx].progress = progress }
        if let isTranslated { tabs[idx].isTranslated = isTranslated }
    }

    func syncAddressBarToActiveTab() {
        let tab = activeTab
        addressBarText = tab.isHomeDirectory ? "" : tab.urlString
    }

    func isBookmarked(_ urlString: String) -> Bool {
        settings.bookmarks.contains(where: { $0.url == urlString })
    }

    func toggleBookmarkForActiveTab() {
        let tab = activeTab
        guard !tab.isHomeDirectory else { return }
        hapticLight()
        if let idx = settings.bookmarks.firstIndex(where: { $0.url == tab.urlString }) {
            settings.bookmarks.remove(at: idx)
        } else {
            let label = tab.title.isEmpty ? (URL(string: tab.urlString)?.host ?? tab.urlString) : tab.title
            settings.bookmarks.append(BookmarkItem(title: label, url: tab.urlString))
        }
        settings.save()
    }

    func normalizeInputToURL(_ raw: String) -> String {
        let s = raw.trimmingCharacters(in: .whitespacesAndNewlines)
        if s.hasPrefix("http://") || s.hasPrefix("https://") {
            return s
        }
        if s.contains(" ") || !s.contains(".") {
            return settings.searchEngine.searchURL(for: s)
        }
        return "https://" + s
    }
}

@MainActor
private final class WKWebViewLiveProbeRunner: NSObject, WKNavigationDelegate {
    static let shared = WKWebViewLiveProbeRunner()

    struct SuiteResult {
        let effectiveUserAgent: String
        let results: [[String: Any]]
    }

    private var webView: WKWebView?
    private var continuation: CheckedContinuation<NSError?, Never>?
    private var timeoutTask: Task<Void, Never>?
    private var challengeInvoked: Bool = false
    private var challengeLocalCAOK: Bool?

    func runSuite() async -> SuiteResult {
        let config = ProxyDataStoreManager.shared.makeConfiguration(desktopMode: true)
        let wv = WKWebView(frame: .zero, configuration: config)
        wv.navigationDelegate = self
        wv.customUserAgent = nil
        self.webView = wv

        var results: [[String: Any]] = []
        let targets = [
            "https://diag.cealer.local/ping",
            "https://diag.cealer.local/cookies",
            "https://github.com/",
            "https://gemini.google.com/",
        ]

        var effectiveUA = ""
        for target in targets {
            challengeInvoked = false
            challengeLocalCAOK = nil
            let start = Date()
            let err = await loadOnce(urlString: target, in: wv, timeoutSec: target.contains("diag.cealer.local") ? 4 : 8)
            let rttMS = Int(Date().timeIntervalSince(start) * 1000)

            var entry: [String: Any] = [
                "url": target,
                "ok": err == nil,
                "rtt_ms": rttMS,
                "challenge_invoked": challengeInvoked,
            ]
            if let chOK = challengeLocalCAOK {
                entry["challenge_local_ca_ok"] = chOK
            }
            if let err {
                entry["error_domain"] = err.domain
                entry["error_code"] = err.code
                entry["error"] = err.localizedDescription
            } else {
                if effectiveUA.isEmpty {
                    if let ua = try? await wv.evaluateJavaScript("navigator.userAgent") as? String {
                        effectiveUA = ua
                    }
                }
                if target.hasSuffix("/cookies") {
                    if let cookies = try? await wv.evaluateJavaScript("document.cookie") as? String {
                        entry["document_cookie"] = cookies
                    }
                }
            }
            results.append(entry)
        }

        if effectiveUA.isEmpty {
            if let ua = try? await wv.evaluateJavaScript("navigator.userAgent") as? String {
                effectiveUA = ua
            }
        }
        wv.stopLoading()
        self.webView = nil
        return SuiteResult(effectiveUserAgent: effectiveUA, results: results)
    }

    private func loadOnce(urlString: String, in wv: WKWebView, timeoutSec: Double) async -> NSError? {
        guard let url = URL(string: urlString) else {
            return NSError(domain: NSURLErrorDomain, code: NSURLErrorBadURL, userInfo: [NSLocalizedDescriptionKey: "bad url"])
        }
        return await withCheckedContinuation { cont in
            self.continuation = cont
            self.timeoutTask?.cancel()
            self.timeoutTask = Task { @MainActor [weak self] in
                try? await Task.sleep(nanoseconds: UInt64(timeoutSec * 1_000_000_000))
                self?.finish(error: NSError(
                    domain: NSURLErrorDomain,
                    code: NSURLErrorTimedOut,
                    userInfo: [NSLocalizedDescriptionKey: "\(urlString) timed out"]
                ))
            }
            wv.load(URLRequest(url: url, cachePolicy: .reloadIgnoringLocalCacheData, timeoutInterval: timeoutSec))
        }
    }

    private func finish(error: NSError?) {
        timeoutTask?.cancel()
        timeoutTask = nil
        let cont = continuation
        continuation = nil
        cont?.resume(returning: error)
    }

    func webView(
        _ webView: WKWebView,
        didReceive challenge: URLAuthenticationChallenge,
        completionHandler: @escaping (URLSession.AuthChallengeDisposition, URLCredential?) -> Void
    ) {
        guard challenge.protectionSpace.authenticationMethod == NSURLAuthenticationMethodServerTrust,
              let serverTrust = challenge.protectionSpace.serverTrust
        else {
            completionHandler(.performDefaultHandling, nil)
            return
        }
        challengeInvoked = true
        let ok = CoreBridge.isTrustSignedByLocalCA(serverTrust)
        challengeLocalCAOK = ok
        if ok {
            completionHandler(.useCredential, URLCredential(trust: serverTrust))
        } else {
            completionHandler(.performDefaultHandling, nil)
        }
    }

    func webView(_ webView: WKWebView, didFinish navigation: WKNavigation!) {
        finish(error: nil)
    }

    func webView(_ webView: WKWebView, didFailProvisionalNavigation navigation: WKNavigation!, withError error: Error) {
        finish(error: error as NSError)
    }

    func webView(_ webView: WKWebView, didFail navigation: WKNavigation!, withError error: Error) {
        finish(error: error as NSError)
    }
}
