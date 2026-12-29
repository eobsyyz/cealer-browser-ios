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

    init(id: UUID = UUID(), urlString: String = BrowserTab.homeSpecialURL, title: String = "导航库") {
        self.id = id
        self.urlString = urlString
        self.title = title
    }

    var isHomeDirectory: Bool {
        urlString.isEmpty || urlString == Self.homeSpecialURL
    }
}

struct WKWebViewErrorRecord: Codable, Equatable, Sendable {
    let ts: String
    let url: String
    let domain: String
    let code: Int
    let message: String
}

@MainActor
final class AppController: ObservableObject {
    @Published var settings: BrowserSettings = BrowserSettings.load()
    @Published var proxyRunning: Bool = false
    @Published var proxyPort: Int = 0
    @Published var proxyError: String?
    @Published var webViewEpoch: Int = 0

    @Published var caTrustStatus: CATrustStatus = .unknown
    @Published var isSyncingRules: Bool = false
    @Published var lastSyncAlert: String?
    @Published var catalog: RuleCatalogResponse = RuleCatalogResponse()
    @Published var logsText: String = ""
    @Published var isTestingHost: Bool = false
    @Published var hostTestResult: HostTestResult?
    @Published var isRunningFullDiag: Bool = false
    @Published var fullDiagReport: String = ""
    @Published var wkWebViewErrors: [WKWebViewErrorRecord] = []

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

    func bootstrap() {
        guard !didBootstrap else { return }
        didBootstrap = true
        if settings.appLockEnabled {
            isAppLocked = true
        }
        startProxyIfNeeded()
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

        if proxyRunning {
            CoreBridge.onWake()
        } else {
            startProxyIfNeeded()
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

    func startProxyIfNeeded() {
        if proxyRunning && proxyPort > 0 {
            return
        }
        let configJSON = settings.toEngineConfigJSON()
        let result = CoreBridge.startProxy(configJSON: configJSON)
        if result.ok, let port = result.port, port > 0 {
            proxyRunning = true
            proxyPort = port
            proxyError = nil
            configureSharedWebDataStoreProxy(port: port)
            webViewEpoch += 1
        } else {
            proxyRunning = false
            proxyPort = 0
            proxyError = result.error ?? "本地代理启动失败"
        }
    }

    func restartProxy() {
        _ = CoreBridge.stopProxy()
        proxyRunning = false
        proxyPort = 0
        startProxyIfNeeded()
        refreshCatalog()
    }

    private var configuredProxyPort: Int = 0

    /// Configures WKWebsiteDataStore.default().proxyConfigurations (iOS/iPadOS 17+)
    /// so every WKWebView routes HTTP/HTTPS/WSS traffic to the in-process Go proxy.
    /// Requires NO NetworkExtension entitlement and works with a free Apple ID in Sideloadly.
    func configureSharedWebDataStoreProxy(port: Int) {
        guard port > 0, port != configuredProxyPort, let nwPort = NWEndpoint.Port(rawValue: UInt16(port)) else {
            return
        }
        let endpoint = NWEndpoint.hostPort(host: .ipv4(.loopback), port: nwPort)
        let proxyConfig = ProxyConfiguration(httpCONNECTProxy: endpoint)
        WKWebsiteDataStore.default().proxyConfigurations = [proxyConfig]
        configuredProxyPort = port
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
            let status = CoreBridge.checkSystemCATrust()
            await MainActor.run {
                self.caTrustStatus = status
            }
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

    func recordWKWebViewError(url: String, domain: String, code: Int, message: String) {
        let fmt = DateFormatter()
        fmt.dateFormat = "HH:mm:ss"
        let rec = WKWebViewErrorRecord(
            ts: fmt.string(from: Date()),
            url: url,
            domain: domain,
            code: code,
            message: message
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

        if proxyPort > 0 {
            configureSharedWebDataStoreProxy(port: proxyPort)
        }

        // Run real WKWebView probe against https://diag.cealer.local/ping so local_mitm_probe
        // tests the exact WKWebView TLS / SecTrust / didReceive challenge path.
        let probeErr = await LocalMITMProbeRunner.shared.runPing()
        if let probeErr {
            recordWKWebViewError(
                url: "https://diag.cealer.local/ping",
                domain: probeErr.domain,
                code: probeErr.code,
                message: probeErr.localizedDescription
            )
        }

        let trustStatus = caTrustStatus.displayName
        let version = Bundle.main.infoDictionary?["CFBundleShortVersionString"] as? String ?? "1.4.0"
        let wkErrorsJSON: String
        if let data = try? JSONEncoder().encode(wkWebViewErrors),
           let s = String(data: data, encoding: .utf8)
        {
            wkErrorsJSON = s
        } else {
            wkErrorsJSON = "[]"
        }

        let report = await Task.detached(priority: .userInitiated) {
            CoreBridge.runFullDiagnostics(
                caTrustStatus: trustStatus,
                appVersion: version,
                wkErrorsJSON: wkErrorsJSON
            )
        }.value
        fullDiagReport = report
    }

    func clearWebsiteData() {
        let dataTypes = WKWebsiteDataStore.allWebsiteDataTypes()
        WKWebsiteDataStore.default().removeData(ofTypes: dataTypes, modifiedSince: .distantPast) {
            Task { @MainActor in
                self.lastSyncAlert = "已清除浏览器缓存与 Cookie"
            }
        }
    }

    func openSettings(_ tab: SettingsTab = .rules) {
        settingsInitialSection = tab
        isShowingSettings = true
    }

    // MARK: - Tabs & Navigation

    func registerWebView(_ webView: WKWebView, for tabID: UUID) {
        if tabID == activeTabID {
            activeWebView = webView
        }
    }

    func selectTab(_ id: UUID) {
        activeTabID = id
        syncAddressBarToActiveTab()
    }

    func addTab(urlString: String = BrowserTab.homeSpecialURL) {
        let normalized = urlString == BrowserTab.homeSpecialURL
            ? BrowserTab.homeSpecialURL
            : normalizeInputToURL(urlString)
        let title = normalized == BrowserTab.homeSpecialURL ? "导航库" : (URL(string: normalized)?.host ?? normalized)
        let newTab = BrowserTab(urlString: normalized, title: title)
        tabs.append(newTab)
        activeTabID = newTab.id
        syncAddressBarToActiveTab()
    }

    func closeTab(_ id: UUID) {
        guard let idx = tabs.firstIndex(where: { $0.id == id }) else { return }
        tabs.remove(at: idx)
        if tabs.isEmpty {
            let fresh = BrowserTab()
            tabs = [fresh]
            activeTabID = fresh.id
        } else if activeTabID == id {
            let newIndex = min(idx, tabs.count - 1)
            activeTabID = tabs[newIndex].id
        }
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
            if target == BrowserTab.homeSpecialURL {
                tabs[idx].title = "导航库"
                tabs[idx].isLoading = false
                tabs[idx].progress = 0
            }
            addressBarText = target == BrowserTab.homeSpecialURL ? "" : target
        }
    }

    func goHomeDirectory() {
        navigateActiveTab(to: BrowserTab.homeSpecialURL)
    }

    func goBack() {
        activeWebView?.goBack()
    }

    func goForward() {
        activeWebView?.goForward()
    }

    func reloadOrStop() {
        guard let idx = activeTabIndex, !tabs[idx].isHomeDirectory else { return }
        if tabs[idx].isLoading {
            activeWebView?.stopLoading()
        } else {
            activeWebView?.reload()
        }
    }

    func updateTabState(
        id: UUID,
        urlString: String? = nil,
        title: String? = nil,
        canGoBack: Bool? = nil,
        canGoForward: Bool? = nil,
        isLoading: Bool? = nil,
        progress: Double? = nil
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
private final class LocalMITMProbeRunner: NSObject, WKNavigationDelegate {
    static let shared = LocalMITMProbeRunner()

    private var webView: WKWebView?
    private var continuation: CheckedContinuation<NSError?, Never>?
    private var timeoutTask: Task<Void, Never>?

    func runPing() async -> NSError? {
        guard let url = URL(string: "https://diag.cealer.local/ping") else {
            return nil
        }
        let config = WKWebViewConfiguration()
        config.websiteDataStore = WKWebsiteDataStore.default()
        config.applicationNameForUserAgent = "Version/18.0 Safari/605.1.15"
        let wv = WKWebView(frame: .zero, configuration: config)
        wv.navigationDelegate = self
        self.webView = wv

        return await withCheckedContinuation { cont in
            self.continuation = cont
            self.timeoutTask?.cancel()
            self.timeoutTask = Task { @MainActor [weak self] in
                try? await Task.sleep(nanoseconds: 4_000_000_000)
                self?.finish(error: NSError(domain: NSURLErrorDomain, code: NSURLErrorTimedOut, userInfo: [NSLocalizedDescriptionKey: "diag.cealer.local/ping timed out"]))
            }
            wv.load(URLRequest(url: url, cachePolicy: .reloadIgnoringLocalCacheData, timeoutInterval: 4))
        }
    }

    private func finish(error: NSError?) {
        timeoutTask?.cancel()
        timeoutTask = nil
        let cont = continuation
        continuation = nil
        webView?.stopLoading()
        webView = nil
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
        if CoreBridge.isTrustSignedByLocalCA(serverTrust) {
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
