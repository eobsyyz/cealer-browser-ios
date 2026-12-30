import CealerCore
import SwiftUI
import UIKit
import WebKit

struct WebViewContainer: UIViewRepresentable {
    let tabID: UUID
    let targetURL: String
    let loadTrigger: Int
    let desktopMode: Bool
    @ObservedObject var controller: AppController

    func makeCoordinator() -> Coordinator {
        Coordinator(tabID: tabID, controller: controller)
    }

    func makeUIView(context: Context) -> WKWebView {
        let config = ProxyDataStoreManager.shared.makeConfiguration(desktopMode: desktopMode)
        config.userContentController.addScriptMessageHandler(
            context.coordinator.translateHandler,
            contentWorld: .page,
            name: PageTranslator.handlerName
        )
        config.userContentController.addUserScript(
            WKUserScript(
                source: PageTranslator.bootstrapScriptSource,
                injectionTime: .atDocumentEnd,
                forMainFrameOnly: true
            )
        )

        let webView = WKWebView(frame: .zero, configuration: config)
        webView.navigationDelegate = context.coordinator
        webView.uiDelegate = context.coordinator
        webView.allowsBackForwardNavigationGestures = true
        webView.allowsLinkPreview = true
        webView.scrollView.decelerationRate = .normal
        webView.scrollView.keyboardDismissMode = .onDrag
        // Keep customUserAgent nil so iPadOS preserves real OS/WebKit version tokens
        // alongside applicationNameForUserAgent = "Version/18.0 Safari/605.1.15".
        webView.customUserAgent = nil

        let refresh = UIRefreshControl()
        refresh.addTarget(context.coordinator, action: #selector(Coordinator.handleRefresh(_:)), for: .valueChanged)
        webView.scrollView.refreshControl = refresh

        context.coordinator.bindObservers(to: webView)
        controller.registerWebView(webView, for: tabID)

        if let url = URL(string: targetURL), !targetURL.isEmpty, targetURL != BrowserTab.homeSpecialURL {
            context.coordinator.lastLoadedTrigger = loadTrigger
            context.coordinator.lastRequestedURL = targetURL
            webView.load(URLRequest(url: url))
        }
        return webView
    }

    func updateUIView(_ webView: WKWebView, context: Context) {
        controller.registerWebView(webView, for: tabID)
        webView.configuration.defaultWebpagePreferences.preferredContentMode = desktopMode ? .desktop : .mobile
        webView.customUserAgent = nil

        let triggerChanged = context.coordinator.lastLoadedTrigger != loadTrigger
        let urlChanged = context.coordinator.lastRequestedURL != targetURL && webView.url?.absoluteString != targetURL
        if (triggerChanged || urlChanged),
           !targetURL.isEmpty,
           targetURL != BrowserTab.homeSpecialURL,
           let url = URL(string: targetURL)
        {
            context.coordinator.lastLoadedTrigger = loadTrigger
            context.coordinator.lastRequestedURL = targetURL
            webView.load(URLRequest(url: url))
        }
    }

    final class PopupWebViewController: UIViewController {
        let webView: WKWebView
        weak var parentCoordinator: Coordinator?

        init(webView: WKWebView, coordinator: Coordinator) {
            self.webView = webView
            self.parentCoordinator = coordinator
            super.init(nibName: nil, bundle: nil)
        }

        @available(*, unavailable)
        required init?(coder: NSCoder) {
            fatalError("init(coder:) has not been implemented")
        }

        override func viewDidLoad() {
            super.viewDidLoad()
            title = "登录 / 授权窗口"
            view.backgroundColor = .systemBackground
            navigationItem.rightBarButtonItem = UIBarButtonItem(
                title: "关闭",
                style: .done,
                target: self,
                action: #selector(closeTapped)
            )
            webView.translatesAutoresizingMaskIntoConstraints = false
            view.addSubview(webView)
            NSLayoutConstraint.activate([
                webView.topAnchor.constraint(equalTo: view.safeAreaLayoutGuide.topAnchor),
                webView.leadingAnchor.constraint(equalTo: view.leadingAnchor),
                webView.trailingAnchor.constraint(equalTo: view.trailingAnchor),
                webView.bottomAnchor.constraint(equalTo: view.bottomAnchor),
            ])
        }

        @objc private func closeTapped() {
            dismiss(animated: true)
        }
    }

    final class Coordinator: NSObject, WKNavigationDelegate, WKUIDelegate {
        let tabID: UUID
        weak var controller: AppController?
        let translateHandler = WeakTranslateMessageHandler()
        var lastLoadedTrigger: Int = -1
        var lastRequestedURL: String = ""
        private var observations: [NSKeyValueObservation] = []
        private var popupControllers: [ObjectIdentifier: UIViewController] = [:]

        init(tabID: UUID, controller: AppController) {
            self.tabID = tabID
            self.controller = controller
        }

        func bindObservers(to webView: WKWebView) {
            observations.removeAll()
            observations.append(webView.observe(\.estimatedProgress, options: [.new]) { [weak self] wv, _ in
                guard let self else { return }
                let progress = wv.estimatedProgress
                Task { @MainActor in
                    self.controller?.updateTabState(id: self.tabID, progress: progress)
                }
            })
            observations.append(webView.observe(\.title, options: [.new]) { [weak self] wv, _ in
                guard let self else { return }
                let title = wv.title ?? ""
                Task { @MainActor in
                    self.controller?.updateTabState(id: self.tabID, title: title)
                }
            })
            observations.append(webView.observe(\.url, options: [.new]) { [weak self] wv, _ in
                guard let self else { return }
                let url = wv.url?.absoluteString ?? ""
                // Never let loadHTMLString's about:blank overwrite the tab URL / address bar.
                guard !url.isEmpty, url != "about:blank" else { return }
                Task { @MainActor in
                    self.controller?.updateTabState(id: self.tabID, urlString: url)
                }
            })
            observations.append(webView.observe(\.canGoBack, options: [.new]) { [weak self] wv, _ in
                guard let self else { return }
                let value = wv.canGoBack
                Task { @MainActor in
                    self.controller?.updateTabState(id: self.tabID, canGoBack: value)
                }
            })
            observations.append(webView.observe(\.canGoForward, options: [.new]) { [weak self] wv, _ in
                guard let self else { return }
                let value = wv.canGoForward
                Task { @MainActor in
                    self.controller?.updateTabState(id: self.tabID, canGoForward: value)
                }
            })
            observations.append(webView.observe(\.isLoading, options: [.new]) { [weak self] wv, _ in
                guard let self else { return }
                let value = wv.isLoading
                if !value {
                    wv.scrollView.refreshControl?.endRefreshing()
                }
                Task { @MainActor in
                    self.controller?.updateTabState(id: self.tabID, isLoading: value)
                }
            })
        }

        @objc func handleRefresh(_ sender: UIRefreshControl) {
            if let webView = sender.superview?.superview as? WKWebView {
                if webView.url?.absoluteString == "about:blank",
                   !lastRequestedURL.isEmpty,
                   let retryURL = URL(string: lastRequestedURL)
                {
                    webView.load(URLRequest(url: retryURL))
                } else {
                    webView.reload()
                }
            } else {
                sender.endRefreshing()
            }
        }

        // MARK: - Redirect & Scheme Guard

        func webView(
            _ webView: WKWebView,
            decidePolicyFor navigationAction: WKNavigationAction,
            decisionHandler: @escaping (WKNavigationActionPolicy) -> Void
        ) {
            guard let url = navigationAction.request.url else {
                decisionHandler(.allow)
                return
            }
            let scheme = (url.scheme ?? "").lowercased()
            let allowedSchemes: Set<String> = ["http", "https", "about", "data", "blob", ""]
            guard allowedSchemes.contains(scheme) else {
                // Cancel non-web app-launch schemes (e.g. googlegemini://, googleapp://, intent://, twitter://)
                // so redirects stay inside Cealer Browser instead of invoking external apps.
                Task { @MainActor in
                    self.controller?.recordNavigationHint("Blocked app scheme: \(url.absoluteString)")
                }
                decisionHandler(.cancel)
                return
            }

            if let host = url.host?.lowercased(),
               host.contains("google."),
               url.path == "/url",
               let comps = URLComponents(url: url, resolvingAgainstBaseURL: false),
               let target = comps.queryItems?.first(where: { $0.name == "q" || $0.name == "url" })?.value
            {
                let targetHost = URL(string: target)?.host ?? target
                Task { @MainActor in
                    self.controller?.recordNavigationHint("Google redirect: \(host) -> \(targetHost)")
                }
            }

            // Pure public-API Universal Links suppression:
            // On iPadOS, Universal Links only trigger on `.linkActivated` when returning `.allow`.
            // Programmatic `webView.load(req)` never triggers Universal Links and delivers `.other`
            // so it never loops. Keep OAuth targetFrame==nil popups and subframes untouched.
            let method = (navigationAction.request.httpMethod ?? "GET").uppercased()
            if navigationAction.navigationType == .linkActivated,
               method == "GET",
               (scheme == "http" || scheme == "https")
            {
                if navigationAction.targetFrame == nil {
                    if isOAuthOrLoginPopupURL(url) {
                        decisionHandler(.allow)
                        return
                    }
                    decisionHandler(.cancel)
                    let req = navigationAction.request
                    lastRequestedURL = url.absoluteString
                    DispatchQueue.main.async {
                        webView.load(req)
                    }
                    return
                }
                if navigationAction.targetFrame?.isMainFrame == true {
                    decisionHandler(.cancel)
                    let req = navigationAction.request
                    lastRequestedURL = url.absoluteString
                    DispatchQueue.main.async {
                        webView.load(req)
                    }
                    return
                }
            }

            decisionHandler(.allow)
        }

        // MARK: - Strict Local-CA Trust Fallback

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

            // Accept certificates anchored to this app's Root CA (SecTrustSetAnchorCertificatesOnly = false).
            let host = challenge.protectionSpace.host
            let ok = CoreBridge.isTrustSignedByLocalCA(serverTrust)
            Task { @MainActor in
                self.controller?.recordChallengeAudit(host: host, localCAOK: ok, isPopup: self.popupControllers[ObjectIdentifier(webView)] != nil)
            }
            if ok {
                completionHandler(.useCredential, URLCredential(trust: serverTrust))
            } else {
                completionHandler(.performDefaultHandling, nil)
            }
        }

        // MARK: - Real OAuth / Login Popups (reuses passed-in configuration directly)

        private func isOAuthOrLoginPopupURL(_ url: URL?) -> Bool {
            guard let url else { return true }
            let host = (url.host ?? "").lowercased()
            let path = url.path.lowercased()
            if host == "accounts.google.com" || host == "accounts.youtube.com" || (host.hasSuffix(".google.com") && path.contains("login")) {
                return true
            }
            if host == "github.com" && (path.hasPrefix("/login") || path.hasPrefix("/sessions")) {
                return true
            }
            if host == "x.com" || host == "twitter.com" || host == "api.x.com" {
                return path.contains("oauth") || path.contains("login") || path.contains("flow")
            }
            return path.contains("oauth") || path.contains("authorize") || path.contains("signin")
        }

        func webView(
            _ webView: WKWebView,
            createWebViewWith configuration: WKWebViewConfiguration,
            for navigationAction: WKNavigationAction,
            windowFeatures: WKWindowFeatures
        ) -> WKWebView? {
            if navigationAction.targetFrame == nil,
               let reqURL = navigationAction.request.url,
               !isOAuthOrLoginPopupURL(reqURL)
            {
                let curHost = (webView.url?.host ?? "").lowercased()
                let nextHost = (reqURL.host ?? "").lowercased()
                if navigationAction.navigationType != .linkActivated,
                   !curHost.isEmpty,
                   !nextHost.isEmpty,
                   curHost != nextHost,
                   !nextHost.hasSuffix("." + curHost)
                {
                    // Ignore script-triggered popunder ads (e.g. when tapping video play on XV).
                    return nil
                }
                // Normal target=_blank links (e.g. Google Search results) load directly
                // inside the same proxy-bound WKWebView to preserve seamless navigation.
                lastRequestedURL = reqURL.absoluteString
                webView.load(navigationAction.request)
                return nil
            }

            // Directly reuse the system-passed configuration so window.opener,
            // cookies, and ProxyDataStoreManager's store stay intact for OAuth popups.
            let popupWebView = WKWebView(frame: webView.bounds, configuration: configuration)
            popupWebView.navigationDelegate = self
            popupWebView.uiDelegate = self
            popupWebView.allowsBackForwardNavigationGestures = true
            popupWebView.customUserAgent = nil

            let popupVC = PopupWebViewController(webView: popupWebView, coordinator: self)
            let nav = UINavigationController(rootViewController: popupVC)
            nav.modalPresentationStyle = .pageSheet

            popupControllers[ObjectIdentifier(popupWebView)] = nav
            if let presenter = topViewController(from: webView) {
                presenter.present(nav, animated: true)
            }
            return popupWebView
        }

        func webViewDidClose(_ webView: WKWebView) {
            let key = ObjectIdentifier(webView)
            if let nav = popupControllers.removeValue(forKey: key) {
                nav.dismiss(animated: true)
            }
        }

        // MARK: - JavaScript Dialogs (alert / confirm / prompt)

        func webView(
            _ webView: WKWebView,
            runJavaScriptAlertPanelWithMessage message: String,
            initiatedByFrame frame: WKFrameInfo,
            completionHandler: @escaping () -> Void
        ) {
            let alert = UIAlertController(title: frame.request.url?.host ?? "提示", message: message, preferredStyle: .alert)
            alert.addAction(UIAlertAction(title: "确定", style: .default) { _ in completionHandler() })
            if let presenter = topViewController(from: webView) {
                presenter.present(alert, animated: true)
            } else {
                completionHandler()
            }
        }

        func webView(
            _ webView: WKWebView,
            runJavaScriptConfirmPanelWithMessage message: String,
            initiatedByFrame frame: WKFrameInfo,
            completionHandler: @escaping (Bool) -> Void
        ) {
            let alert = UIAlertController(title: frame.request.url?.host ?? "请确认", message: message, preferredStyle: .alert)
            alert.addAction(UIAlertAction(title: "取消", style: .cancel) { _ in completionHandler(false) })
            alert.addAction(UIAlertAction(title: "确定", style: .default) { _ in completionHandler(true) })
            if let presenter = topViewController(from: webView) {
                presenter.present(alert, animated: true)
            } else {
                completionHandler(false)
            }
        }

        func webView(
            _ webView: WKWebView,
            runJavaScriptTextInputPanelWithPrompt prompt: String,
            defaultText: String?,
            initiatedByFrame frame: WKFrameInfo,
            completionHandler: @escaping (String?) -> Void
        ) {
            let alert = UIAlertController(title: frame.request.url?.host ?? "输入", message: prompt, preferredStyle: .alert)
            alert.addTextField { tf in tf.text = defaultText }
            alert.addAction(UIAlertAction(title: "取消", style: .cancel) { _ in completionHandler(nil) })
            alert.addAction(UIAlertAction(title: "确定", style: .default) { _ in
                completionHandler(alert.textFields?.first?.text)
            })
            if let presenter = topViewController(from: webView) {
                presenter.present(alert, animated: true)
            } else {
                completionHandler(nil)
            }
        }

        private func topViewController(from view: UIView) -> UIViewController? {
            var root: UIViewController? = view.window?.rootViewController
            if root == nil {
                root = UIApplication.shared.connectedScenes
                    .compactMap { $0 as? UIWindowScene }
                    .flatMap { $0.windows }
                    .first(where: { $0.isKeyWindow })?.rootViewController
            }
            while let presented = root?.presentedViewController {
                root = presented
            }
            return root
        }

        func webView(_ webView: WKWebView, didFinish navigation: WKNavigation!) {
            webView.scrollView.refreshControl?.endRefreshing()
            guard let url = webView.url?.absoluteString,
                  url.hasPrefix("http://") || url.hasPrefix("https://")
            else { return }
            let title = webView.title ?? ""
            if popupControllers[ObjectIdentifier(webView)] == nil {
                Task { @MainActor in
                    self.controller?.recordVisit(url: url, title: title)
                    self.controller?.updateTabState(id: self.tabID, isTranslated: false)
                    if self.controller?.settings.autoTranslateEnabled == true {
                        self.controller?.triggerTranslation(forTabID: self.tabID, isAuto: true, in: webView)
                    }
                }
            }
        }

        func webView(
            _ webView: WKWebView,
            didFailProvisionalNavigation navigation: WKNavigation!,
            withError error: Error
        ) {
            let nsErr = error as NSError
            if nsErr.code == NSURLErrorCancelled { return }
            // WKWebView reports PolicyDelegate interruption as WebKitErrorDomain 102 when we cancel custom schemes.
            if nsErr.domain == "WebKitErrorDomain" && nsErr.code == 102 { return }
            webView.scrollView.refreshControl?.endRefreshing()

            let failingURL = ((nsErr.userInfo[NSURLErrorFailingURLStringErrorKey] as? String) ?? "")
                .trimmingCharacters(in: .whitespacesAndNewlines)
            let displayURL = failingURL.isEmpty ? lastRequestedURL : failingURL
            let isPopup = popupControllers[ObjectIdentifier(webView)] != nil
            let delegateBound = (webView.navigationDelegate === self)
            Task { @MainActor in
                self.controller?.recordWKWebViewError(
                    url: displayURL,
                    domain: nsErr.domain,
                    code: nsErr.code,
                    message: error.localizedDescription,
                    isPopup: isPopup,
                    popupDelegateBound: delegateBound
                )
            }
            let caTrust = CoreBridge.checkSystemCATrust()
            let caWarningHTML = caTrust.needsSystemSetup
                ? "<p class=\"warn\">⚠️ 当前 Root CA 状态：<b>\(escapeHTML(caTrust.displayName))</b>。请前往「设置 → 证书」安装描述文件并在系统「证书信任设置」中开启完全信任。</p>"
                : "<p class=\"ok\">Root CA 状态：<b>\(escapeHTML(caTrust.displayName))</b></p>"

            let rawLogs = CoreBridge.getLogs(maxLines: 30)
            let recentLines = rawLogs
                .split(separator: "\n", omittingEmptySubsequences: true)
                .suffix(12)
                .joined(separator: "\n")
            let logsHTML = recentLines.isEmpty
                ? ""
                : "<h3>最近代理日志（可截图排查）</h3><pre class=\"logs\">\(escapeHTML(recentLines))</pre>"

            let retryHint = displayURL.isEmpty ? "" : "<p><a class=\"btn\" href=\"\(escapeHTML(displayURL))\">点击重试打开</a></p>"

            let html = """
            <!doctype html>
            <html><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
            <style>
            body{font-family:-apple-system,sans-serif;padding:28px 18px;color:#222;background:#f7f8fa;}
            .card{max-width:640px;margin:20px auto;background:#fff;border-radius:16px;padding:24px;box-shadow:0 4px 18px rgba(0,0,0,.06);}
            h2{margin:0 0 10px;font-size:20px;}
            h3{margin:16px 0 6px;font-size:14px;color:#333;}
            p{line-height:1.6;color:#555;font-size:14px;word-break:break-word;}
            .code{font-family:ui-monospace,monospace;font-size:12px;background:#f1f3f5;padding:10px;border-radius:8px;color:#222;white-space:pre-wrap;word-break:break-all;}
            .logs{font-family:ui-monospace,monospace;font-size:11px;background:#1e2229;color:#d7dde8;padding:10px;border-radius:8px;overflow-x:auto;white-space:pre-wrap;word-break:break-all;margin:0;}
            .warn{background:#fff3cd;color:#7a4f01;padding:10px 12px;border-radius:8px;font-size:13px;}
            .ok{color:#1b7f46;font-size:13px;}
            .btn{display:inline-block;padding:8px 16px;border-radius:8px;background:#0a84ff;color:#fff;text-decoration:none;font-weight:600;font-size:14px;}
            </style></head><body><div class="card">
            <h2>无法打开该网页</h2>
            <p class="code">\(escapeHTML((displayURL.isEmpty ? "" : displayURL + "\n") + error.localizedDescription))\n(\(escapeHTML(nsErr.domain)) \(nsErr.code))</p>
            \(retryHint)
            \(caWarningHTML)
            <p>排查建议：<br>1. <b>运行一键诊断</b>：前往「设置 → 诊断 → 运行一键诊断」查看 <code>datastore_audit</code>、<code>proxy_ingress_stats</code>（<code>raw_connect_ring</code>）和 <code>wkwebview_live_probe</code>。<br>2. <b>确认 Root CA 完全信任</b>：前往「设置 → 证书」检查。</p>
            \(logsHTML)
            </div></body></html>
            """
            webView.loadHTMLString(html, baseURL: nil)
        }

        func webView(
            _ webView: WKWebView,
            didFail navigation: WKNavigation!,
            withError error: Error
        ) {
            let nsErr = error as NSError
            if nsErr.code == NSURLErrorCancelled { return }
            webView.scrollView.refreshControl?.endRefreshing()
            let failingURL = ((nsErr.userInfo[NSURLErrorFailingURLStringErrorKey] as? String) ?? "")
                .trimmingCharacters(in: .whitespacesAndNewlines)
            let displayURL = failingURL.isEmpty ? (webView.url?.absoluteString ?? lastRequestedURL) : failingURL
            let isPopup = popupControllers[ObjectIdentifier(webView)] != nil
            let delegateBound = (webView.navigationDelegate === self)
            Task { @MainActor in
                self.controller?.recordWKWebViewError(
                    url: displayURL,
                    domain: nsErr.domain,
                    code: nsErr.code,
                    message: error.localizedDescription,
                    isPopup: isPopup,
                    popupDelegateBound: delegateBound
                )
            }
        }

        private func escapeHTML(_ text: String) -> String {
            text.replacingOccurrences(of: "&", with: "&amp;")
                .replacingOccurrences(of: "<", with: "&lt;")
                .replacingOccurrences(of: ">", with: "&gt;")
                .replacingOccurrences(of: "\"", with: "&quot;")
        }
    }
}
