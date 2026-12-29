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
        if controller.proxyPort > 0 {
            controller.configureSharedWebDataStoreProxy(port: controller.proxyPort)
        }
        let config = WKWebViewConfiguration()
        config.websiteDataStore = WKWebsiteDataStore.default()
        config.allowsInlineMediaPlayback = true
        config.mediaTypesRequiringUserActionForPlayback = []
        config.preferences.javaScriptCanOpenWindowsAutomatically = true
        config.defaultWebpagePreferences.preferredContentMode = desktopMode ? .desktop : .mobile

        let webView = WKWebView(frame: .zero, configuration: config)
        webView.navigationDelegate = context.coordinator
        webView.uiDelegate = context.coordinator
        webView.allowsBackForwardNavigationGestures = true
        // Do NOT hardcode an outdated Safari UA string (e.g. Version/18.2):
        // iPadOS sends an authentic desktop Safari UA when preferredContentMode = .desktop,
        // avoiding Google "browser may not be secure" and X bot-check mismatches.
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
                guard !url.isEmpty else { return }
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
                webView.reload()
            } else {
                sender.endRefreshing()
            }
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

            // Accept ONLY certificates validly signed by this app's own locally generated Root CA.
            // Passthrough sites with untrusted/expired/forged certs stay rejected by default handling.
            if CoreBridge.isTrustSignedByLocalCA(serverTrust) {
                completionHandler(.useCredential, URLCredential(trust: serverTrust))
            } else {
                completionHandler(.performDefaultHandling, nil)
            }
        }

        // MARK: - Real OAuth / Login Popups (preserves window.opener & postMessage)

        func webView(
            _ webView: WKWebView,
            createWebViewWith configuration: WKWebViewConfiguration,
            for navigationAction: WKNavigationAction,
            windowFeatures: WKWindowFeatures
        ) -> WKWebView? {
            // Preserve true popup window lifecycle for OAuth / Google / X / GitHub sign-in & CAPTCHA.
            configuration.websiteDataStore = WKWebsiteDataStore.default()
            configuration.preferences.javaScriptCanOpenWindowsAutomatically = true
            let popupWebView = WKWebView(frame: .zero, configuration: configuration)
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
            webView.scrollView.refreshControl?.endRefreshing()
            let failedURL = (nsErr.userInfo[NSURLErrorFailingURLStringErrorKey] as? String) ?? ""
            let html = """
            <!doctype html>
            <html><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
            <style>
            body{font-family:-apple-system,sans-serif;padding:40px 24px;color:#222;background:#f7f8fa;text-align:center;}
            .card{max-width:540px;margin:40px auto;background:#fff;border-radius:16px;padding:28px;box-shadow:0 4px 18px rgba(0,0,0,.06);text-align:left;}
            h2{margin:0 0 10px;font-size:20px;}
            p{line-height:1.65;color:#555;font-size:14px;word-break:break-word;}
            .code{font-family:ui-monospace,monospace;font-size:12px;background:#f1f3f5;padding:10px;border-radius:8px;color:#444;}
            </style></head><body><div class="card">
            <h2>无法打开该网页</h2>
            <p class="code">\(escapeHTML(failedURL.isEmpty ? error.localizedDescription : failedURL + "\n" + error.localizedDescription))<br>(\(nsErr.domain) \(nsErr.code))</p>
            <p>排查建议：<br>1. <b>刷新重试</b>：代理现已内置多 IP 自动故障转移，切换线路后会自动记住最快可用 IP。<br>2. <b>安装并信任 Root CA 描述文件</b>：前往「设置 → 证书」下载描述文件并在「设置 → 通用 → 关于本机 → 证书信任设置」中开启完全信任（否则 GitHub/X/Google 登录的 JS、API 与 WebSocket 子资源可能加载失败）。<br>3. <b>诊断测试</b>：前往「设置 → 诊断」点击快捷测试 <code>github.com</code> / <code>x.com</code> / <code>gemini.google.com</code> / <code>accounts.google.com</code> 查看具体报错。<br>4. 若访问 Pixiv 主站 (pixiv.net)，由于源站拒绝空/伪造 SNI，上游 Cealing-Host 已移除主站规则（仅保留图床 pximg.net）。</p>
            </div></body></html>
            """
            webView.loadHTMLString(html, baseURL: nil)
        }

        private func escapeHTML(_ text: String) -> String {
            text.replacingOccurrences(of: "&", with: "&amp;")
                .replacingOccurrences(of: "<", with: "&lt;")
                .replacingOccurrences(of: ">", with: "&gt;")
        }
    }
}
