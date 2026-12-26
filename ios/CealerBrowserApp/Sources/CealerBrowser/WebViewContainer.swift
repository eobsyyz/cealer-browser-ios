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

    private static let desktopUA = "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/18.2 Safari/605.1.15"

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
        config.defaultWebpagePreferences.preferredContentMode = desktopMode ? .desktop : .mobile

        let webView = WKWebView(frame: .zero, configuration: config)
        webView.navigationDelegate = context.coordinator
        webView.uiDelegate = context.coordinator
        webView.allowsBackForwardNavigationGestures = true
        if desktopMode {
            webView.customUserAgent = Self.desktopUA
        }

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
        webView.customUserAgent = desktopMode ? Self.desktopUA : nil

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

    final class Coordinator: NSObject, WKNavigationDelegate, WKUIDelegate {
        let tabID: UUID
        weak var controller: AppController?
        var lastLoadedTrigger: Int = -1
        var lastRequestedURL: String = ""
        private var observations: [NSKeyValueObservation] = []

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

        // MARK: - Open target="_blank" in a new tab

        func webView(
            _ webView: WKWebView,
            createWebViewWith configuration: WKWebViewConfiguration,
            for navigationAction: WKNavigationAction,
            windowFeatures: WKWindowFeatures
        ) -> WKWebView? {
            if navigationAction.targetFrame == nil, let url = navigationAction.request.url?.absoluteString {
                Task { @MainActor in
                    self.controller?.addTab(urlString: url)
                }
            }
            return nil
        }

        func webView(_ webView: WKWebView, didFinish navigation: WKNavigation!) {
            webView.scrollView.refreshControl?.endRefreshing()
            guard let url = webView.url?.absoluteString,
                  url.hasPrefix("http://") || url.hasPrefix("https://")
            else { return }
            let title = webView.title ?? ""
            Task { @MainActor in
                self.controller?.recordVisit(url: url, title: title)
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
            <p>排查建议：<br>1. <b>刷新重试</b>：代理现已内置多 IP 自动故障转移，切换线路后会自动记住最快可用 IP。<br>2. <b>安装并信任 Root CA 描述文件</b>：前往「设置 → 证书」下载描述文件并在「设置 → 通用 → 关于本机 → 证书信任设置」中开启完全信任（否则 GitHub/X 的 JS、图片、API 与 WebSocket 子资源可能加载失败）。<br>3. <b>诊断测试</b>：前往「设置 → 诊断」点击快捷测试 <code>github.com</code> / <code>x.com</code> / <code>github.githubassets.com</code> 查看具体报错。<br>4. 若访问 Pixiv 主站 (pixiv.net)，由于源站拒绝空/伪造 SNI，上游 Cealing-Host 已移除主站规则（仅保留图床 pximg.net）。</p>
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
