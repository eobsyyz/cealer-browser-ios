import CealerCore
import SwiftUI
import UIKit

struct SettingsSheet: View {
    @ObservedObject var controller: AppController
    @Environment(\.dismiss) private var dismiss
    @State private var selectedTab: AppController.SettingsTab

    @State private var urlsText: String = ""
    @State private var customJSONText: String = ""
    @State private var excludesText: String = ""
    @State private var customSaveMessage: String?
    @State private var customSaveIsError: Bool = false
    @State private var testHostInput: String = "github.com"
    @State private var showClearHistoryConfirm: Bool = false

    private let quickTestHosts = [
        "github.com",
        "github.githubassets.com",
        "www.xvideos.com",
        "cdn77-vid.xvideos-cdn.com",
        "translate.googleapis.com",
        "x.com",
        "pbs.twimg.com",
        "t.co",
        "gemini.google.com",
        "accounts.google.com",
        "oauth2.googleapis.com",
        "mail.google.com",
        "i.pximg.net",
    ]

    init(controller: AppController, initialTab: AppController.SettingsTab) {
        self.controller = controller
        _selectedTab = State(initialValue: initialTab)
    }

    var body: some View {
        NavigationStack {
            VStack(spacing: 0) {
                Picker("", selection: $selectedTab) {
                    ForEach(AppController.SettingsTab.allCases) { tab in
                        Text(tab.rawValue).tag(tab)
                    }
                }
                .pickerStyle(.segmented)
                .padding(.horizontal, 12)
                .padding(.vertical, 10)

                Divider()

                Form {
                    switch selectedTab {
                    case .rules:
                        rulesSyncSection
                    case .custom:
                        customRulesSection
                    case .privacy:
                        privacySection
                    case .cert:
                        certSection
                    case .browser:
                        browserSection
                    case .diag:
                        diagnosticsSection
                    }
                }
            }
            .navigationTitle("设置与诊断")
            .navigationBarTitleDisplayMode(.inline)
            .toolbar {
                ToolbarItem(placement: .topBarTrailing) {
                    Button("完成") {
                        dismiss()
                    }
                }
            }
            .onAppear {
                urlsText = controller.settings.ruleUpdateURLs.joined(separator: "\n")
                customJSONText = controller.settings.customRulesJSON
                excludesText = controller.settings.excludeDomains.joined(separator: "\n")
                controller.refreshCATrust()
                controller.refreshLogs()
            }
            .confirmationDialog("确定要清空全部浏览记录吗？", isPresented: $showClearHistoryConfirm, titleVisibility: .visible) {
                Button("清空全部", role: .destructive) {
                    controller.clearHistory()
                }
                Button("取消", role: .cancel) {}
            }
        }
        .presentationDetents([.large])
    }

    // MARK: - 1. GitHub Rules Auto-Sync

    @ViewBuilder
    private var rulesSyncSection: some View {
        Section("自动拉取 GitHub 最新 Cealing-Host") {
            Toggle("启动时自动拉取并热更新", isOn: Binding(
                get: { controller.settings.autoSyncOnLaunch },
                set: {
                    controller.settings.autoSyncOnLaunch = $0
                    controller.settings.save()
                }
            ))

            Stepper(
                "自动更新间隔：每 \(controller.settings.autoSyncIntervalHours) 小时",
                value: Binding(
                    get: { controller.settings.autoSyncIntervalHours },
                    set: {
                        controller.settings.autoSyncIntervalHours = $0
                        controller.settings.save()
                    }
                ),
                in: 1...168
            )

            Button {
                saveURLs()
                Task {
                    await controller.syncRulesFromGitHub(manual: true)
                }
            } label: {
                HStack {
                    if controller.isSyncingRules {
                        ProgressView().controlSize(.small)
                    } else {
                        Image(systemName: "arrow.triangle.2.circlepath")
                    }
                    Text(controller.isSyncingRules ? "正在从 GitHub / 镜像源拉取..." : "立即从 GitHub 拉取并热更新")
                }
            }
            .disabled(controller.isSyncingRules)

            Button(role: .destructive) {
                controller.resetUpstreamRules()
            } label: {
                Label("清除缓存并恢复内置规则", systemImage: "arrow.uturn.backward")
            }
        }

        Section("当前规则状态") {
            LabeledContent("生效层级", value: controller.catalog.activeLayers.joined(separator: " → "))
            LabeledContent("Hosts 数量", value: "\(controller.catalog.hostsCount)")
            LabeledContent("SNI 改写规则", value: "\(controller.catalog.alterCount)")
            LabeledContent("已缓存上游文件", value: controller.catalog.cacheExists ? "是（\(controller.catalog.cacheSizeBytes) 字节）" : "否（使用内置）")
            if !controller.catalog.cacheSHA256Short.isEmpty {
                LabeledContent("缓存 SHA-256", value: controller.catalog.cacheSHA256Short)
            }
            if controller.settings.lastSyncTimestamp > 0 {
                let date = Date(timeIntervalSince1970: controller.settings.lastSyncTimestamp)
                LabeledContent("上次同步时间", value: date.formatted(date: .abbreviated, time: .shortened))
            }
            if !controller.settings.lastSyncMessage.isEmpty {
                Text(controller.settings.lastSyncMessage)
                    .font(.caption)
                    .foregroundStyle(.secondary)
            }
        }

        Section {
            TextEditor(text: $urlsText)
                .font(.caption.monospaced())
                .frame(minHeight: 110)
                .textInputAutocapitalization(.never)
                .autocorrectionDisabled()
            HStack {
                Button("保存更新源") {
                    saveURLs()
                    controller.lastSyncAlert = "已保存更新源列表"
                }
                Spacer()
                Button("恢复默认源") {
                    urlsText = BrowserSettings.defaultRuleURLs.joined(separator: "\n")
                    saveURLs()
                }
                .foregroundStyle(.secondary)
            }
        } header: {
            Text("规则更新源（按顺序自动故障转移，直连不走系统代理）")
        } footer: {
            Text("内置 GitHub / X / githubassets / twimg / Fastly 多 IP 自动故障转移并记住最快可用线路。")
        }
    }

    // MARK: - 2. Custom Rules Overlay & Exclusions

    @ViewBuilder
    private var customRulesSection: some View {
        Section {
            TextEditor(text: $customJSONText)
                .font(.caption.monospaced())
                .frame(minHeight: 160)
                .textInputAutocapitalization(.never)
                .autocorrectionDisabled()
            Text("支持直接粘贴 Cealing-Host 数组格式，例如：\n[[[\"*example.com\"],\"\",\"1.2.3.4\"]]\n也支持 Overlay JSON 对象（hosts / alter_hostname / cert_verify / exclude）。")
                .font(.caption2)
                .foregroundStyle(.secondary)
        } header: {
            Text("自定义规则覆盖（优先级高于内置和 GitHub 上游）")
        }

        Section {
            TextEditor(text: $excludesText)
                .font(.caption.monospaced())
                .frame(minHeight: 90)
                .textInputAutocapitalization(.never)
                .autocorrectionDisabled()
        } header: {
            Text("排除域名（每行一个，命中后直连不改写）")
        }

        Section {
            Button {
                applyCustomRules()
            } label: {
                Label("校验并立即热重载生效", systemImage: "checkmark.circle")
            }

            if let msg = customSaveMessage {
                Text(msg)
                    .font(.caption)
                    .foregroundStyle(customSaveIsError ? .red : .green)
            }
        }
    }

    // MARK: - 3. Privacy & Biometric App Lock

    @ViewBuilder
    private var privacySection: some View {
        Section("浏览记录") {
            Toggle("自动记录浏览历史", isOn: Binding(
                get: { controller.settings.recordHistory },
                set: {
                    controller.settings.recordHistory = $0
                    controller.settings.save()
                }
            ))

            Button {
                dismiss()
                DispatchQueue.main.asyncAfter(deadline: .now() + 0.25) {
                    controller.isShowingHistory = true
                }
            } label: {
                HStack {
                    Label("查看浏览记录", systemImage: "clock.arrow.circlepath")
                    Spacer()
                    Text("\(controller.historyItems.count) 条")
                        .font(.caption)
                        .foregroundStyle(.secondary)
                }
            }

            Button(role: .destructive) {
                showClearHistoryConfirm = true
            } label: {
                Label("清空全部浏览记录", systemImage: "trash")
            }
            .disabled(controller.historyItems.isEmpty)
        }

        Section {
            Toggle("启用后台自动锁屏（指纹/面容/密码）", isOn: Binding(
                get: { controller.settings.appLockEnabled },
                set: { newValue in
                    controller.settings.appLockEnabled = newValue
                    controller.settings.save()
                    if !newValue {
                        controller.isAppLocked = false
                    }
                }
            ))

            LabeledContent("当前可用验证", value: BiometricHelper.availableTypeName())

            if controller.settings.appLockEnabled {
                Picker("切后台后自动锁定延迟", selection: Binding(
                    get: { controller.settings.lockTimeoutSeconds },
                    set: {
                        controller.settings.lockTimeoutSeconds = $0
                        controller.settings.save()
                    }
                )) {
                    Text("立即锁定").tag(0)
                    Text("30 秒后").tag(30)
                    Text("1 分钟后").tag(60)
                    Text("5 分钟后").tag(300)
                }

                Button {
                    dismiss()
                    DispatchQueue.main.asyncAfter(deadline: .now() + 0.2) {
                        controller.lockNow()
                    }
                } label: {
                    Label("立即测试锁定", systemImage: BiometricHelper.iconName())
                }
            }
        } header: {
            Text("指纹 / 面容锁屏")
        } footer: {
            Text("开启后，App 切到后台或冷启动时自动锁定，需使用 iPad mini 8 顶部电源键 Touch ID 指纹（或系统锁屏密码）解锁。")
        }

        Section("多任务隐私保护") {
            Toggle("切到后台多任务卡片时自动模糊网页", isOn: Binding(
                get: { controller.settings.hideContentInSwitcher },
                set: {
                    controller.settings.hideContentInSwitcher = $0
                    controller.settings.save()
                }
            ))
        }
    }

    // MARK: - 4. CA Root Certificate

    @ViewBuilder
    private var certSection: some View {
        Section("根证书状态（系统 SSL 链实测）") {
            LabeledContent("状态", value: controller.caTrustStatus.displayName)
            if let audit = controller.caTrustAudit {
                if !audit.rootSHA256.isEmpty {
                    VStack(alignment: .leading, spacing: 2) {
                        Text("当前沙盒 Root CA SHA-256（与系统描述文件核对）")
                            .font(.caption2)
                            .foregroundStyle(.secondary)
                        Text(audit.rootSHA256)
                            .font(.system(size: 10, design: .monospaced))
                            .textSelection(.enabled)
                    }
                }
                if !audit.trusted && !audit.errorDescription.isEmpty {
                    Text("系统 trustd 报错：\(audit.errorDescription)")
                        .font(.caption2)
                        .foregroundStyle(.red)
                        .textSelection(.enabled)
                }
            }
            Button {
                controller.installCAProfileViaSafari()
            } label: {
                Label("在 Safari 中下载并安装 .mobileconfig 描述文件", systemImage: "arrow.down.doc")
            }
            Button {
                controller.refreshCATrust()
            } label: {
                Label("重新检测系统信任状态", systemImage: "arrow.clockwise")
            }
        }

        Section("安装步骤（iPadOS 17–27）") {
            Text("1. 点击上方按钮，Safari 会提示「此网站正尝试下载配置描述文件」，点击「允许」。")
                .font(.caption)
            Text("2. 打开 iPadOS「设置」→「已下载描述文件」（或「通用」→「VPN 与设备管理」），选择「Cealer Browser Root CA」并点击「安装」。")
                .font(.caption)
            Text("3. 关键一步：前往「设置」→「通用」→「关于本机」→「证书信任设置」，打开「Cealer Browser Root CA」完全信任开关。")
                .font(.caption)
                .fontWeight(.semibold)
            Text("说明：GitHub / Google 启用了 HSTS，WebKit 强制要求系统级 SSL 信任（必须重装与上方 SHA-256 一致的最新描述文件并打开完全信任开关）。该证书仅保存在本机沙盒，私钥不会离开设备。")
                .font(.caption2)
                .foregroundStyle(.secondary)
        }
    }

    // MARK: - 5. Browser Settings

    @ViewBuilder
    private var browserSection: some View {
        Section {
            Toggle("外语网页自动翻译（免 Key · GFE 直连）", isOn: Binding(
                get: { controller.settings.autoTranslateEnabled },
                set: {
                    controller.settings.autoTranslateEnabled = $0
                    controller.settings.save()
                }
            ))

            Picker("翻译目标语言", selection: Binding(
                get: { controller.settings.translateTargetLang },
                set: {
                    controller.settings.translateTargetLang = $0
                    controller.settings.save()
                }
            )) {
                ForEach(PageTranslator.supportedTargetLanguages, id: \.code) { item in
                    Text(item.label).tag(item.code)
                }
            }
        } header: {
            Text("自动网页翻译")
        } footer: {
            Text("开启后访问外语网页时会自动检测语言并无损翻译可见文案（自动跳过代码块），也可随时点击地址栏「译」图标一键切换译文/原文。")
        }

        Section("浏览偏好") {
            Toggle("默认使用桌面版网页（推荐 iPad mini 8）", isOn: Binding(
                get: { controller.settings.desktopMode },
                set: {
                    controller.settings.desktopMode = $0
                    controller.settings.save()
                }
            ))

            Picker("地址栏搜索引擎", selection: Binding(
                get: { controller.settings.searchEngine },
                set: {
                    controller.settings.searchEngine = $0
                    controller.settings.save()
                }
            )) {
                ForEach(SearchEngine.allCases) { engine in
                    Text(engine.displayName).tag(engine)
                }
            }

            Toggle("启用 IPv6 优选", isOn: Binding(
                get: { controller.settings.enableIPv6 },
                set: {
                    controller.settings.enableIPv6 = $0
                    controller.settings.save()
                }
            ))

            Button("重启本地代理以应用网络设置") {
                controller.restartProxy()
            }
        }

        Section("数据管理") {
            Button(role: .destructive) {
                controller.clearWebsiteData()
            } label: {
                Label("清除所有网站缓存与 Cookie", systemImage: "trash")
            }
        }
    }

    // MARK: - 6. Diagnostics & Logs

    @ViewBuilder
    private var diagnosticsSection: some View {
        Section("一键诊断 v1.7.0（5 秒定位）") {
            Text("自动探测系统 SecPolicyCreateSSL 真实信任审计、InspectConn TLS 字节探针（区分 ClientHello 未发出 vs 收到证书后拒签）、隔离 DataStore 审计、WKWebView 连续探针（diag.cealer.local、github.com、gemini.google.com）与 GitHub/GFE 矩阵。")
                .font(.caption2)
                .foregroundStyle(.secondary)

            HStack {
                Button {
                    Task {
                        await controller.runFullDiagnostics()
                    }
                } label: {
                    HStack(spacing: 6) {
                        if controller.isRunningFullDiag {
                            ProgressView().controlSize(.small)
                        } else {
                            Image(systemName: "stethoscope")
                        }
                        Text(controller.isRunningFullDiag ? "正在诊断..." : "运行一键诊断")
                    }
                }
                .buttonStyle(.borderedProminent)
                .disabled(controller.isRunningFullDiag)

                Spacer()

                if !controller.fullDiagReport.isEmpty {
                    Button("复制报告") {
                        UIPasteboard.general.string = controller.fullDiagReport
                        controller.lastSyncAlert = "已复制诊断报告"
                    }
                    .buttonStyle(.bordered)
                }
            }

            if !controller.fullDiagReport.isEmpty {
                ScrollView(.vertical) {
                    Text(controller.fullDiagReport)
                        .font(.system(size: 10, design: .monospaced))
                        .textSelection(.enabled)
                        .frame(maxWidth: .infinity, alignment: .leading)
                }
                .frame(maxHeight: 260)
            }
        }

        Section("代理运行状态") {
            LabeledContent("运行状态", value: controller.proxyRunning ? "运行中" : "已停止")
            LabeledContent("监听地址", value: controller.proxyRunning ? "127.0.0.1:\(controller.proxyPort)" : "-")
            LabeledContent("工作模式", value: "应用内 WKWebView 代理（TLS 分片 + Sticky GFE）")
        }

        Section("单域名连通性测试") {
            ScrollView(.horizontal, showsIndicators: false) {
                HStack(spacing: 6) {
                    ForEach(quickTestHosts, id: \.self) { host in
                        Button(host) {
                            testHostInput = host
                            Task {
                                await controller.runHostTest(host)
                            }
                        }
                        .font(.caption2)
                        .buttonStyle(.bordered)
                        .controlSize(.mini)
                    }
                }
            }

            HStack {
                TextField("例如 github.com 或 x.com", text: $testHostInput)
                    .textInputAutocapitalization(.never)
                    .autocorrectionDisabled()
                Button("测试") {
                    Task {
                        await controller.runHostTest(testHostInput)
                    }
                }
                .disabled(controller.isTestingHost)
            }

            if controller.isTestingHost {
                ProgressView("正在探测...")
            } else if let res = controller.hostTestResult {
                VStack(alignment: .leading, spacing: 4) {
                    Text(res.ok ? "✅ 握手成功（\(res.totalDurationMs) ms）" : "❌ 测试失败：\(res.error)")
                        .font(.caption.weight(.semibold))
                        .foregroundStyle(res.ok ? .green : .red)
                    Text("IP: \(res.resolvedIP) | SNI 策略: \(res.sniAction) | 实际 SNI: \(res.effectiveSNI.isEmpty ? "(空)" : res.effectiveSNI)")
                        .font(.caption2.monospaced())
                        .foregroundStyle(.secondary)
                    if !res.tlsVersion.isEmpty {
                        Text("TLS: \(res.tlsVersion) | ALPN: \(res.alpn)")
                            .font(.caption2.monospaced())
                            .foregroundStyle(.secondary)
                    }
                }
            }
        }

        Section("实时核心日志") {
            HStack {
                Button("刷新日志") { controller.refreshLogs() }
                Spacer()
                Button("复制") {
                    UIPasteboard.general.string = controller.logsText
                    controller.lastSyncAlert = "已复制日志"
                }
                Spacer()
                Button("清空", role: .destructive) { controller.clearLogs() }
            }
            Text(controller.logsText.isEmpty ? "暂无日志" : controller.logsText)
                .font(.system(size: 10, design: .monospaced))
                .textSelection(.enabled)
                .frame(maxWidth: .infinity, alignment: .leading)
        }
    }

    private func saveURLs() {
        let parsed = urlsText
            .components(separatedBy: .newlines)
            .map { $0.trimmingCharacters(in: .whitespacesAndNewlines) }
            .filter { !$0.isEmpty }
        controller.settings.ruleUpdateURLs = parsed.isEmpty ? BrowserSettings.defaultRuleURLs : parsed
        controller.settings.save()
    }

    private func applyCustomRules() {
        controller.settings.customRulesJSON = customJSONText
        controller.settings.excludeDomains = excludesText
            .components(separatedBy: .newlines)
            .map { $0.trimmingCharacters(in: .whitespacesAndNewlines) }
            .filter { !$0.isEmpty }
        if let err = controller.applyRuleOverrides() {
            customSaveIsError = true
            customSaveMessage = "校验失败，已保留原规则：\(err)"
        } else {
            customSaveIsError = false
            customSaveMessage = "已热重载生效（Hosts \(controller.catalog.hostsCount) / SNI \(controller.catalog.alterCount)）"
        }
    }
}
