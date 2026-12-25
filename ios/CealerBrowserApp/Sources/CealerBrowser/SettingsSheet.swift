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
                .padding(.horizontal, 16)
                .padding(.vertical, 10)

                Divider()

                Form {
                    switch selectedTab {
                    case .rules:
                        rulesSyncSection
                    case .custom:
                        customRulesSection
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
            Text("默认先拉取 GitHub raw，失败时自动切换 GitLab / jsDelivr 镜像。")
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

    // MARK: - 3. CA Root Certificate

    @ViewBuilder
    private var certSection: some View {
        Section("根证书状态") {
            LabeledContent("状态", value: controller.caTrustStatus.displayName)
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
            Text("说明：本应用已内置严格的本地 CA 锚定校验，未安装描述文件也可浏览多数页面；安装后可完整支持 WebSocket、子框架与复杂登录验证。该证书仅保存在本机沙盒，私钥不会离开设备。")
                .font(.caption2)
                .foregroundStyle(.secondary)
        }
    }

    // MARK: - 4. Browser Settings

    @ViewBuilder
    private var browserSection: some View {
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

    // MARK: - 5. Diagnostics & Logs

    @ViewBuilder
    private var diagnosticsSection: some View {
        Section("代理运行状态") {
            LabeledContent("运行状态", value: controller.proxyRunning ? "运行中" : "已停止")
            LabeledContent("监听地址", value: controller.proxyRunning ? "127.0.0.1:\(controller.proxyPort)" : "-")
            LabeledContent("工作模式", value: "应用内 WKWebView 代理（无 VPN 权限）")
        }

        Section("单域名连通性测试") {
            HStack {
                TextField("例如 github.com 或 pximg.net", text: $testHostInput)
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
