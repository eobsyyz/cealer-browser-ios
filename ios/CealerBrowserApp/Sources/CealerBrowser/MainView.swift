import CealerCore
import SwiftUI

struct MainView: View {
    @ObservedObject var controller: AppController
    @FocusState private var isAddressFocused: Bool

    var body: some View {
        VStack(spacing: 0) {
            tabStripBar
            browserToolbar
            if controller.activeTab.isLoading {
                ProgressView(value: max(0.05, controller.activeTab.progress))
                    .progressViewStyle(.linear)
                    .tint(.accentColor)
                    .frame(height: 2)
            } else {
                Divider()
            }

            if let proxyErr = controller.proxyError {
                proxyErrorBanner(proxyErr)
            } else if controller.caTrustStatus.needsSystemSetup && !controller.settings.caBannerDismissed {
                caHintBanner
            }

            contentArea
                .frame(maxWidth: .infinity, maxHeight: .infinity)
        }
        .background(Color(uiColor: .systemBackground))
        .sheet(isPresented: $controller.isShowingSettings) {
            SettingsSheet(controller: controller, initialTab: controller.settingsInitialSection)
        }
        .alert("提示", isPresented: Binding(
            get: { controller.lastSyncAlert != nil },
            set: { if !$0 { controller.lastSyncAlert = nil } }
        )) {
            Button("确定", role: .cancel) {
                controller.lastSyncAlert = nil
            }
        } message: {
            Text(controller.lastSyncAlert ?? "")
        }
    }

    private var tabStripBar: some View {
        HStack(spacing: 6) {
            Button {
                controller.goHomeDirectory()
            } label: {
                Image(systemName: "square.grid.2x2")
                    .font(.system(size: 14, weight: .medium))
                    .frame(width: 30, height: 28)
            }
            .buttonStyle(.plain)
            .foregroundStyle(controller.activeTab.isHomeDirectory ? Color.accentColor : Color.secondary)
            .help("导航库")

            ScrollView(.horizontal, showsIndicators: false) {
                HStack(spacing: 6) {
                    ForEach(controller.tabs) { tab in
                        let isActive = tab.id == controller.activeTabID
                        HStack(spacing: 6) {
                            Image(systemName: tab.isHomeDirectory ? "sparkles" : "globe")
                                .font(.system(size: 11))
                                .foregroundStyle(isActive ? Color.accentColor : .secondary)
                            Text(tab.title)
                                .font(.system(size: 12, weight: isActive ? .semibold : .regular))
                                .lineLimit(1)
                                .frame(maxWidth: 160, alignment: .leading)
                            if controller.tabs.count > 1 {
                                Button {
                                    controller.closeTab(tab.id)
                                } label: {
                                    Image(systemName: "xmark")
                                        .font(.system(size: 10, weight: .semibold))
                                        .foregroundStyle(.secondary)
                                        .padding(2)
                                }
                                .buttonStyle(.plain)
                            }
                        }
                        .padding(.horizontal, 10)
                        .padding(.vertical, 5)
                        .background(
                            RoundedRectangle(cornerRadius: 8, style: .continuous)
                                .fill(isActive ? Color(uiColor: .systemBackground) : Color(uiColor: .tertiarySystemFill))
                        )
                        .overlay(
                            RoundedRectangle(cornerRadius: 8, style: .continuous)
                                .stroke(isActive ? Color.accentColor.opacity(0.45) : Color.clear, lineWidth: 1)
                        )
                        .contentShape(Rectangle())
                        .onTapGesture {
                            controller.selectTab(tab.id)
                        }
                    }
                }
            }

            Button {
                controller.addTab()
            } label: {
                Image(systemName: "plus")
                    .font(.system(size: 14, weight: .semibold))
                    .frame(width: 30, height: 28)
            }
            .buttonStyle(.plain)
            .foregroundStyle(.primary)
            .help("新建标签页")
        }
        .padding(.horizontal, 10)
        .padding(.vertical, 6)
        .background(Color(uiColor: .secondarySystemBackground))
    }

    private var browserToolbar: some View {
        HStack(spacing: 8) {
            HStack(spacing: 2) {
                Button {
                    controller.goBack()
                } label: {
                    Image(systemName: "chevron.left")
                        .frame(width: 32, height: 32)
                }
                .disabled(!controller.activeTab.canGoBack || controller.activeTab.isHomeDirectory)

                Button {
                    controller.goForward()
                } label: {
                    Image(systemName: "chevron.right")
                        .frame(width: 32, height: 32)
                }
                .disabled(!controller.activeTab.canGoForward || controller.activeTab.isHomeDirectory)

                Button {
                    if controller.activeTab.isHomeDirectory {
                        controller.refreshCatalog()
                    } else {
                        controller.reloadOrStop()
                    }
                } label: {
                    Image(systemName: controller.activeTab.isLoading ? "xmark" : "arrow.clockwise")
                        .frame(width: 32, height: 32)
                }
            }
            .buttonStyle(.plain)

            HStack(spacing: 6) {
                Circle()
                    .fill(controller.proxyRunning ? Color.green : Color.orange)
                    .frame(width: 7, height: 7)
                    .help(controller.proxyRunning ? "本地代理运行中 (:\(controller.proxyPort))" : "代理未运行")

                TextField("输入网址或关键词（支持直连库内所有站点）", text: $controller.addressBarText)
                    .font(.system(size: 14))
                    .textInputAutocapitalization(.never)
                    .autocorrectionDisabled()
                    .keyboardType(.URL)
                    .submitLabel(.go)
                    .focused($isAddressFocused)
                    .onSubmit {
                        controller.navigateActiveTab(to: controller.addressBarText)
                    }

                if !controller.addressBarText.isEmpty && isAddressFocused {
                    Button {
                        controller.addressBarText = ""
                    } label: {
                        Image(systemName: "xmark.circle.fill")
                            .foregroundStyle(.secondary)
                    }
                    .buttonStyle(.plain)
                }

                if !controller.activeTab.isHomeDirectory {
                    Button {
                        controller.toggleBookmarkForActiveTab()
                    } label: {
                        Image(systemName: controller.isBookmarked(controller.activeTab.urlString) ? "star.fill" : "star")
                            .foregroundStyle(controller.isBookmarked(controller.activeTab.urlString) ? .yellow : .secondary)
                    }
                    .buttonStyle(.plain)
                }
            }
            .padding(.horizontal, 10)
            .padding(.vertical, 7)
            .background(
                RoundedRectangle(cornerRadius: 10, style: .continuous)
                    .fill(Color(uiColor: .secondarySystemBackground))
            )

            if !controller.activeTab.isHomeDirectory,
               let shareURL = URL(string: controller.activeTab.urlString)
            {
                ShareLink(item: shareURL) {
                    Image(systemName: "square.and.arrow.up")
                        .frame(width: 30, height: 32)
                }
                .buttonStyle(.plain)
            }

            Button {
                Task {
                    await controller.syncRulesFromGitHub(manual: true)
                }
            } label: {
                if controller.isSyncingRules {
                    ProgressView()
                        .scaleEffect(0.8)
                        .frame(width: 30, height: 32)
                } else {
                    Image(systemName: "arrow.triangle.2.circlepath")
                        .frame(width: 30, height: 32)
                }
            }
            .buttonStyle(.plain)
            .disabled(controller.isSyncingRules)
            .help("从 GitHub 同步最新 Cealing-Host 规则")

            Button {
                controller.openSettings(.rules)
            } label: {
                Image(systemName: "gearshape")
                    .frame(width: 30, height: 32)
            }
            .buttonStyle(.plain)
            .help("设置与诊断")
        }
        .padding(.horizontal, 10)
        .padding(.vertical, 6)
        .background(Color(uiColor: .systemBackground))
    }

    private var caHintBanner: some View {
        HStack(spacing: 10) {
            Image(systemName: "checkmark.shield")
                .foregroundStyle(.blue)
            Text("已启用内置 CA 信任；建议安装描述文件以完整支持 WebSocket、图片子资源与登录验证。")
                .font(.caption)
                .foregroundStyle(.primary)
                .lineLimit(2)
            Spacer()
            Button("安装证书") {
                controller.openSettings(.cert)
            }
            .font(.caption.weight(.semibold))
            .buttonStyle(.borderedProminent)
            .controlSize(.mini)

            Button {
                controller.settings.caBannerDismissed = true
                controller.settings.save()
            } label: {
                Image(systemName: "xmark")
                    .font(.caption2)
                    .foregroundStyle(.secondary)
            }
            .buttonStyle(.plain)
        }
        .padding(.horizontal, 12)
        .padding(.vertical, 7)
        .background(Color.blue.opacity(0.08))
    }

    private func proxyErrorBanner(_ message: String) -> some View {
        HStack(spacing: 10) {
            Image(systemName: "exclamationmark.triangle.fill")
                .foregroundStyle(.red)
            Text("本地代理异常：\(message)")
                .font(.caption)
                .lineLimit(2)
            Spacer()
            Button("重试") {
                controller.restartProxy()
            }
            .font(.caption.weight(.semibold))
            .buttonStyle(.borderedProminent)
            .tint(.red)
            .controlSize(.mini)
        }
        .padding(.horizontal, 12)
        .padding(.vertical, 7)
        .background(Color.red.opacity(0.1))
    }

    @ViewBuilder
    private var contentArea: some View {
        ZStack {
            ForEach(controller.tabs) { tab in
                let isSelected = tab.id == controller.activeTabID
                Group {
                    if tab.isHomeDirectory {
                        DirectoryView(controller: controller)
                    } else {
                        WebViewContainer(
                            tabID: tab.id,
                            targetURL: tab.urlString,
                            loadTrigger: tab.loadTrigger,
                            desktopMode: controller.settings.desktopMode,
                            controller: controller
                        )
                        .id("\(tab.id.uuidString)-\(controller.webViewEpoch)")
                    }
                }
                .opacity(isSelected ? 1 : 0)
                .allowsHitTesting(isSelected)
                .zIndex(isSelected ? 1 : 0)
            }
        }
    }
}
