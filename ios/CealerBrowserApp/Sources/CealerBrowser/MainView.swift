import CealerCore
import SwiftUI

struct MainView: View {
    @ObservedObject var controller: AppController
    @FocusState private var isAddressFocused: Bool

    var body: some View {
        ZStack {
            VStack(spacing: 0) {
                tabStripBar
                browserToolbar
                ZStack(alignment: .leading) {
                    Divider()
                    GeometryReader { geo in
                        Rectangle()
                            .fill(Color.accentColor)
                            .frame(width: max(0, geo.size.width * CGFloat(controller.activeTab.isLoading ? max(0.06, controller.activeTab.progress) : 1.0)))
                            .opacity(controller.activeTab.isLoading ? 1 : 0)
                            .animation(.easeOut(duration: 0.2), value: controller.activeTab.progress)
                            .animation(.easeInOut(duration: 0.18), value: controller.activeTab.isLoading)
                    }
                }
                .frame(height: 2)

                if let proxyErr = controller.proxyError {
                    proxyErrorBanner(proxyErr)
                        .transition(.move(edge: .top).combined(with: .opacity))
                } else if controller.caTrustStatus.needsSystemSetup && !controller.settings.caBannerDismissed {
                    caHintBanner
                        .transition(.move(edge: .top).combined(with: .opacity))
                }

                contentArea
                    .frame(maxWidth: .infinity, maxHeight: .infinity)
            }
            .background(Color(uiColor: .systemBackground))
            .blur(radius: (controller.isAppLocked || controller.isPrivacyShieldActive) ? 18 : 0)

            if controller.isAppLocked {
                LockOverlayView(
                    isAuthenticating: controller.isAuthenticating,
                    errorMessage: controller.lockErrorMessage,
                    onUnlockTap: {
                        controller.unlockWithBiometrics()
                    }
                )
                .transition(.opacity)
                .zIndex(100)
            } else if controller.isPrivacyShieldActive {
                ZStack {
                    Rectangle()
                        .fill(.ultraThinMaterial)
                        .ignoresSafeArea()
                    VStack(spacing: 10) {
                        Image(systemName: "shield.lefthalf.filled")
                            .font(.system(size: 44, weight: .light))
                            .foregroundStyle(Color.accentColor)
                        Text("Cealer 浏览器")
                            .font(.headline)
                            .foregroundStyle(.secondary)
                    }
                }
                .transition(.opacity)
                .zIndex(99)
            }
        }
        .animation(.easeInOut(duration: 0.18), value: controller.isAppLocked)
        .animation(.easeInOut(duration: 0.15), value: controller.isPrivacyShieldActive)
        .animation(.snappy(duration: 0.24), value: controller.proxyError != nil)
        .sheet(isPresented: $controller.isShowingSettings) {
            SettingsSheet(controller: controller, initialTab: controller.settingsInitialSection)
        }
        .sheet(isPresented: $controller.isShowingHistory) {
            HistorySheet(controller: controller)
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
                    .contentShape(Rectangle())
            }
            .buttonStyle(.plain)
            .foregroundStyle(controller.activeTab.isHomeDirectory ? Color.accentColor : Color.secondary)
            .help("导航库")

            ScrollViewReader { proxy in
                ScrollView(.horizontal, showsIndicators: false) {
                    HStack(spacing: 6) {
                        ForEach(controller.tabs) { tab in
                            let isActive = tab.id == controller.activeTabID
                            HStack(spacing: 6) {
                                Image(systemName: tab.isHomeDirectory ? "sparkles" : (tab.isTranslated ? "character.bubble.fill" : "globe"))
                                    .font(.system(size: 11))
                                    .foregroundStyle(isActive ? Color.accentColor : .secondary)
                                Text(tab.title)
                                    .font(.system(size: 12, weight: isActive ? .semibold : .regular))
                                    .lineLimit(1)
                                    .frame(maxWidth: 160, alignment: .leading)
                                if controller.tabs.count > 1 {
                                    Button {
                                        withAnimation(.snappy(duration: 0.24)) {
                                            controller.closeTab(tab.id)
                                        }
                                    } label: {
                                        Image(systemName: "xmark")
                                            .font(.system(size: 10, weight: .semibold))
                                            .foregroundStyle(.secondary)
                                            .padding(4)
                                            .contentShape(Rectangle())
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
                            .id(tab.id)
                            .onTapGesture {
                                withAnimation(.snappy(duration: 0.22)) {
                                    controller.selectTab(tab.id)
                                }
                            }
                        }
                    }
                    .animation(.snappy(duration: 0.25), value: controller.tabs.map(\.id))
                }
                .onChange(of: controller.activeTabID) { _, newID in
                    withAnimation(.snappy(duration: 0.25)) {
                        proxy.scrollTo(newID, anchor: .center)
                    }
                }
            }

            Button {
                withAnimation(.snappy(duration: 0.24)) {
                    controller.addTab()
                }
            } label: {
                Image(systemName: "plus")
                    .font(.system(size: 14, weight: .semibold))
                    .frame(width: 30, height: 28)
                    .contentShape(Rectangle())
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
                        .frame(width: 30, height: 32)
                        .contentShape(Rectangle())
                }
                .disabled(!controller.activeTab.canGoBack || controller.activeTab.isHomeDirectory)

                Button {
                    controller.goForward()
                } label: {
                    Image(systemName: "chevron.right")
                        .frame(width: 30, height: 32)
                        .contentShape(Rectangle())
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
                        .frame(width: 30, height: 32)
                        .contentShape(Rectangle())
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
                        isAddressFocused = false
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
                        controller.toggleTranslationForActiveTab()
                    } label: {
                        if controller.activeTab.isTranslating {
                            ProgressView()
                                .scaleEffect(0.65)
                                .frame(width: 22, height: 22)
                        } else {
                            HStack(spacing: 3) {
                                Image(systemName: controller.activeTab.isTranslated ? "character.bubble.fill" : "character.bubble")
                                    .font(.system(size: 13))
                                if controller.activeTab.isTranslated {
                                    Text("译")
                                        .font(.system(size: 11, weight: .semibold))
                                }
                            }
                            .padding(.horizontal, controller.activeTab.isTranslated ? 6 : 2)
                            .padding(.vertical, 2)
                            .background(
                                Capsule()
                                    .fill(controller.activeTab.isTranslated ? Color.accentColor.opacity(0.16) : Color.clear)
                            )
                            .foregroundStyle(controller.activeTab.isTranslated ? Color.accentColor : Color.secondary)
                        }
                    }
                    .buttonStyle(.plain)
                    .disabled(controller.activeTab.isTranslating)
                    .help(controller.activeTab.isTranslated ? "恢复网页原文" : "翻译当前网页")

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
            .overlay(
                RoundedRectangle(cornerRadius: 10, style: .continuous)
                    .stroke(isAddressFocused ? Color.accentColor.opacity(0.55) : Color.clear, lineWidth: 1.5)
            )
            .animation(.easeOut(duration: 0.15), value: isAddressFocused)

            if !controller.activeTab.isHomeDirectory,
               let shareURL = URL(string: controller.activeTab.urlString)
            {
                ShareLink(item: shareURL) {
                    Image(systemName: "square.and.arrow.up")
                        .frame(width: 28, height: 32)
                }
                .buttonStyle(.plain)
            }

            Button {
                controller.isShowingHistory = true
            } label: {
                Image(systemName: "clock.arrow.circlepath")
                    .frame(width: 28, height: 32)
            }
            .buttonStyle(.plain)
            .help("浏览记录")

            if controller.settings.appLockEnabled {
                Button {
                    controller.lockNow()
                } label: {
                    Image(systemName: "lock.fill")
                        .frame(width: 28, height: 32)
                }
                .buttonStyle(.plain)
                .help("立即锁定")
            }

            Button {
                Task {
                    await controller.syncRulesFromGitHub(manual: true)
                }
            } label: {
                if controller.isSyncingRules {
                    ProgressView()
                        .scaleEffect(0.8)
                        .frame(width: 28, height: 32)
                } else {
                    Image(systemName: "arrow.triangle.2.circlepath")
                        .frame(width: 28, height: 32)
                }
            }
            .buttonStyle(.plain)
            .disabled(controller.isSyncingRules)
            .help("从 GitHub 同步最新 Cealing-Host 规则")

            Button {
                controller.openSettings(.rules)
            } label: {
                Image(systemName: "gearshape")
                    .frame(width: 28, height: 32)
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
            Text("已启用内置 CA 信任；建议安装描述文件以完整支持 GitHub/X 的 JS、图片与 WebSocket 子资源。")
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
            if !controller.isProxyReady {
                VStack(spacing: 14) {
                    ProgressView()
                        .controlSize(.large)
                    Text("正在启动本地代理并绑定隔离 DataStore...")
                        .font(.subheadline)
                        .foregroundStyle(.secondary)
                    if let err = controller.proxyError {
                        Text(err)
                            .font(.caption)
                            .foregroundStyle(.red)
                            .multilineTextAlignment(.center)
                            .padding(.horizontal, 24)
                        Button("重试") {
                            Task {
                                await controller.startProxyAndConfigureDataStore()
                            }
                        }
                        .buttonStyle(.borderedProminent)
                    }
                }
                .frame(maxWidth: .infinity, maxHeight: .infinity)
            } else {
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
}
