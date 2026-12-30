import CealerCore
import SwiftUI

struct DirectoryView: View {
    @ObservedObject var controller: AppController
    @State private var searchText: String = ""
    @State private var selectedCategory: String = "全部"
    @State private var cachedEntries: [RuleCatalogEntry] = []

    private let categoryOrder = [
        "全部", "开发与工具", "插画与媒体", "知识与资讯", "社交与社区", "搜索与AI", "影音与游戏", "云盘与服务", "其他网站",
    ]

    private func recomputeFilteredEntries() {
        let q = searchText.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
        cachedEntries = controller.catalog.entries.filter { entry in
            if selectedCategory != "全部" && entry.category != selectedCategory {
                return false
            }
            if q.isEmpty { return true }
            return entry.domain.lowercased().contains(q)
                || entry.pattern.lowercased().contains(q)
                || (entry.host ?? "").lowercased().contains(q)
                || entry.category.lowercased().contains(q)
                || (q.contains("gmail") && entry.domain == "mail.google.com")
                || (q == "xv" && (entry.domain.contains("xvideos") || entry.pattern.contains("xvideos")))
        }
    }

    private var columns: [GridItem] {
        [GridItem(.adaptive(minimum: 220, maximum: 320), spacing: 12)]
    }

    var body: some View {
        ScrollView {
            VStack(alignment: .leading, spacing: 18) {
                headerCard
                pixivNoticeCard
                bookmarksSection
                catalogSection
            }
            .padding(18)
        }
        .scrollDismissesKeyboard(.immediately)
        .background(Color(uiColor: .systemGroupedBackground))
        .onAppear {
            recomputeFilteredEntries()
        }
        .onChange(of: searchText) { _, _ in
            recomputeFilteredEntries()
        }
        .onChange(of: selectedCategory) { _, _ in
            withAnimation(.snappy(duration: 0.2)) {
                recomputeFilteredEntries()
            }
        }
        .onChange(of: controller.catalog) { _, _ in
            recomputeFilteredEntries()
        }
    }

    private var headerCard: some View {
        VStack(alignment: .leading, spacing: 10) {
            HStack(alignment: .center) {
                VStack(alignment: .leading, spacing: 4) {
                    Text("Cealer 浏览器")
                        .font(.title2.weight(.bold))
                    Text("基于 Sheas Cealer / Cealing-Host · 免 VPN 权限 · 支持免费 Apple ID / Sideloadly 自签")
                        .font(.caption)
                        .foregroundStyle(.secondary)
                }
                Spacer()
                Button {
                    Task {
                        await controller.syncRulesFromGitHub(manual: true)
                    }
                } label: {
                    HStack(spacing: 6) {
                        if controller.isSyncingRules {
                            ProgressView().controlSize(.small)
                        } else {
                            Image(systemName: "arrow.triangle.2.circlepath")
                        }
                        Text(controller.isSyncingRules ? "同步中..." : "立即更新 GitHub 规则")
                    }
                }
                .buttonStyle(.borderedProminent)
                .controlSize(.small)
                .disabled(controller.isSyncingRules)
            }

            ScrollView(.horizontal, showsIndicators: false) {
                HStack(spacing: 10) {
                    statusPill(
                        icon: controller.proxyRunning ? "bolt.fill" : "bolt.slash",
                        color: controller.proxyRunning ? .green : .orange,
                        text: controller.proxyRunning ? "本地代理 :\(controller.proxyPort)" : "代理未启动"
                    )
                    statusPill(
                        icon: "list.bullet.rectangle",
                        color: .blue,
                        text: "Hosts \(controller.catalog.hostsCount) · SNI \(controller.catalog.alterCount)"
                    )
                    statusPill(
                        icon: "play.rectangle.on.rectangle.fill",
                        color: .purple,
                        text: "XV / CDN77 多路竞速"
                    )
                    statusPill(
                        icon: controller.settings.autoTranslateEnabled ? "character.bubble.fill" : "character.bubble",
                        color: controller.settings.autoTranslateEnabled ? .indigo : .secondary,
                        text: controller.settings.autoTranslateEnabled ? "自动翻译已开启" : "支持一键网页翻译"
                    )
                    statusPill(
                        icon: controller.catalog.cacheExists ? "checkmark.icloud" : "shippingbox",
                        color: controller.catalog.cacheExists ? .teal : .secondary,
                        text: controller.catalog.cacheExists ? "已同步 GitHub 上游" : "当前为内置规则"
                    )
                }
            }
        }
        .padding(16)
        .background(
            RoundedRectangle(cornerRadius: 16, style: .continuous)
                .fill(Color(uiColor: .secondarySystemGroupedBackground))
        )
    }

    private var pixivNoticeCard: some View {
        HStack(alignment: .top, spacing: 12) {
            Image(systemName: "info.circle.fill")
                .foregroundStyle(.orange)
                .font(.title3)
            VStack(alignment: .leading, spacing: 4) {
                Text("关于 Pixiv 状态说明")
                    .font(.subheadline.weight(.semibold))
                Text("图床 *pximg.net 仍在 Cealing-Host 库中可直连；但 Pixiv 源站已拒绝空/伪造 SNI（返回 403/421），上游仓库已移除 *.pixiv.net 和 *.fanbox.cc。若上游未来恢复规则，点击「立即更新」即可自动生效，也可在「设置 → 自定义规则」中自行测试覆盖。")
                    .font(.caption)
                    .foregroundStyle(.secondary)
                    .fixedSize(horizontal: false, vertical: true)
            }
            Spacer()
            Button("自定义规则") {
                controller.openSettings(.custom)
            }
            .buttonStyle(.bordered)
            .controlSize(.mini)
        }
        .padding(14)
        .background(
            RoundedRectangle(cornerRadius: 14, style: .continuous)
                .fill(Color.orange.opacity(0.09))
        )
    }

    private var bookmarksSection: some View {
        VStack(alignment: .leading, spacing: 10) {
            Text("常用快捷入口")
                .font(.headline)
            ScrollView(.horizontal, showsIndicators: false) {
                HStack(spacing: 10) {
                    ForEach(controller.settings.bookmarks) { bm in
                        Button {
                            controller.hapticSelection()
                            controller.navigateActiveTab(to: bm.url)
                        } label: {
                            HStack(spacing: 8) {
                                Image(systemName: "globe")
                                    .foregroundStyle(Color.accentColor)
                                Text(bm.title)
                                    .font(.subheadline.weight(.medium))
                                    .foregroundStyle(.primary)
                            }
                            .padding(.horizontal, 14)
                            .padding(.vertical, 9)
                            .background(
                                RoundedRectangle(cornerRadius: 12, style: .continuous)
                                    .fill(Color(uiColor: .secondarySystemGroupedBackground))
                            )
                        }
                        .buttonStyle(.plain)
                    }
                }
            }
        }
    }

    private var catalogSection: some View {
        VStack(alignment: .leading, spacing: 12) {
            HStack {
                Text("规则库全部网站（\(cachedEntries.count)）")
                    .font(.headline)
                Spacer()
                HStack(spacing: 6) {
                    Image(systemName: "magnifyingglass")
                        .foregroundStyle(.secondary)
                    TextField("搜索域名或 IP...", text: $searchText)
                        .textInputAutocapitalization(.never)
                        .autocorrectionDisabled()
                        .frame(maxWidth: 220)
                }
                .padding(.horizontal, 10)
                .padding(.vertical, 6)
                .background(
                    RoundedRectangle(cornerRadius: 10, style: .continuous)
                        .fill(Color(uiColor: .secondarySystemGroupedBackground))
                )
            }

            ScrollViewReader { proxy in
                ScrollView(.horizontal, showsIndicators: false) {
                    HStack(spacing: 8) {
                        ForEach(categoryOrder, id: \.self) { cat in
                            let selected = selectedCategory == cat
                            Button {
                                controller.hapticSelection()
                                withAnimation(.snappy(duration: 0.22)) {
                                    selectedCategory = cat
                                    proxy.scrollTo(cat, anchor: .center)
                                }
                            } label: {
                                Text(cat)
                                    .font(.caption.weight(selected ? .semibold : .regular))
                                    .padding(.horizontal, 12)
                                    .padding(.vertical, 6)
                                    .background(
                                        Capsule()
                                            .fill(selected ? Color.accentColor : Color(uiColor: .secondarySystemGroupedBackground))
                                    )
                                    .foregroundStyle(selected ? .white : .primary)
                            }
                            .buttonStyle(.plain)
                            .id(cat)
                        }
                    }
                }
            }

            LazyVGrid(columns: columns, spacing: 10) {
                ForEach(cachedEntries) { entry in
                    Button {
                        controller.hapticSelection()
                        controller.navigateActiveTab(to: entry.url)
                    } label: {
                        VStack(alignment: .leading, spacing: 6) {
                            HStack {
                                Text(entry.domain)
                                    .font(.subheadline.weight(.semibold))
                                    .foregroundStyle(.primary)
                                    .lineLimit(1)
                                Spacer()
                                layerBadge(entry.layer)
                            }
                            Text(entry.pattern)
                                .font(.caption2.monospaced())
                                .foregroundStyle(.secondary)
                                .lineLimit(1)
                            HStack(spacing: 8) {
                                if let host = entry.host, !host.isEmpty {
                                    Text("IP: \(host)")
                                        .font(.caption2.monospaced())
                                        .foregroundStyle(.secondary)
                                        .lineLimit(1)
                                }
                                Spacer()
                                if entry.hasAlter {
                                    Text((entry.alterSNI?.isEmpty ?? true) ? "剥离 SNI" : "SNI→\(entry.alterSNI ?? "")")
                                        .font(.caption2)
                                        .foregroundStyle(.blue)
                                        .lineLimit(1)
                                }
                            }
                        }
                        .padding(12)
                        .frame(maxWidth: .infinity, alignment: .leading)
                        .background(
                            RoundedRectangle(cornerRadius: 12, style: .continuous)
                                .fill(Color(uiColor: .secondarySystemGroupedBackground))
                        )
                    }
                    .buttonStyle(.plain)
                }
            }
        }
    }

    private func statusPill(icon: String, color: Color, text: String) -> some View {
        HStack(spacing: 5) {
            Image(systemName: icon)
                .font(.caption2)
                .foregroundStyle(color)
            Text(text)
                .font(.caption2.weight(.medium))
                .foregroundStyle(.primary)
        }
        .padding(.horizontal, 10)
        .padding(.vertical, 5)
        .background(Capsule().fill(color.opacity(0.12)))
    }

    private func layerBadge(_ layer: String) -> some View {
        let label: String
        let color: Color
        switch layer {
        case "upstream":
            label = "上游"
            color = .teal
        case "custom":
            label = "自定义"
            color = .purple
        default:
            label = "内置"
            color = .secondary
        }
        return Text(label)
            .font(.system(size: 10, weight: .semibold))
            .padding(.horizontal, 6)
            .padding(.vertical, 2)
            .background(Capsule().fill(color.opacity(0.15)))
            .foregroundStyle(color)
    }
}
