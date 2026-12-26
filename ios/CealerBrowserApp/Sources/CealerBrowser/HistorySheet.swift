import CealerCore
import SwiftUI
import UIKit

struct HistorySheet: View {
    @ObservedObject var controller: AppController
    @Environment(\.dismiss) private var dismiss
    @State private var searchText: String = ""
    @State private var showClearConfirm: Bool = false

    private var filteredItems: [HistoryItem] {
        let q = searchText.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
        guard !q.isEmpty else { return controller.historyItems }
        return controller.historyItems.filter {
            $0.title.lowercased().contains(q) || $0.url.lowercased().contains(q)
        }
    }

    private var groupedItems: [(title: String, items: [HistoryItem])] {
        let cal = Calendar.current
        var today: [HistoryItem] = []
        var yesterday: [HistoryItem] = []
        var earlier: [HistoryItem] = []

        for item in filteredItems {
            if cal.isDateInToday(item.visitedAt) {
                today.append(item)
            } else if cal.isDateInYesterday(item.visitedAt) {
                yesterday.append(item)
            } else {
                earlier.append(item)
            }
        }

        var result: [(String, [HistoryItem])] = []
        if !today.isEmpty { result.append(("今天", today)) }
        if !yesterday.isEmpty { result.append(("昨天", yesterday)) }
        if !earlier.isEmpty { result.append(("更早", earlier)) }
        return result
    }

    var body: some View {
        NavigationStack {
            Group {
                if controller.historyItems.isEmpty {
                    ContentUnavailableView(
                        "暂无浏览记录",
                        systemImage: "clock.arrow.circlepath",
                        description: Text(controller.settings.recordHistory ? "浏览网页后会自动记录在这里（最多保留 500 条）。" : "当前已关闭「记录浏览历史」开关。")
                    )
                } else if filteredItems.isEmpty {
                    ContentUnavailableView.search(text: searchText)
                } else {
                    List {
                        ForEach(groupedItems, id: \.title) { section in
                            Section(section.title) {
                                ForEach(section.items) { item in
                                    Button {
                                        controller.navigateActiveTab(to: item.url)
                                        dismiss()
                                    } label: {
                                        HStack(spacing: 12) {
                                            Image(systemName: "globe")
                                                .foregroundStyle(Color.accentColor)
                                            VStack(alignment: .leading, spacing: 3) {
                                                Text(item.title.isEmpty ? (URL(string: item.url)?.host ?? item.url) : item.title)
                                                    .font(.subheadline.weight(.medium))
                                                    .foregroundStyle(.primary)
                                                    .lineLimit(1)
                                                Text(item.url)
                                                    .font(.caption2)
                                                    .foregroundStyle(.secondary)
                                                    .lineLimit(1)
                                            }
                                            Spacer()
                                            Text(item.visitedAt.formatted(date: .omitted, time: .shortened))
                                                .font(.caption2)
                                                .foregroundStyle(.tertiary)
                                        }
                                    }
                                    .buttonStyle(.plain)
                                    .swipeActions(edge: .trailing) {
                                        Button(role: .destructive) {
                                            controller.deleteHistoryItem(item.id)
                                        } label: {
                                            Label("删除", systemImage: "trash")
                                        }
                                    }
                                    .contextMenu {
                                        Button {
                                            controller.addTab(urlString: item.url)
                                            dismiss()
                                        } label: {
                                            Label("在新标签页打开", systemImage: "plus.square.on.square")
                                        }
                                        Button {
                                            UIPasteboard.general.string = item.url
                                        } label: {
                                            Label("复制链接", systemImage: "doc.on.doc")
                                        }
                                        Button(role: .destructive) {
                                            controller.deleteHistoryItem(item.id)
                                        } label: {
                                            Label("删除此条记录", systemImage: "trash")
                                        }
                                    }
                                }
                            }
                        }
                    }
                    .listStyle(.insetGrouped)
                }
            }
            .searchable(text: $searchText, prompt: "搜索标题或网址")
            .navigationTitle("浏览记录")
            .navigationBarTitleDisplayMode(.inline)
            .toolbar {
                ToolbarItem(placement: .topBarLeading) {
                    if !controller.historyItems.isEmpty {
                        Button("清空", role: .destructive) {
                            showClearConfirm = true
                        }
                    }
                }
                ToolbarItem(placement: .topBarTrailing) {
                    Button("完成") {
                        dismiss()
                    }
                }
            }
            .confirmationDialog("确定要清空全部浏览记录吗？", isPresented: $showClearConfirm, titleVisibility: .visible) {
                Button("清空全部", role: .destructive) {
                    controller.clearHistory()
                }
                Button("取消", role: .cancel) {}
            }
        }
        .presentationDetents([.large])
    }
}
