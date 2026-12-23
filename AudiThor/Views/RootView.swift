import SwiftUI

struct RootView: View {
    @EnvironmentObject var model: AppModel
    @AppStorage(PrefKey.acceptedNotice) private var acceptedNotice = false

    var body: some View {
        NavigationSplitView {
            SidebarView()
                .navigationSplitViewColumnWidth(min: 220, ideal: 260, max: 360)
        } detail: {
            detail
        }
        .sheet(isPresented: .constant(!acceptedNotice)) {
            AuthorizedUseView { acceptedNotice = true }
                .interactiveDismissDisabled()
        }
        .alert(model.alert?.title ?? "", isPresented: Binding(get: { model.alert != nil },
                                                              set: { if !$0 { model.alert = nil } }),
               presenting: model.alert) { alert in
            if alert.offersToolSetup {
                Button("Open Tool Setup") { model.selection = .tools }
                Button("Cancel", role: .cancel) {}
            } else {
                Button("OK", role: .cancel) {}
            }
        } message: { alert in
            Text(alert.message)
        }
    }

    @ViewBuilder private var detail: some View {
        switch model.selection ?? .newScan {
        case .newScan:
            if model.run != nil { ScanProgressView() } else { NewScanView() }
        case .compare:
            DiffView()
        case .tools:
            ToolSetupView()
        case .scan(let id):
            if let scan = model.scan(id) {
                ReportView(scan: scan).id(id)
            } else {
                EmptyState("Scan not found", systemImage: "questionmark.folder",
                           message: "It may have been deleted.",
                           action: .init("New Scan") { model.selection = .newScan })
            }
        }
    }
}

struct SidebarView: View {
    @EnvironmentObject var model: AppModel
    @AppStorage("historyExpanded.ios") private var iosExpanded = true
    @AppStorage("historyExpanded.android") private var androidExpanded = true

    var body: some View {
        List(selection: $model.selection) {
            Section {
                Label(model.run == nil ? "New Scan" : "Scanning…", systemImage: model.run == nil ? "plus.viewfinder" : "hourglass")
                    .tag(SidebarItem.newScan)
                Label("Compare Scans", systemImage: "arrow.left.arrow.right").tag(SidebarItem.compare)
                HStack {
                    Label("Tool Setup", systemImage: "wrench.and.screwdriver")
                    Spacer()
                    // Names the platform, so a missing Android tool never reads as a problem with iOS scans.
                    ForEach(Platform.allCases.filter { !model.missingTools(for: $0).isEmpty }) { p in
                        p.icon.font(.caption).foregroundStyle(.orange)
                            .help("\(p.title) scans need more tools")
                            .accessibilityLabel("\(p.title) scans need more tools")
                    }
                }
                .tag(SidebarItem.tools)
            }
            history(.ios, isExpanded: $iosExpanded)
            history(.android, isExpanded: $androidExpanded)
        }
        .listStyle(.sidebar)
        .safeAreaInset(edge: .bottom) {
            if let w = model.storeWarning {
                Text(w).font(.caption).foregroundStyle(.orange).padding(8)
            }
        }
    }

    private func history(_ platform: Platform, isExpanded: Binding<Bool>) -> some View {
        let scans = model.scans(for: platform)
        return Section(isExpanded: isExpanded) {
            if scans.isEmpty {
                EmptyState("No \(platform.title) scans yet", systemImage: "tray", style: .compact,
                           action: .init("Scan an \(platform.inputName)", isEnabled: model.run == nil && model.tools != nil) {
                               model.chooseAndScan(platform)
                           })
                    .selectionDisabled()
            }
            ForEach(scans) { s in
                HistoryRow(summary: s)
                    .tag(SidebarItem.scan(s.id))
                    .contextMenu {
                        Button("Delete Scan", role: .destructive) { model.delete(s.id) }
                    }
            }
        } header: {
            HStack(spacing: 5) {
                PlatformIcon(platform: platform)
                Text("\(platform.title) Scans")
                CountBadge(count: scans.count)
            }
            .accessibilityElement(children: .ignore)
            .accessibilityLabel("\(platform.title) scans, \(scans.count)")
        }
    }
}

struct HistoryRow: View {
    let summary: ScanSummary

    var body: some View {
        HStack(spacing: 8) {
            RiskBadge(score: summary.riskScore, compact: true)
            VStack(alignment: .leading, spacing: 1) {
                Text(summary.appLabel ?? summary.packageName).lineLimit(1).truncationMode(.middle)
                Text("\(summary.versionName ?? "?") · \(summary.startedAt.formatted(date: .abbreviated, time: .shortened))")
                    .font(.caption).foregroundStyle(.secondary).lineLimit(1)
            }
        }
        .padding(.vertical, 2)
    }
}
