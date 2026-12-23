import SwiftUI

struct DiffView: View {
    @EnvironmentObject var model: AppModel
    @State private var platform: Platform = .ios
    @State private var baselineID: UUID?
    @State private var comparisonID: UUID?

    var diff: ScanDiff? {
        guard let b = baselineID, let c = comparisonID, b != c,
              let bs = model.scan(b), let cs = model.scan(c) else { return nil }
        return ScanDiff(baseline: bs, comparison: cs)
    }

    var body: some View {
        VStack(alignment: .leading, spacing: 0) {
            VStack(alignment: .leading, spacing: 12) {
                Picker("Platform", selection: $platform) {
                    ForEach(Platform.allCases) { p in
                        Text("\(p.title) (\(model.scans(for: p).count))").tag(p)
                    }
                }
                .pickerStyle(.segmented)
                .labelsHidden()
                .fixedSize()
                .accessibilityLabel("Platform")

                if scans.count >= 2 {
                    HStack(spacing: 12) {
                        picker("Baseline", $baselineID)
                        Image(systemName: "arrow.right").foregroundStyle(.secondary)
                        picker("Compare to", $comparisonID)
                        Button {
                            swap(&baselineID, &comparisonID)
                        } label: { Image(systemName: "arrow.left.arrow.right") }
                        .help("Swap")
                        .accessibilityLabel("Swap")
                    }
                }
            }
            .padding(16)
            Divider()

            if scans.isEmpty {
                EmptyState("No \(platform.title) scans yet", icon: platform.icon,
                           message: "Scan two versions of the same \(platform.title) app, then compare them here.",
                           tint: platform.iconColor ?? .secondary,
                           action: newScan)
            } else if scans.count == 1 {
                EmptyState("One more \(platform.title) scan needed", systemImage: "plus.square.on.square",
                           message: "You have one scan, of \(scans[0].appLabel ?? scans[0].packageName). Scan another version of it to see what changed.",
                           action: newScan)
            } else if let diff {
                DiffContent(diff: diff)
            } else {
                EmptyState("Choose two different scans", systemImage: "arrow.left.arrow.right",
                           message: "Pick a baseline (e.g. the previous release) and the scan to compare.")
            }
        }
        .navigationTitle("Compare Scans")
        .onAppear {
            if let newest = model.history.first { platform = newest.platform }
            preselect()
        }
        .onChange(of: platform) { preselect() }
    }

    private var scans: [ScanSummary] { model.scans(for: platform) }

    private var newScan: EmptyState.Action { .init("New Scan") { model.selection = .newScan } }

    /// Picks the platform's newest scan, and the previous scan of the same app as its baseline.
    private func preselect() {
        comparisonID = scans.first?.id
        baselineID = scans.dropFirst().first(where: { $0.packageName == scans.first?.packageName })?.id
    }

    private func picker(_ title: String, _ binding: Binding<UUID?>) -> some View {
        Picker(title, selection: binding) {
            Text("Select…").tag(UUID?.none)
            ForEach(scans) { s in
                Text("\(s.appLabel ?? s.packageName) \(s.versionName ?? "") — \(s.startedAt.formatted(date: .numeric, time: .shortened))")
                    .tag(UUID?.some(s.id))
            }
        }
        .frame(maxWidth: 360)
    }
}

struct DiffContent: View {
    let diff: ScanDiff
    @State private var selected: Finding?

    var body: some View {
        ScrollView {
            VStack(alignment: .leading, spacing: 18) {
                if !diff.samePackage {
                    Label("These scans are of different apps; the comparison may not be meaningful.",
                          systemImage: "exclamationmark.triangle").foregroundStyle(.orange)
                }
                HStack(spacing: 14) {
                    stat("New", diff.newFindings.count, .red)
                    stat("Resolved", diff.resolvedFindings.count, .green)
                    stat("Persisting", diff.persistingFindings.count, .secondary)
                    stat("Severity changed", diff.severityChanges.count, .orange)
                    VStack(alignment: .leading) {
                        Text("Risk score").font(.caption).foregroundStyle(.secondary)
                        HStack {
                            RiskBadge(score: diff.baseline.riskScore)
                            Image(systemName: "arrow.right")
                            RiskBadge(score: diff.comparison.riskScore)
                        }
                    }
                }

                if !diff.metadataChanges.isEmpty {
                    GroupBox("Metadata changes") {
                        VStack(alignment: .leading, spacing: 4) {
                            ForEach(diff.metadataChanges, id: \.field) { c in
                                HStack {
                                    Text(c.field).foregroundStyle(.secondary).frame(width: 120, alignment: .leading)
                                    Text(c.from).strikethrough().foregroundStyle(.secondary).lineLimit(1).truncationMode(.middle)
                                    Image(systemName: "arrow.right").foregroundStyle(.secondary)
                                    Text(c.to).lineLimit(1).truncationMode(.middle)
                                }
                                .font(.callout)
                            }
                        }
                        .frame(maxWidth: .infinity, alignment: .leading)
                    }
                }

                if !diff.addedPermissions.isEmpty || !diff.removedPermissions.isEmpty {
                    GroupBox(diff.comparison.targetPlatform == .ios ? "Usage description changes" : "Permission changes") {
                        VStack(alignment: .leading, spacing: 3) {
                            ForEach(diff.addedPermissions, id: \.self) { Text("+ \($0)").foregroundStyle(.red) }
                            ForEach(diff.removedPermissions, id: \.self) { Text("− \($0)").foregroundStyle(.green) }
                        }
                        .font(.callout.monospaced())
                        .frame(maxWidth: .infinity, alignment: .leading)
                    }
                }

                if !diff.addedEntitlements.isEmpty || !diff.removedEntitlements.isEmpty {
                    GroupBox("Entitlement changes") {
                        VStack(alignment: .leading, spacing: 3) {
                            ForEach(diff.addedEntitlements, id: \.self) { Text("+ \($0)").foregroundStyle(.red) }
                            ForEach(diff.removedEntitlements, id: \.self) { Text("− \($0)").foregroundStyle(.green) }
                        }
                        .font(.callout.monospaced())
                        .frame(maxWidth: .infinity, alignment: .leading)
                    }
                }

                if !diff.addedLibraries.isEmpty || !diff.removedLibraries.isEmpty || !diff.changedLibraries.isEmpty {
                    GroupBox("SDK changes") {
                        VStack(alignment: .leading, spacing: 3) {
                            ForEach(diff.addedLibraries) { Text("+ \($0.displayName) \($0.version ?? "")") }
                            ForEach(diff.removedLibraries) { Text("− \($0.displayName) \($0.version ?? "")").foregroundStyle(.secondary) }
                            ForEach(diff.changedLibraries, id: \.name) { c in
                                Text("~ \(c.name) \(c.from ?? "?") → \(c.to ?? "?")")
                            }
                        }
                        .font(.callout.monospaced())
                        .frame(maxWidth: .infinity, alignment: .leading)
                    }
                }

                if !hasChanges {
                    EmptyState("Nothing changed between these scans", systemImage: "equal.circle", style: .inline)
                }

                findingGroup("New findings", diff.newFindings, tint: .red)
                if !diff.severityChanges.isEmpty {
                    GroupBox("Severity changes") {
                        VStack(alignment: .leading, spacing: 4) {
                            ForEach(diff.severityChanges) { c in
                                HStack {
                                    SeverityPill(severity: c.before.severity)
                                    Image(systemName: "arrow.right")
                                    SeverityPill(severity: c.after.severity)
                                    Text(c.after.title)
                                }
                            }
                        }
                        .frame(maxWidth: .infinity, alignment: .leading)
                    }
                }
                findingGroup("Resolved findings", diff.resolvedFindings, tint: .green)
                findingGroup("Persisting findings", diff.persistingFindings, tint: .secondary)
            }
            .padding(20)
        }
        .sheet(item: $selected) { f in
            VStack(spacing: 0) {
                FindingDetailView(finding: f)
                Divider()
                HStack { Spacer(); Button("Close") { selected = nil }.keyboardShortcut(.cancelAction) }.padding(10)
            }
            .frame(minWidth: 620, minHeight: 520)
        }
    }

    private var hasChanges: Bool {
        !(diff.newFindings.isEmpty && diff.resolvedFindings.isEmpty && diff.severityChanges.isEmpty
            && diff.metadataChanges.isEmpty && diff.addedPermissions.isEmpty && diff.removedPermissions.isEmpty
            && diff.addedEntitlements.isEmpty && diff.removedEntitlements.isEmpty
            && diff.addedLibraries.isEmpty && diff.removedLibraries.isEmpty && diff.changedLibraries.isEmpty)
    }

    private func stat(_ label: String, _ n: Int, _ color: Color) -> some View {
        VStack(alignment: .leading) {
            Text("\(n)").font(.system(size: 26, weight: .bold, design: .rounded)).foregroundStyle(color)
            Text(label).font(.caption).foregroundStyle(.secondary)
        }
        .frame(minWidth: 80, alignment: .leading)
    }

    @ViewBuilder
    private func findingGroup(_ title: String, _ items: [Finding], tint: Color) -> some View {
        if !items.isEmpty {
            GroupBox {
                VStack(alignment: .leading, spacing: 2) {
                    ForEach(items) { f in
                        Button { selected = f } label: {
                            FindingRow(finding: f).frame(maxWidth: .infinity, alignment: .leading).contentShape(Rectangle())
                        }
                        .buttonStyle(.plain)
                    }
                }
                .frame(maxWidth: .infinity, alignment: .leading)
            } label: {
                Text("\(title) (\(items.count))").foregroundStyle(tint)
            }
        }
    }
}
