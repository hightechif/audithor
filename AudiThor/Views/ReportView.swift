import SwiftUI

struct ReportView: View {
    @EnvironmentObject var model: AppModel
    let scan: ScanResult

    enum Tab: String, CaseIterable, Identifiable {
        case findings = "Findings", app = "App Details", notes = "Scan Notes"
        var id: String { rawValue }
    }

    @State private var tab: Tab = .findings
    @State private var severityFilter: Set<Severity> = Set(Severity.allCases)
    @State private var categoryFilter: MASVSCategory? = nil
    @State private var search = ""
    @State private var selectedID: String?

    var filtered: [Finding] {
        scan.sortedFindings.filter { f in
            severityFilter.contains(f.severity)
                && (categoryFilter == nil || f.category == categoryFilter)
                && (search.isEmpty || f.title.localizedCaseInsensitiveContains(search)
                    || f.ruleID.localizedCaseInsensitiveContains(search)
                    || f.masvsControl.localizedCaseInsensitiveContains(search)
                    || (f.cwe ?? "").localizedCaseInsensitiveContains(search)
                    || f.evidence.contains { $0.file.localizedCaseInsensitiveContains(search) })
        }
    }

    var body: some View {
        VStack(spacing: 0) {
            ReportHeader(scan: scan)
            DashboardView(scan: scan, severityFilter: $severityFilter, categoryFilter: $categoryFilter)
            Divider()
            Picker("", selection: $tab) {
                ForEach(Tab.allCases) { Text($0.rawValue).tag($0) }
            }
            .pickerStyle(.segmented)
            .labelsHidden()
            .frame(maxWidth: 420)
            .padding(.vertical, 8)

            switch tab {
            case .findings: findingsPane
            case .app: AppDetailsView(scan: scan)
            case .notes: ScanNotesView(scan: scan)
            }
        }
        .navigationTitle(scan.displayName)
        .toolbar {
            ToolbarItem {
                Menu {
                    ForEach(ExportFormat.allCases) { f in
                        Button("Export \(f.title)…") { model.export(scan, as: f) }
                    }
                } label: {
                    Label("Export", systemImage: "square.and.arrow.up")
                }
                .help("Export report as PDF, HTML or JSON")
            }
        }
    }

    private func clearFilters() {
        severityFilter = Set(Severity.allCases); categoryFilter = nil; search = ""
    }

    @ViewBuilder private var findingsPane: some View {
        if scan.findings.isEmpty {
            EmptyState("No issues found", systemImage: "checkmark.shield",
                       message: "None of AudiThor's checks matched. Static analysis can't prove an app is secure, so test it at runtime too.",
                       tint: .green)
        } else {
            findingsList
        }
    }

    private var findingsList: some View {
        HSplitView {
            VStack(spacing: 0) {
                HStack {
                    TextField("Filter findings, rules, CWE, files…", text: $search)
                        .textFieldStyle(.roundedBorder)
                    if severityFilter.count != Severity.allCases.count || categoryFilter != nil || !search.isEmpty {
                        Button("Clear Filters", action: clearFilters)
                    }
                }
                .padding(8)
                List(filtered, selection: $selectedID) { f in
                    FindingRow(finding: f).tag(f.id)
                }
                .listStyle(.inset)
                .overlay {
                    if filtered.isEmpty {
                        EmptyState("No findings match these filters", systemImage: "line.3.horizontal.decrease.circle",
                                   action: .init("Clear Filters", perform: clearFilters))
                    }
                }
            }
            .frame(minWidth: 300, idealWidth: 420)

            Group {
                if let f = filtered.first(where: { $0.id == selectedID }) {
                    FindingDetailView(finding: f)
                } else if filtered.isEmpty {
                    Color.clear // the list already explains why there is nothing to select
                } else {
                    EmptyState("Select a finding", systemImage: "list.bullet.rectangle",
                               message: "Details, evidence and remediation appear here.")
                }
            }
            .frame(minWidth: 320, maxWidth: .infinity, maxHeight: .infinity)
        }
        .onAppear { if selectedID == nil { selectedID = filtered.first?.id } }
    }
}

struct ReportHeader: View {
    let scan: ScanResult

    private var systemVersions: String {
        if let ios = scan.ios {
            let sdk = ios.sdkVersion.map { " · SDK \($0)" } ?? ""
            return "iOS \(ios.minimumOS ?? "?") or later\(sdk)"
        }
        return "minSdk \(scan.app.minSdk.map(String.init) ?? "?") · targetSdk \(scan.app.targetSdk.map(String.init) ?? "?")"
    }

    var body: some View {
        HStack(spacing: 16) {
            RiskGauge(score: scan.riskScore)
            VStack(alignment: .leading, spacing: 4) {
                HStack(spacing: 10) {
                    Text(scan.displayName).font(.title.weight(.semibold)).lineLimit(1).truncationMode(.middle)
                    PlatformBadge(platform: scan.targetPlatform)
                }
                Text(scan.app.packageName).font(.body.monospaced()).foregroundStyle(.secondary).textSelection(.enabled)
                    .lineLimit(1).truncationMode(.middle).help(scan.app.packageName)
                HStack(spacing: 12) {
                    Text("v\(scan.app.versionName ?? "?") (\(scan.app.versionCode ?? "?"))")
                    Text(systemVersions)
                    Text(ByteCountFormatter.string(fromByteCount: scan.input.fileSize, countStyle: .file))
                    Text(scan.startedAt.formatted(date: .abbreviated, time: .shortened))
                }
                .font(.callout).foregroundStyle(.secondary).lineLimit(1)
                HStack(spacing: 6) {
                    Text("SHA-256").font(.caption).foregroundStyle(.secondary)
                    Text(scan.input.sha256).font(.caption.monospaced()).textSelection(.enabled).lineLimit(1).truncationMode(.middle)
                    CopyButton(text: scan.input.sha256, label: "").labelStyle(.iconOnly).buttonStyle(.borderless)
                }
            }
            Spacer()
        }
        .padding(.horizontal, 20).padding(.top, 16)
    }
}

struct DashboardView: View {
    let scan: ScanResult
    @Binding var severityFilter: Set<Severity>
    @Binding var categoryFilter: MASVSCategory?

    /// Findings per MASVS area and severity; areas without findings are left out.
    private var areas: [(category: MASVSCategory, counts: [(severity: Severity, count: Int)], total: Int)] {
        MASVSCategory.allCases.compactMap { c in
            let found = scan.findings.filter { $0.category == c }
            guard !found.isEmpty else { return nil }
            let counts = Severity.allCases.map { s in (severity: s, count: found.filter { $0.severity == s }.count) }
            return (c, counts.filter { $0.count > 0 }, found.count)
        }
    }

    var body: some View {
        // The chart is dropped when the window is too narrow; the tiles carry the same totals.
        ViewThatFits(in: .horizontal) {
            HStack(alignment: .top, spacing: 20) {
                tiles
                VStack(alignment: .leading, spacing: 4) {
                    HStack {
                        Text("Findings by area").font(.caption).foregroundStyle(.secondary)
                        Spacer()
                        categoryMenu
                    }
                    chart
                }
                .frame(minWidth: 230, idealWidth: 230, maxWidth: 400)
            }
            VStack(alignment: .leading, spacing: 10) {
                tiles
                categoryMenu
            }
        }
        .frame(maxWidth: .infinity, alignment: .leading)
        .padding(.horizontal, 20).padding(.top, 16).padding(.bottom, 12)
    }

    private var tiles: some View {
        HStack(spacing: 10) {
            ForEach(Severity.allCases) { s in
                let n = scan.counts[s] ?? 0
                let active = severityFilter.contains(s)
                Button {
                    // Click: show only this severity; click again: show all.
                    severityFilter = (severityFilter == [s]) ? Set(Severity.allCases) : [s]
                } label: {
                    VStack(spacing: 2) {
                        Text("\(n)").font(.system(size: 24, weight: .bold, design: .rounded)).monospacedDigit()
                        Text(s.title).font(.caption).foregroundStyle(.secondary)
                    }
                    .frame(minWidth: 58, idealWidth: 58, maxWidth: 74, minHeight: 62, maxHeight: 62)
                    .background(RoundedRectangle(cornerRadius: 8).fill(s.color.opacity(active ? 0.16 : 0.04)))
                    .overlay(alignment: .top) {
                        RoundedRectangle(cornerRadius: 2).fill(s.color).frame(height: 3).padding(.horizontal, 8)
                    }
                }
                .buttonStyle(.plain)
                .opacity(active ? 1 : 0.5)
                .help("Show only \(s.title) findings")
                .accessibilityLabel("\(n) \(s.title) findings")
            }
        }
    }

    private var chart: some View {
        let areas = areas
        let longest = CGFloat(areas.map(\.total).max() ?? 1)
        return Grid(alignment: .leading, horizontalSpacing: 8, verticalSpacing: 3) {
            ForEach(areas, id: \.category) { area in
                GridRow {
                    Text(area.category.shortTitle).font(.caption2).foregroundStyle(.secondary)
                        .gridColumnAlignment(.trailing)
                    GeometryReader { g in
                        // No gaps: each capsule runs from the leading edge to the end of its segment, with
                        // earlier ones on top, so every segment keeps a rounded end over the next one.
                        ZStack(alignment: .leading) {
                            ForEach(Array(area.counts.enumerated()).reversed(), id: \.element.severity) { i, item in
                                let end = area.counts[...i].reduce(0) { $0 + $1.count }
                                Capsule().fill(item.severity.color)
                                    .frame(width: g.size.width * CGFloat(end) / longest)
                            }
                        }
                        .frame(maxHeight: .infinity)
                    }
                    .frame(height: 8)
                    Text("\(area.total)").font(.caption2).monospacedDigit().foregroundStyle(.secondary)
                }
                .accessibilityElement(children: .ignore)
                .accessibilityLabel("\(area.category.shortTitle): " + area.counts.map { "\($0.count) \($0.severity.title)" }.joined(separator: ", "))
            }
        }
    }

    private var categoryMenu: some View {
        Menu {
            Button("All categories") { categoryFilter = nil }
            Divider()
            ForEach(MASVSCategory.allCases) { c in
                Button(c.rawValue) { categoryFilter = c }
            }
        } label: {
            Text(categoryFilter?.rawValue ?? "All MASVS").font(.caption)
        }
        .menuStyle(.borderlessButton)
        .fixedSize()
    }
}

struct FindingRow: View {
    let finding: Finding

    var body: some View {
        HStack(alignment: .top, spacing: 8) {
            Image(systemName: finding.severity.symbol).foregroundStyle(finding.severity.color)
                .frame(width: 16).padding(.top, 2)
            VStack(alignment: .leading, spacing: 2) {
                Text(finding.title).lineLimit(2)
                HStack(spacing: 6) {
                    Text(finding.masvsControl)
                    if let cwe = finding.cwe { Text(cwe) }
                    if finding.occurrenceCount > 1 { Text("×\(finding.occurrenceCount)") }
                }
                .font(.caption.monospaced()).foregroundStyle(.secondary)
            }
        }
        .padding(.vertical, 3)
    }
}

struct FindingDetailView: View {
    let finding: Finding

    var body: some View {
        ScrollView {
            VStack(alignment: .leading, spacing: 16) {
                HStack(spacing: 8) {
                    SeverityPill(severity: finding.severity)
                    Text(finding.category.rawValue).font(.caption.monospaced()).foregroundStyle(.secondary)
                    Spacer()
                    Text(finding.ruleID).font(.caption.monospaced()).foregroundStyle(.tertiary).textSelection(.enabled)
                }
                Text(finding.title).font(.title3.weight(.semibold)).textSelection(.enabled)
                Text(finding.description).textSelection(.enabled).fixedSize(horizontal: false, vertical: true)

                section("References") {
                    VStack(alignment: .leading, spacing: 4) {
                        refRow("MASVS", finding.masvsControl, finding.category.referenceURL)
                        if let m = finding.mastgReference {
                            refRow("MASTG", m, URL(string: "https://mas.owasp.org/MASTG/tests/"))
                        }
                        if let c = finding.cwe { refRow("CWE", c, finding.cweURL) }
                    }
                }

                section("Evidence (\(finding.occurrenceCount))") {
                    VStack(alignment: .leading, spacing: 8) {
                        ForEach(Array(finding.evidence.enumerated()), id: \.offset) { _, e in
                            VStack(alignment: .leading, spacing: 3) {
                                HStack {
                                    Image(systemName: "doc.text").foregroundStyle(.secondary)
                                    Text(e.locationLabel).font(.caption.monospaced()).textSelection(.enabled)
                                }
                                if let s = e.snippet, !s.isEmpty {
                                    Text(s)
                                        .font(.system(.callout, design: .monospaced))
                                        .textSelection(.enabled)
                                        .frame(maxWidth: .infinity, alignment: .leading)
                                        .padding(8)
                                        .background(RoundedRectangle(cornerRadius: 6).fill(Color.secondary.opacity(0.08)))
                                }
                            }
                        }
                        if finding.occurrenceCount > finding.evidence.count {
                            Text("\(finding.occurrenceCount - finding.evidence.count) more occurrence(s) not shown (limit set in Settings).")
                                .font(.caption).foregroundStyle(.secondary)
                        }
                    }
                }

                section("Remediation") {
                    Text(finding.remediation).textSelection(.enabled).fixedSize(horizontal: false, vertical: true)
                }
            }
            .padding(20)
            .frame(maxWidth: .infinity, alignment: .leading)
        }
    }

    @ViewBuilder
    private func section<C: View>(_ title: String, @ViewBuilder content: () -> C) -> some View {
        VStack(alignment: .leading, spacing: 6) {
            Text(title).font(.headline)
            content()
        }
    }

    private func refRow(_ label: String, _ value: String, _ url: URL?) -> some View {
        HStack(alignment: .firstTextBaseline, spacing: 8) {
            Text(label).font(.caption.weight(.semibold)).foregroundStyle(.secondary).frame(width: 50, alignment: .leading)
            if let url { Link(destination: url) { Text(value).multilineTextAlignment(.leading) } } else { Text(value) }
        }
    }
}
