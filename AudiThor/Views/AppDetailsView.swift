import SwiftUI

struct AppDetailsView: View {
    let scan: ScanResult

    var body: some View {
        ScrollView {
            VStack(alignment: .leading, spacing: 20) {
                if let ios = scan.ios {
                    IOSDetails(scan: scan, ios: ios)
                } else {
                    AndroidDetails(scan: scan)
                }
                DetailCard(title: "Third-party SDKs (\(scan.libraries.count))", isEmpty: scan.libraries.isEmpty) {
                    Table(scan.libraries) {
                        TableColumn("Name", value: \.displayName)
                        TableColumn("Coordinate") { Text($0.coordinate).font(.caption.monospaced()).textSelection(.enabled) }
                        TableColumn("Version") { Text($0.version ?? "—") }.width(90)
                        TableColumn("Detected via") { Text($0.source).font(.caption).foregroundStyle(.secondary).help($0.source) }
                    }
                    .fittedTableHeight(rows: scan.libraries.count)
                }
            }
            .padding(20)
        }
    }
}

// MARK: - Android

private struct AndroidDetails: View {
    let scan: ScanResult

    var body: some View {
        DetailCard(title: "Signature") {
            VStack(alignment: .leading, spacing: 6) {
                HStack(spacing: 14) {
                    ForEach(scan.signature.schemes.keys.sorted(), id: \.self) { k in
                        let on = scan.signature.schemes[k] ?? false
                        Label(k, systemImage: on ? "checkmark.seal.fill" : "xmark.seal")
                            .foregroundStyle(on ? .green : .secondary)
                    }
                    Spacer()
                    if let v = scan.signature.verified {
                        Text(v ? "Verified by apksigner" : "Verification FAILED")
                            .foregroundStyle(v ? Color.secondary : Color.red)
                    } else {
                        Text("Not cryptographically verified (\(scan.signature.source))").foregroundStyle(.secondary)
                    }
                }
                CertificateList(certificates: scan.signature.certificates)
            }
        }

        DetailCard(title: "Permissions (\(scan.app.permissions.count))", isEmpty: scan.app.permissions.isEmpty) {
            VStack(alignment: .leading, spacing: 3) {
                ForEach(scan.app.permissions, id: \.self) { p in
                    let short = p.components(separatedBy: ".").last ?? p
                    HStack {
                        Text(p).font(.callout.monospaced()).textSelection(.enabled)
                        if ManifestChecks.highRiskPermissions.contains(short) {
                            Text("high-risk").font(.caption2.bold()).foregroundStyle(.red)
                        } else if ManifestChecks.dangerousPermissions.contains(short) {
                            Text("dangerous").font(.caption2.bold()).foregroundStyle(.orange)
                        }
                    }
                }
            }
        }

        DetailCard(title: "Components (\(scan.app.components.count), \(scan.app.components.filter(\.exported).count) exported)",
                   isEmpty: scan.app.components.isEmpty) {
            Table(scan.app.components.sorted { ($0.exported ? 0 : 1, $0.name) < ($1.exported ? 0 : 1, $1.name) }) {
                TableColumn("Type") { Text($0.kind.rawValue) }.width(90)
                TableColumn("Name") { Text($0.name).font(.callout.monospaced()).textSelection(.enabled) }
                TableColumn("Exported") { c in
                    Text(c.exported ? (c.exportedExplicit ? "yes" : "yes (implicit)") : "no")
                        .foregroundStyle(c.exported && c.permission == nil ? .orange : .primary)
                }.width(110)
                TableColumn("Permission") { Text($0.permission ?? "—").font(.caption.monospaced()) }
            }
            .fittedTableHeight(rows: scan.app.components.count)
        }
    }
}

// MARK: - iOS

private struct IOSDetails: View {
    let scan: ScanResult
    let ios: IOSInfo

    private var isApp: Bool { ios.kind == .app }

    var body: some View {
        DetailCard(title: "Build") {
            VStack(alignment: .leading, spacing: 6) {
                KeyValueRow("Bundle ID", scan.app.packageName, mono: true)
                KeyValueRow("Minimum iOS", ios.minimumOS ?? "Unknown")
                KeyValueRow("Built with SDK", ios.sdkVersion ?? "Unknown")
                KeyValueRow("Privacy manifest", ios.hasPrivacyManifest ? "Included" : "Not included")
                if let slice = ios.analysedSlice { KeyValueRow("Analysed build", slice, mono: true) }
                if !ios.otherSlices.isEmpty {
                    KeyValueRow("Not analysed", ios.otherSlices.joined(separator: ", "), mono: true)
                }
            }
        }

        DetailCard(title: "Signature") {
            VStack(alignment: .leading, spacing: 6) {
                switch scan.signature.verified {
                case true?: Label("Valid code signature", systemImage: "checkmark.seal.fill").foregroundStyle(.green)
                case false?: Label("Signature verification failed", systemImage: "xmark.seal.fill").foregroundStyle(.red)
                case nil: Label(scan.signature.source == "none" ? "Not signed" : "Signed, not verified", systemImage: "seal")
                    .foregroundStyle(.secondary)
                }
                CertificateList(certificates: scan.signature.certificates)
            }
        }

        // Entitlements, URL schemes and extensions belong to apps, so they are left out for an XCFramework.
        if isApp {
            keyValueCard("Entitlements", ios.entitlements)
            keyValueCard("Usage descriptions", ios.usageDescriptions)
            DetailCard(title: "URL schemes (\(ios.urlSchemes.count))", isEmpty: ios.urlSchemes.isEmpty) {
                VStack(alignment: .leading, spacing: 3) {
                    ForEach(ios.urlSchemes, id: \.self) {
                        Text("\($0)://").font(.callout.monospaced()).textSelection(.enabled)
                    }
                }
            }
            DetailCard(title: "Extensions (\(ios.extensions.count))", isEmpty: ios.extensions.isEmpty) {
                Table(ios.extensions) {
                    TableColumn("Name", value: \.name)
                    TableColumn("Type") { Text($0.kind).font(.caption.monospaced()).help($0.kind) }
                    TableColumn("Bundle ID") { Text($0.bundleIdentifier).font(.caption.monospaced()).textSelection(.enabled) }
                }
                .fittedTableHeight(rows: ios.extensions.count)
            }
        }

        DetailCard(title: "Binaries (\(ios.binaries.count))", isEmpty: ios.binaries.isEmpty) {
            Table(ios.binaries) {
                TableColumn("Path") {
                    Text($0.path).font(.caption.monospaced()).truncationMode(.middle).textSelection(.enabled).help($0.path)
                }
                TableColumn("Type") { Text($0.role.rawValue + ($0.isStatic ? " (static)" : "")) }.width(min: 80, ideal: 100)
                TableColumn("PIE") { state($0.pie) }.width(44)
                TableColumn("Canary") { state($0.stackCanary) }.width(54)
                TableColumn("ARC") { state($0.arc) }.width(44)
                TableColumn("Signed") { state($0.signed) }.width(50)
                TableColumn("Symbols") { Text($0.localSymbols == 0 ? "stripped" : "\($0.localSymbols)").monospacedDigit() }.width(70)
            }
            .fittedTableHeight(rows: ios.binaries.count)
        }
    }

    private func keyValueCard(_ title: String, _ values: [String: String]) -> some View {
        DetailCard(title: "\(title) (\(values.count))", isEmpty: values.isEmpty) {
            VStack(alignment: .leading, spacing: 8) {
                ForEach(values.sorted { $0.key < $1.key }, id: \.key) { key, value in
                    VStack(alignment: .leading, spacing: 1) {
                        Text(key).font(.callout.monospaced())
                        Text(value.isEmpty ? "Empty" : value).font(.callout).foregroundStyle(.secondary)
                    }
                    .textSelection(.enabled)
                }
            }
        }
    }

    private func state(_ value: Bool?) -> some View {
        Text(value.map { $0 ? "yes" : "no" } ?? "—").foregroundStyle(value == false ? .primary : .secondary)
    }
}

// MARK: - Shared pieces

private struct CertificateList: View {
    let certificates: [SignerCertificate]

    var body: some View {
        if certificates.isEmpty {
            EmptyState("No signing certificates found", systemImage: "minus.circle", style: .inline)
        }
        ForEach(Array(certificates.enumerated()), id: \.offset) { _, c in
            Divider()
            KeyValueRow("Subject", c.subject)
            if let i = c.issuer, i != c.subject { KeyValueRow("Issuer", i) }
            if let a = c.signatureAlgorithm { KeyValueRow("Signature alg.", a) }
            KeyValueRow("Key", "\(c.keyAlgorithm ?? "?") \(c.keySize.map { "\($0)-bit" } ?? "")")
            if let nb = c.notBefore, let na = c.notAfter {
                KeyValueRow("Validity", "\(nb.formatted(date: .abbreviated, time: .omitted)) → \(na.formatted(date: .abbreviated, time: .omitted))")
            }
            if let sha = c.sha256 { KeyValueRow("SHA-256", sha, mono: true) }
        }
    }
}

private struct KeyValueRow: View {
    let key: String
    let value: String
    let mono: Bool

    init(_ key: String, _ value: String, mono: Bool = false) {
        self.key = key
        self.value = value
        self.mono = mono
    }

    var body: some View {
        HStack(alignment: .firstTextBaseline) {
            Text(key).foregroundStyle(.secondary).frame(width: 110, alignment: .leading)
            Text(value).font(mono ? .caption.monospaced() : .callout).textSelection(.enabled)
        }
    }
}

private extension View {
    /// Tables scroll on their own, so inside a scroll view they need a height: enough for the
    /// rows, up to a limit.
    func fittedTableHeight(rows: Int) -> some View {
        frame(height: min(CGFloat(rows) * 24 + 40, 360))
    }
}

struct ScanNotesView: View {
    let scan: ScanResult

    var body: some View {
        ScrollView {
            VStack(alignment: .leading, spacing: 16) {
                GroupBox("Scan") {
                    VStack(alignment: .leading, spacing: 4) {
                        Text("Duration: \(String(format: "%.1f", scan.durationSeconds)) s")
                        Text("Input: \(scan.input.fileName) (\(scan.input.containerType))")
                        if !scan.input.bundledAPKs.isEmpty {
                            Text("\(scan.input.containerType == "xcframework" ? "Builds inside" : "Bundle contents"): \(scan.input.bundledAPKs.joined(separator: ", "))")
                        }
                        Text("CVE matching: \(CVEMode(rawValue: scan.cveMode)?.title ?? scan.cveMode)")
                    }
                    .frame(maxWidth: .infinity, alignment: .leading)
                }
                GroupBox("Warnings & notes") {
                    VStack(alignment: .leading, spacing: 4) {
                        ForEach(scan.warnings, id: \.self) { w in
                            Label(w, systemImage: "info.circle").textSelection(.enabled)
                        }
                    }
                    .frame(maxWidth: .infinity, alignment: .leading)
                }
                GroupBox("Tool versions") {
                    VStack(alignment: .leading, spacing: 4) {
                        ForEach(scan.tools, id: \.name) { t in
                            Text("\(t.name)  \(t.version ?? "?")  —  \(t.path ?? "")").font(.caption.monospaced())
                        }
                    }
                    .frame(maxWidth: .infinity, alignment: .leading)
                }
                if let raw = scan.signature.rawOutput, !raw.isEmpty {
                    GroupBox("\(scan.targetPlatform == .ios ? "codesign" : "apksigner") output") {
                        Text(raw).font(.caption.monospaced()).textSelection(.enabled)
                            .frame(maxWidth: .infinity, alignment: .leading)
                    }
                }
            }
            .padding(20)
        }
    }
}
