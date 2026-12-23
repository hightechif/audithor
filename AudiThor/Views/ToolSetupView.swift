import SwiftUI

struct ToolSetupView: View {
    @EnvironmentObject var model: AppModel

    private var brewInstalled: Bool {
        FileManager.default.isExecutableFile(atPath: "/opt/homebrew/bin/brew")
            || FileManager.default.isExecutableFile(atPath: "/usr/local/bin/brew")
    }

    var body: some View {
        ScrollView {
            VStack(alignment: .leading, spacing: 24) {
                HStack(alignment: .top) {
                    VStack(alignment: .leading, spacing: 4) {
                        Text("Analysis Tools").font(.title2.weight(.semibold))
                        Text("Each platform only needs its own tools. AudiThor never downloads anything: install what's missing, then re-check.")
                            .foregroundStyle(.secondary)
                    }
                    Spacer()
                    Button {
                        Task { await model.refreshTools() }
                    } label: {
                        if model.isDetectingTools { ProgressView().controlSize(.small) } else { Label("Re-check", systemImage: "arrow.clockwise") }
                    }
                    .disabled(model.isDetectingTools)
                }

                if let tools = model.tools {
                    ForEach(Platform.allCases) { p in
                        ToolGroup(title: p.title, platform: p,
                                  tools: ExternalTool.allCases.filter { $0.platforms == [p] },
                                  environment: tools, readyText: "Ready to scan",
                                  needsHomebrew: p == .android && !brewInstalled)
                    }
                    ToolGroup(title: "Shared", platform: nil,
                              tools: ExternalTool.allCases.filter { $0.platforms.count > 1 },
                              environment: tools, readyText: "Ready", needsHomebrew: false)

                    DisclosureGroup("Search paths") {
                        Text(tools.searchPaths.joined(separator: "\n"))
                            .font(.caption.monospaced()).foregroundStyle(.secondary).textSelection(.enabled)
                            .frame(maxWidth: .infinity, alignment: .leading)
                            .padding(.top, 6)
                    }
                } else {
                    ProgressView("Detecting tools…").frame(maxWidth: .infinity).padding(40)
                }
            }
            .padding(24)
            .frame(maxWidth: 820, alignment: .leading)
            .frame(maxWidth: .infinity)
        }
        .navigationTitle("Tool Setup")
    }
}

/// One platform's tools, with its own status and install commands.
private struct ToolGroup: View {
    let title: String
    /// Nil for tools both platforms use.
    let platform: Platform?
    let tools: [ExternalTool]
    let environment: ToolEnvironment
    let readyText: String
    let needsHomebrew: Bool

    private var missing: [ExternalTool] { tools.filter { !environment.has($0) } }
    private var missingRequired: [ExternalTool] { missing.filter(\.isRequired) }

    private var status: (text: String, symbol: String, color: Color) {
        if !missingRequired.isEmpty {
            return ("\(missingRequired.count) required missing", "xmark.octagon.fill", .red)
        }
        if !missing.isEmpty { return ("\(readyText) · \(missing.count) optional missing", "checkmark.circle", .green) }
        return (readyText, "checkmark.circle.fill", .green)
    }

    private var installScript: String {
        var cmds: [String] = []
        if missing.contains(where: \.isDeveloperTool) { cmds.append("xcode-select --install") }
        if missing.contains(.java) || missing.contains(.keytool) { cmds.append("brew install --cask temurin") }
        let formulae = missing.filter { $0 == .apktool || $0 == .jadx }.map(\.rawValue)
        if !formulae.isEmpty { cmds.append("brew install \(formulae.joined(separator: " "))") }
        if missing.contains(.aapt2) || missing.contains(.apksigner) {
            cmds.append("brew install --cask android-commandlinetools")
            cmds.append("sdkmanager \"build-tools;35.0.0\"")
        }
        return cmds.joined(separator: "\n")
    }

    var body: some View {
        VStack(alignment: .leading, spacing: 10) {
            HStack {
                Label {
                    Text(title)
                } icon: {
                    if let platform { PlatformIcon(platform: platform) } else { Image(systemName: "square.on.square") }
                }
                .font(.title3.weight(.semibold))
                    .accessibilityAddTraits(.isHeader)
                Spacer()
                Label {
                    Text(status.text)
                } icon: {
                    Image(systemName: status.symbol).foregroundStyle(status.color)
                }
                .font(.callout)
            }

            VStack(spacing: 0) {
                ForEach(tools) { tool in
                    if tool != tools.first { Divider().padding(.leading, 44) }
                    ToolRow(status: environment.statuses[tool] ?? ToolStatus(tool: tool))
                }
            }
            .background(RoundedRectangle(cornerRadius: 10).fill(Color.secondary.opacity(0.06)))

            if !installScript.isEmpty { install }
        }
    }

    private var install: some View {
        GroupBox("Install missing tools (run in Terminal)") {
            VStack(alignment: .leading, spacing: 8) {
                if needsHomebrew {
                    HStack {
                        Label("These commands need Homebrew, which isn't installed.", systemImage: "exclamationmark.triangle")
                            .foregroundStyle(.orange)
                        Link("Open brew.sh", destination: URL(string: "https://brew.sh")!)
                    }
                    .font(.callout)
                }
                Text(installScript)
                    .font(.system(.body, design: .monospaced))
                    .textSelection(.enabled)
                    .frame(maxWidth: .infinity, alignment: .leading)
                    .padding(10)
                    .background(RoundedRectangle(cornerRadius: 6).fill(Color.secondary.opacity(0.10)))
                HStack {
                    CopyButton(text: installScript, label: "Copy commands")
                    Spacer()
                    if installScript.contains("sdkmanager") {
                        Text("`sdkmanager` is installed by android-commandlinetools; accept the SDK licences when prompted.")
                            .font(.caption).foregroundStyle(.secondary)
                    }
                }
            }
            .padding(4)
        }
    }
}

extension ToolStatus {
    init(tool: ExternalTool) { self.init(tool: tool, path: nil, version: nil) }
}

struct ToolRow: View {
    let status: ToolStatus

    var body: some View {
        HStack(alignment: .top, spacing: 12) {
            Image(systemName: status.isAvailable ? "checkmark.circle.fill" : (status.tool.isRequired ? "xmark.octagon.fill" : "minus.circle"))
                .foregroundStyle(status.isAvailable ? .green : (status.tool.isRequired ? .red : .orange))
                .font(.title3)
            VStack(alignment: .leading, spacing: 2) {
                HStack {
                    Text(status.tool.displayName).bold()
                    Text(status.tool.isRequired ? "required" : "optional")
                        .font(.caption2).padding(.horizontal, 5).padding(.vertical, 1)
                        .background(Capsule().fill(Color.secondary.opacity(0.15)))
                    if let v = status.version { Text(v).font(.caption.monospaced()).foregroundStyle(.secondary) }
                }
                Text(status.tool.purpose).font(.callout).foregroundStyle(.secondary)
                if let p = status.path {
                    Text(p.path).font(.caption.monospaced()).foregroundStyle(.tertiary).textSelection(.enabled)
                        .lineLimit(1).truncationMode(.middle).help(p.path)
                } else {
                    Text(status.tool.installHint).font(.caption.monospaced()).textSelection(.enabled)
                }
            }
            Spacer()
        }
        .padding(12)
    }
}
