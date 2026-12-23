import SwiftUI

struct NewScanView: View {
    var body: some View {
        ScrollView {
            VStack(spacing: 20) {
                // Side by side when both fit, stacked in a narrow window.
                ViewThatFits(in: .horizontal) {
                    HStack(alignment: .top, spacing: 20) { cards }
                    VStack(spacing: 20) { cards }
                }
            }
            .frame(maxWidth: 960)
            .padding(28)
            .frame(maxWidth: .infinity)
        }
        // Pinned to the bottom of the window; the cards scroll above it.
        .safeAreaInset(edge: .bottom, spacing: 0) {
            Label("Files are only read, never modified. All analysis runs on this Mac.", systemImage: "lock.shield")
                .font(.callout).foregroundStyle(.secondary)
                .frame(maxWidth: .infinity)
                .padding(.horizontal, 20).padding(.vertical, 12)
                .background(.background)
        }
        .navigationTitle("New Scan")
    }

    @ViewBuilder private var cards: some View {
        ForEach(Platform.allCases) { PlatformScanCard(platform: $0) }
    }
}

/// Drop zone, file button and list of checks for one platform.
private struct PlatformScanCard: View {
    @EnvironmentObject var model: AppModel
    let platform: Platform
    @State private var isTargeted = false

    private var missing: [ExternalTool] { model.missingTools(for: platform) }

    private var checks: [(symbol: String, text: String)] {
        switch platform {
        case .ios: return [
            ("doc.text", "Info.plist and App Transport Security"),
            ("signature", "Entitlements and code signing"),
            ("shield.lefthalf.filled", "Binary hardening"),
            ("lock", "Weak crypto and risky APIs"),
            ("key", "Secrets, private keys and URLs"),
            ("shippingbox", "Embedded and linked SDKs"),
        ]
        case .android: return [
            ("doc.text", "Manifest and exported components"),
            ("network", "Network security and TLS validation"),
            ("lock", "Storage, crypto and logging"),
            ("globe", "WebViews"),
            ("key", "Secrets and URLs"),
            ("signature", "Signing and SDK inventory"),
        ]
        }
    }

    var body: some View {
        VStack(alignment: .leading, spacing: 16) {
            dropZone
            VStack(alignment: .leading, spacing: 8) {
                Text("What gets checked").font(.headline)
                ForEach(checks, id: \.text) { check in
                    Label {
                        Text(check.text)
                    } icon: {
                        Image(systemName: check.symbol).foregroundStyle(.secondary).frame(width: 18)
                    }
                    .font(.callout)
                }
            }
            .padding(.horizontal, 6)
        }
        .frame(minWidth: 280, idealWidth: 310, maxWidth: .infinity, alignment: .leading)
    }

    private var dropZone: some View {
        VStack(spacing: 10) {
            platform.icon
                .font(.system(size: 40, weight: .light))
                .foregroundStyle(isTargeted ? Color.accentColor : platform.iconColor ?? .secondary)
                .frame(height: 48)
                .accessibilityHidden(true)
            Text(platform.title).font(.title2.weight(.semibold))
            Text(isTargeted ? "Release to scan" : "Drop an \(platform.inputName) here")
                .foregroundStyle(.secondary)
            Text(platform.fileExtensions.map { "." + $0 }.joined(separator: " · "))
                .font(.callout.monospaced()).foregroundStyle(.secondary)
            controls.padding(.top, 6)
            Text(platform == .ios ? "Use an IPA exported from Xcode. App Store downloads are encrypted." : "Bundles are scanned through their base APK.")
                .font(.caption).foregroundStyle(.secondary).multilineTextAlignment(.center)
                .lineLimit(2, reservesSpace: true) // keeps both cards aligned when only one wraps
        }
        .padding(20)
        .frame(maxWidth: .infinity, minHeight: 280)
        .background(RoundedRectangle(cornerRadius: 14)
            .fill(isTargeted ? Color.accentColor.opacity(0.10) : Color.secondary.opacity(0.05)))
        .overlay(RoundedRectangle(cornerRadius: 14)
            .strokeBorder(isTargeted ? Color.accentColor : Color.secondary.opacity(0.35),
                          style: StrokeStyle(lineWidth: isTargeted ? 2.5 : 1.5, dash: isTargeted ? [] : [7, 5])))
        .contentShape(RoundedRectangle(cornerRadius: 14))
        .animation(.easeOut(duration: 0.15), value: isTargeted)
        // Either zone accepts either platform: the scan follows the file's real type.
        .dropDestination(for: URL.self) { urls, _ in
            guard let url = urls.first else { return false }
            model.startScan(url)
            return true
        } isTargeted: { isTargeted = $0 }
        .accessibilityElement(children: .contain)
        .accessibilityLabel(platform == .ios ? "Drop zone for iOS builds" : "Drop zone for Android packages")
    }

    @ViewBuilder private var controls: some View {
        if model.tools == nil {
            ProgressView("Checking tools…").controlSize(.small)
        } else if missing.isEmpty {
            Button("Choose File…") { model.chooseAndScan(platform) }
                .controlSize(.large)
                .buttonStyle(.borderedProminent)
                .accessibilityLabel("Choose \(platform.title) File…")
        } else {
            VStack(spacing: 8) {
                Label("Needs \(missing.map(\.displayName).formatted(.list(type: .and)))",
                      systemImage: "exclamationmark.triangle.fill")
                    .font(.callout).foregroundStyle(.orange).multilineTextAlignment(.center)
                Button("Open Tool Setup") { model.selection = .tools }.controlSize(.large)
            }
        }
    }
}
