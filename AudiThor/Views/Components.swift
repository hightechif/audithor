import SwiftUI

extension Severity {
    var color: Color {
        switch self {
        case .critical: return Color(red: 0.62, green: 0.08, blue: 0.12)
        case .high: return Color(red: 0.86, green: 0.27, blue: 0.18)
        case .medium: return Color(red: 0.90, green: 0.58, blue: 0.0)
        case .low: return Color(red: 0.23, green: 0.48, blue: 0.84)
        case .info: return .gray
        }
    }

    var symbol: String {
        switch self {
        case .critical: return "exclamationmark.octagon.fill"
        case .high: return "exclamationmark.triangle.fill"
        case .medium: return "exclamationmark.circle.fill"
        case .low: return "info.circle.fill"
        case .info: return "circle.fill"
        }
    }
}

struct SeverityPill: View {
    let severity: Severity

    var body: some View {
        Text(severity.title.uppercased())
            .font(.system(size: 10, weight: .bold))
            .foregroundStyle(.white)
            .padding(.horizontal, 7).padding(.vertical, 2)
            .background(Capsule().fill(severity.color))
            .accessibilityLabel("\(severity.title) severity")
    }
}

extension Platform {
    /// The platform's logo, as a symbol that scales with the font.
    var icon: Image {
        switch self {
        case .ios: return Image(systemName: "apple.logo")
        case .android: return Image("android") // custom symbol; SF Symbols has no Android logo
        }
    }

    /// The logo's own colour; Apple's takes the colour of the text around it.
    var iconColor: Color? { self == .android ? Color(red: 0.663, green: 0.757, blue: 0.278) : nil }
}

/// The platform's logo in its own colour.
struct PlatformIcon: View {
    let platform: Platform

    var body: some View {
        if let color = platform.iconColor {
            platform.icon.foregroundStyle(color)
        } else {
            platform.icon
        }
    }
}

/// Names a platform. Only the logo has colour: the rest is kept for severity.
struct PlatformBadge: View {
    let platform: Platform

    var body: some View {
        Label { Text(platform.title) } icon: { PlatformIcon(platform: platform) }
            .font(.caption.weight(.medium))
            .foregroundStyle(.secondary)
            .padding(.horizontal, 8).padding(.vertical, 3)
            .background(Capsule().fill(Color.secondary.opacity(0.12)))
            .fixedSize()
            .accessibilityElement(children: .ignore)
            .accessibilityLabel("Platform: \(platform.title)")
    }
}

/// A count in a circle, which widens into a capsule for longer numbers.
struct CountBadge: View {
    let count: Int

    var body: some View {
        Text("\(count)")
            .font(.caption2.weight(.semibold)).monospacedDigit()
            .foregroundStyle(.secondary)
            .padding(.horizontal, 5)
            .frame(minWidth: 17, minHeight: 17)
            .background(Capsule().fill(Color.secondary.opacity(0.2)))
            .fixedSize()
    }
}

/// A titled card that says "None found" instead of showing nothing.
struct DetailCard<Content: View>: View {
    let title: String
    var isEmpty = false
    @ViewBuilder var content: () -> Content

    var body: some View {
        GroupBox(title) {
            Group {
                if isEmpty {
                    EmptyState("None found", systemImage: "minus.circle", style: .inline)
                } else {
                    content()
                }
            }
            .frame(maxWidth: .infinity, alignment: .leading)
            .padding(4)
        }
    }
}

struct RiskBadge: View {
    let score: Int
    var compact = false

    var color: Color {
        switch score {
        case 0..<15: return .green
        case 15..<40: return .yellow
        case 40..<70: return .orange
        default: return .red
        }
    }

    var body: some View {
        Text("\(score)")
            .font(.system(size: compact ? 11 : 14, weight: .bold, design: .rounded))
            .monospacedDigit()
            .frame(width: compact ? 28 : 40, height: compact ? 20 : 26)
            .background(RoundedRectangle(cornerRadius: 5).fill(color.opacity(0.25)))
            .overlay(RoundedRectangle(cornerRadius: 5).stroke(color, lineWidth: 1))
            .accessibilityLabel("Risk score \(score)")
    }
}

struct RiskGauge: View {
    let score: Int

    var body: some View {
        ZStack {
            Circle().stroke(Color.secondary.opacity(0.2), lineWidth: 9)
            Circle()
                .trim(from: 0, to: CGFloat(score) / 100)
                .stroke(AngularGradient(colors: [.green, .yellow, .orange, .red], center: .center,
                                        startAngle: .degrees(0), endAngle: .degrees(360 * Double(max(score, 1)) / 100)),
                        style: StrokeStyle(lineWidth: 9, lineCap: .round))
                .rotationEffect(.degrees(-90))
            VStack(spacing: 0) {
                CountingText(score).font(.system(size: 28, weight: .bold, design: .rounded)).monospacedDigit()
                Text(ScanResult.riskLabel(for: score)).font(.caption).foregroundStyle(.secondary)
                    .contentTransition(.identity)
            }
        }
        // The stroke is centred on the circle, so inset by half of it to stay inside the frame.
        .padding(4.5)
        // Matches the height of the report header's text column.
        .frame(width: 92, height: 92)
        .accessibilityElement(children: .ignore)
        .accessibilityLabel("Overall risk \(score) of 100, \(ScanResult.riskLabel(for: score))")
    }
}

/// An integer that counts up or down to its new value when the change is animated.
struct CountingText: View, Animatable {
    private var value: Double
    init(_ value: Int) { self.value = Double(value) }

    var animatableData: Double {
        get { value }
        set { value = newValue }
    }

    var body: some View {
        Text("\(Int(value.rounded()))")
    }
}

private struct ChartAnimation<V: Equatable>: ViewModifier {
    @Environment(\.accessibilityReduceMotion) private var reduceMotion
    let value: V

    func body(content: Content) -> some View {
        content.animation(reduceMotion ? nil : .smooth(duration: 0.6), value: value)
    }
}

extension View {
    /// Animates dashboard changes tied to `value`, unless Reduce Motion is on.
    func chartAnimation<V: Equatable>(value: V) -> some View {
        modifier(ChartAnimation(value: value))
    }
}

struct CopyButton: View {
    let text: String
    var label = "Copy"
    @State private var copied = false

    var body: some View {
        Button {
            NSPasteboard.general.clearContents()
            NSPasteboard.general.setString(text, forType: .string)
            copied = true
            DispatchQueue.main.asyncAfter(deadline: .now() + 1.2) { copied = false }
        } label: {
            Label(copied ? "Copied" : label, systemImage: copied ? "checkmark" : "doc.on.doc")
        }
        .help("Copy to clipboard")
    }
}

/// Simple flow layout for chips (macOS 13 `Layout`).
struct FlowLayout: Layout {
    var spacing: CGFloat = 6

    func sizeThatFits(proposal: ProposedViewSize, subviews: Subviews, cache: inout ()) -> CGSize {
        let width = proposal.width ?? .infinity
        var x: CGFloat = 0, y: CGFloat = 0, rowHeight: CGFloat = 0, maxX: CGFloat = 0
        for v in subviews {
            let s = v.sizeThatFits(.unspecified)
            if x + s.width > width, x > 0 { x = 0; y += rowHeight + spacing; rowHeight = 0 }
            x += s.width + spacing
            maxX = max(maxX, x)
            rowHeight = max(rowHeight, s.height)
        }
        return CGSize(width: min(maxX, width), height: y + rowHeight)
    }

    func placeSubviews(in bounds: CGRect, proposal: ProposedViewSize, subviews: Subviews, cache: inout ()) {
        var x = bounds.minX, y = bounds.minY, rowHeight: CGFloat = 0
        for v in subviews {
            let s = v.sizeThatFits(.unspecified)
            if x + s.width > bounds.maxX, x > bounds.minX { x = bounds.minX; y += rowHeight + spacing; rowHeight = 0 }
            v.place(at: CGPoint(x: x, y: y), proposal: ProposedViewSize(s))
            x += s.width + spacing
            rowHeight = max(rowHeight, s.height)
        }
    }
}
