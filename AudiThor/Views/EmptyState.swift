import SwiftUI

/// The one empty-state component: an icon, a plain sentence and, when there is a next step, a button.
struct EmptyState: View {
    enum Style {
        /// Centred in its container.
        case full
        /// For the sidebar.
        case compact
        /// One line inside a card.
        case inline
    }

    struct Action {
        var title: String
        var isEnabled: Bool
        var perform: () -> Void

        init(_ title: String, isEnabled: Bool = true, perform: @escaping () -> Void) {
            self.title = title
            self.isEnabled = isEnabled
            self.perform = perform
        }
    }

    var title: String
    var icon: Image
    var message: String?
    var tint: Color
    var style: Style
    var action: Action?

    init(_ title: String, systemImage: String, message: String? = nil, tint: Color = .secondary,
         style: Style = .full, action: Action? = nil) {
        self.init(title, icon: Image(systemName: systemImage), message: message, tint: tint, style: style, action: action)
    }

    init(_ title: String, icon: Image, message: String? = nil, tint: Color = .secondary,
         style: Style = .full, action: Action? = nil) {
        self.title = title
        self.icon = icon
        self.message = message
        self.tint = tint
        self.style = style
        self.action = action
    }

    var body: some View {
        switch style {
        case .full:
            VStack(spacing: 10) {
                icon.font(.system(size: 40, weight: .light)).foregroundStyle(tint)
                    .accessibilityHidden(true)
                Text(title).font(.title3.weight(.semibold)).multilineTextAlignment(.center)
                if let message {
                    // No vertical fixedSize: the split view measures at a tiny width, and the tall result would overflow the window.
                    Text(message).foregroundStyle(.secondary).multilineTextAlignment(.center)
                }
                button.controlSize(.large).padding(.top, 6)
            }
            .frame(maxWidth: 380)
            .padding(32)
            .frame(maxWidth: .infinity, maxHeight: .infinity)
        case .compact:
            VStack(alignment: .leading, spacing: 6) {
                label.font(.callout)
                button.controlSize(.small)
            }
            .padding(.vertical, 4)
        case .inline:
            HStack(spacing: 10) {
                label.font(.callout)
                button.controlSize(.small)
            }
            .frame(maxWidth: .infinity, alignment: .leading)
        }
    }

    private var label: some View {
        Label {
            Text(title).foregroundStyle(.secondary)
        } icon: {
            icon.foregroundStyle(tint)
        }
    }

    @ViewBuilder private var button: some View {
        if let action {
            Button(action.title, action: action.perform).disabled(!action.isEnabled)
        }
    }
}
