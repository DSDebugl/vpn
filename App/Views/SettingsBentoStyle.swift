import SwiftUI

/// Shared dark-frosted Bento design primitives for Settings and all secondary/tertiary pages.
enum SettingsBentoColors {
    static let darkCardFill = Color(red: 0.078, green: 0.090, blue: 0.122).opacity(0.94)
    static let darkCardSolid = Color(red: 0.078, green: 0.090, blue: 0.122)

    static func cardFill(isDark: Bool) -> Color {
        isDark ? darkCardFill : Color(.secondarySystemGroupedBackground)
    }
}

enum SettingsBentoMetrics {
    static let horizontalPadding: CGFloat = 16
    static let topPadding: CGFloat = 12
    static let bottomPadding: CGFloat = 32
    static let sectionSpacing: CGFloat = 20
    static let headerToCardSpacing: CGFloat = 8
    static let cardCornerRadius: CGFloat = 20
    static let rowHorizontalPadding: CGFloat = 16
    static let rowVerticalPadding: CGFloat = 13.5
    static let dividerLeading: CGFloat = 56
}

/// Unified spring tactile press feedback for cards, pills, and primary CTA buttons.
struct DSTactileButtonStyle: ButtonStyle {
    var scale: CGFloat = 0.97
    var pressedOpacity: Double = 0.90

    func makeBody(configuration: Configuration) -> some View {
        configuration.label
            .scaleEffect(configuration.isPressed ? scale : 1.0)
            .opacity(configuration.isPressed ? pressedOpacity : 1.0)
            .animation(.spring(response: 0.22, dampingFraction: 0.78), value: configuration.isPressed)
    }
}

struct SettingsBentoBackground: View {
    @Environment(\.colorScheme) private var colorScheme
    private var isDark: Bool { colorScheme == .dark }

    var body: some View {
        ZStack {
            Color(.systemGroupedBackground)
                .ignoresSafeArea()

            RadialGradient(
                colors: [
                    DSTheme.sapphire.opacity(isDark ? 0.14 : 0.07),
                    .clear
                ],
                center: UnitPoint(x: 0.35, y: 0.12),
                startRadius: 20,
                endRadius: 340
            )
            .ignoresSafeArea()
            .allowsHitTesting(false)
        }
    }
}

struct SettingsBentoCardBorder: View {
    @Environment(\.colorScheme) private var colorScheme
    private var isDark: Bool { colorScheme == .dark }

    var body: some View {
        RoundedRectangle(cornerRadius: SettingsBentoMetrics.cardCornerRadius, style: .continuous)
            .strokeBorder(
                LinearGradient(
                    colors: isDark
                        ? [Color.white.opacity(0.14), Color.white.opacity(0.05)]
                        : [Color.black.opacity(0.07), Color.black.opacity(0.03)],
                    startPoint: .top,
                    endPoint: .bottom
                ),
                lineWidth: 1
            )
            .allowsHitTesting(false)
    }
}

struct SettingsBentoCardSurface: View {
    var showsBorder: Bool = true
    @Environment(\.colorScheme) private var colorScheme
    private var isDark: Bool { colorScheme == .dark }

    var body: some View {
        RoundedRectangle(cornerRadius: SettingsBentoMetrics.cardCornerRadius, style: .continuous)
            .fill(SettingsBentoColors.cardFill(isDark: isDark))
            .overlay {
                if showsBorder {
                    SettingsBentoCardBorder()
                }
            }
            .shadow(color: Color.black.opacity(isDark ? 0.30 : 0.055), radius: 14, y: 5)
    }
}

struct SettingsGlassBadge: View {
    let systemName: String
    let tint: Color
    var size: CGFloat = 28
    var cornerRadius: CGFloat = 8
    var iconSize: CGFloat = 13
    @Environment(\.colorScheme) private var colorScheme
    private var isDark: Bool { colorScheme == .dark }

    var body: some View {
        ZStack {
            RoundedRectangle(cornerRadius: cornerRadius, style: .continuous)
                .fill(tint.opacity(isDark ? 0.22 : 0.14))
                .overlay(
                    RoundedRectangle(cornerRadius: cornerRadius, style: .continuous)
                        .strokeBorder(tint.opacity(isDark ? 0.42 : 0.24), lineWidth: 0.75)
                )
                .frame(width: size, height: size)
            Image(systemName: systemName)
                .font(.system(size: iconSize, weight: .semibold))
                .foregroundStyle(isDark ? tint.opacity(0.95) : tint)
        }
    }
}

struct SettingsHairlineDivider: View {
    var leading: CGFloat = SettingsBentoMetrics.dividerLeading
    @Environment(\.colorScheme) private var colorScheme
    private var isDark: Bool { colorScheme == .dark }

    var body: some View {
        Rectangle()
            .fill(isDark ? Color.white.opacity(0.07) : Color.black.opacity(0.06))
            .frame(height: 0.5)
            .padding(.leading, leading)
    }
}

struct SettingsCheckCircle: View {
    let selected: Bool
    @Environment(\.colorScheme) private var colorScheme
    private var isDark: Bool { colorScheme == .dark }

    var body: some View {
        if selected {
            ZStack {
                Circle()
                    .fill(DSTheme.sapphire)
                    .frame(width: 22, height: 22)
                Image(systemName: "checkmark")
                    .font(.system(size: 11, weight: .bold))
                    .foregroundStyle(.white)
            }
        } else {
            Circle()
                .strokeBorder(isDark ? Color.white.opacity(0.20) : Color.black.opacity(0.18), lineWidth: 1.5)
                .frame(width: 22, height: 22)
        }
    }
}

/// Unified frosted-glass floating toast pill for transient feedback across light & dark mode.
struct DSFloatingToast: View {
    let text: String
    var systemImage: String = "checkmark.circle.fill"
    var tint: Color = DSTheme.emerald
    @Environment(\.colorScheme) private var colorScheme
    private var isDark: Bool { colorScheme == .dark }

    var body: some View {
        HStack(spacing: 8) {
            Image(systemName: systemImage)
                .font(.caption.weight(.semibold))
                .foregroundStyle(tint)
            Text(text)
                .font(.caption.weight(.semibold))
                .foregroundStyle(Color(.label))
                .lineLimit(1)
        }
        .padding(.horizontal, 14)
        .padding(.vertical, 9)
        .background(
            Capsule()
                .fill(.ultraThinMaterial)
                .overlay(
                    Capsule()
                        .fill(isDark ? Color(white: 0.16).opacity(0.42) : Color.white.opacity(0.55))
                )
                .overlay(
                    Capsule()
                        .strokeBorder(
                            LinearGradient(
                                colors: isDark
                                    ? [Color.white.opacity(0.22), Color.white.opacity(0.06)]
                                    : [Color.black.opacity(0.08), Color.black.opacity(0.04)],
                                startPoint: .top,
                                endPoint: .bottom
                            ),
                            lineWidth: 0.75
                        )
                )
        )
        .shadow(color: Color.black.opacity(isDark ? 0.36 : 0.10), radius: 12, y: 4)
    }
}

struct SettingsBentoSection<Content: View>: View {
    let title: String?
    let footer: String?
    @ViewBuilder let content: () -> Content

    init(
        title: String? = nil,
        footer: String? = nil,
        @ViewBuilder content: @escaping () -> Content
    ) {
        self.title = title
        self.footer = footer
        self.content = content
    }

    var body: some View {
        VStack(alignment: .leading, spacing: SettingsBentoMetrics.headerToCardSpacing) {
            if let title, !title.isEmpty {
                Text(title)
                    .font(.footnote.weight(.semibold))
                    .tracking(0.25)
                    .foregroundStyle(.secondary)
                    .padding(.horizontal, 6)
            }

            VStack(spacing: 0) {
                content()
            }
            .clipShape(RoundedRectangle(cornerRadius: SettingsBentoMetrics.cardCornerRadius, style: .continuous))
            .overlay(SettingsBentoCardBorder())
            .background(SettingsBentoCardSurface(showsBorder: false))

            if let footer, !footer.isEmpty {
                Text(footer)
                    .font(.caption)
                    .foregroundStyle(.secondary)
                    .padding(.horizontal, 6)
            }
        }
    }
}
