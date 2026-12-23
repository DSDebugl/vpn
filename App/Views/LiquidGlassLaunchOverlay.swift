import SwiftUI

/// Scheme 2C: Pure iOS 26 Native Liquid Glass 3-Layer Pointed-Crown Shield + Luminous Divider.
///
/// Seamless visual & motion continuity with `ContentView`:
/// - Adapts natively to Light (#F2F2F7) and Dark (#000000) `systemGroupedBackground`,
///   matching `LaunchBackground.colorset` pixel-for-pixel for zero color flash.
/// - Pure SwiftUI vector shapes & unclipped full-screen radial ambient mist (no outer circle,
///   no `.drawingGroup()` bounding-box clipping of glow, smooth multi-stop falloff at 120fps).
/// - Faithfully matches `AppIcon.png` geometry: 3 nested concentric pointed-crown glass shields,
///   crisp vertical center facet ridge, translucent sapphire-azure core, and dual etched signal arcs.
/// - Coordinated handoff via `onBeginDissolve()` so `ContentView` scales & fades in simultaneously
///   along the exact same ease-out curve while hit-testing passes through immediately.
struct LiquidGlassLaunchOverlay: View {
    let onBeginDissolve: () -> Void
    let onFinished: () -> Void

    @Environment(\.colorScheme) private var colorScheme
    @Environment(\.accessibilityReduceMotion) private var reduceMotion
    @Environment(\.scenePhase) private var scenePhase

    @State private var outerSettled = false
    @State private var middleSettled = false
    @State private var coreAwakened = false
    @State private var wordmarkVisible = false
    @State private var dissolving = false
    @State private var allowPassThrough = false
    @State private var didBeginDissolve = false
    @State private var didFinish = false

    private var isDark: Bool { colorScheme == .dark }

    private var backgroundBase: Color {
        Color(.systemGroupedBackground)
    }

    private var subtitleColor: Color {
        isDark
            ? Color(red: 0.56, green: 0.63, blue: 0.74)
            : Color(red: 0.40, green: 0.47, blue: 0.57)
    }

    var body: some View {
        ZStack {
            // Layer 1: Exact same systemGroupedBackground as ContentView (zero seam)
            backgroundBase
                .ignoresSafeArea()

            // Layer 2: Unclipped full-screen multi-stop ambient mist (zero square edges, zero banding)
            RadialGradient(
                stops: [
                    .init(color: DSTheme.sapphire.opacity(coreAwakened ? (isDark ? 0.24 : 0.12) : (isDark ? 0.08 : 0.04)), location: 0.0),
                    .init(color: DSTheme.cyan.opacity(coreAwakened ? (isDark ? 0.11 : 0.065) : (isDark ? 0.03 : 0.015)), location: 0.36),
                    .init(color: DSTheme.sapphire.opacity(coreAwakened ? (isDark ? 0.035 : 0.02) : 0.0), location: 0.68),
                    .init(color: .clear, location: 1.0)
                ],
                center: UnitPoint(x: 0.5, y: 0.45),
                startRadius: 10,
                endRadius: 235
            )
            .ignoresSafeArea()
            .scaleEffect(dissolving ? 1.10 : 1.0)

            // Layer 3: Scheme 2C Centerpiece (3-Layer Nested Liquid Glass Shield, No Outer Circle)
            VStack(spacing: 0) {
                Spacer()

                ZStack {
                    // 3a. Outer ultra-sheer optical crystal glass shield shell
                    ZStack {
                        PointedCrystalShieldShape()
                            .fill(
                                LinearGradient(
                                    colors: isDark
                                        ? [
                                            Color.white.opacity(0.11),
                                            Color(red: 0.45, green: 0.72, blue: 1.0).opacity(0.06),
                                            Color(red: 0.06, green: 0.14, blue: 0.28).opacity(0.16)
                                        ]
                                        : [
                                            Color.white.opacity(0.76),
                                            Color(red: 0.86, green: 0.93, blue: 1.0).opacity(0.42),
                                            Color(red: 0.76, green: 0.86, blue: 0.98).opacity(0.30)
                                        ],
                                    startPoint: .topLeading,
                                    endPoint: .bottomTrailing
                                )
                            )

                        // Outer specular refraction rim
                        PointedCrystalShieldShape()
                            .stroke(
                                LinearGradient(
                                    colors: isDark
                                        ? [
                                            Color.white.opacity(0.72),
                                            DSTheme.cyan.opacity(0.32),
                                            Color.white.opacity(0.14),
                                            DSTheme.cyan.opacity(0.55)
                                        ]
                                        : [
                                            Color.white.opacity(0.98),
                                            Color(red: 0.58, green: 0.74, blue: 0.95).opacity(0.68),
                                            Color(red: 0.70, green: 0.82, blue: 0.96).opacity(0.48),
                                            Color(red: 0.48, green: 0.68, blue: 0.94).opacity(0.72)
                                        ],
                                    startPoint: .topLeading,
                                    endPoint: .bottomTrailing
                                ),
                                lineWidth: 1.45
                            )

                        // Subtle inner bevel hairline for crisp optical glass wall thickness
                        PointedCrystalShieldShape()
                            .inset(by: 1.6)
                            .stroke(
                                LinearGradient(
                                    colors: isDark
                                        ? [
                                            Color.white.opacity(0.22),
                                            .clear,
                                            DSTheme.cyan.opacity(0.18)
                                        ]
                                        : [
                                            Color.white.opacity(0.92),
                                            .clear,
                                            Color.white.opacity(0.65)
                                        ],
                                    startPoint: .topLeading,
                                    endPoint: .bottomTrailing
                                ),
                                lineWidth: 0.7
                            )
                    }
                    .frame(width: 156, height: 182)
                    .shadow(
                        color: isDark
                            ? DSTheme.sapphire.opacity(coreAwakened ? 0.24 : 0.08)
                            : Color(red: 0.14, green: 0.34, blue: 0.70).opacity(0.12),
                        radius: isDark ? 20 : 16,
                        x: 0,
                        y: isDark ? 2 : 8
                    )
                    .scaleEffect(outerScale)

                    // 3b. Middle frosted translucent crystal glass shield layer
                    ZStack {
                        PointedCrystalShieldShape()
                            .fill(
                                LinearGradient(
                                    colors: isDark
                                        ? [
                                            Color.white.opacity(0.14),
                                            DSTheme.cyan.opacity(0.09),
                                            Color(red: 0.07, green: 0.16, blue: 0.34).opacity(0.26)
                                        ]
                                        : [
                                            Color.white.opacity(0.84),
                                            Color(red: 0.85, green: 0.93, blue: 1.0).opacity(0.58),
                                            Color(red: 0.74, green: 0.86, blue: 0.99).opacity(0.44)
                                        ],
                                    startPoint: .topLeading,
                                    endPoint: .bottomTrailing
                                )
                            )

                        PointedCrystalShieldShape()
                            .stroke(
                                LinearGradient(
                                    colors: isDark
                                        ? [
                                            Color.white.opacity(0.76),
                                            DSTheme.cyan.opacity(0.45),
                                            Color.white.opacity(0.18),
                                            DSTheme.cyan.opacity(0.62)
                                        ]
                                        : [
                                            Color.white.opacity(0.98),
                                            Color(red: 0.56, green: 0.74, blue: 0.96).opacity(0.74),
                                            Color.white.opacity(0.70),
                                            Color(red: 0.44, green: 0.68, blue: 0.95).opacity(0.76)
                                        ],
                                    startPoint: .topLeading,
                                    endPoint: .bottomTrailing
                                ),
                                lineWidth: 1.25
                            )
                    }
                    .frame(width: 124, height: 145)
                    .shadow(
                        color: isDark
                            ? DSTheme.cyan.opacity(coreAwakened ? 0.18 : 0.06)
                            : Color(red: 0.14, green: 0.36, blue: 0.76).opacity(0.10),
                        radius: 10,
                        x: 0,
                        y: isDark ? 1 : 4
                    )
                    .scaleEffect(middleScale)

                    // 3c. Inner translucent sapphire-azure glass core with center facet & dual signal arcs
                    ZStack {
                        PointedCrystalShieldShape()
                            .fill(
                                LinearGradient(
                                    colors: isDark
                                        ? [
                                            DSTheme.cyan.opacity(coreAwakened ? 0.78 : 0.56),
                                            DSTheme.sapphire.opacity(coreAwakened ? 0.84 : 0.64),
                                            Color(red: 0.06, green: 0.24, blue: 0.68).opacity(0.82)
                                        ]
                                        : [
                                            Color(red: 0.36, green: 0.74, blue: 1.0).opacity(coreAwakened ? 0.86 : 0.66),
                                            DSTheme.sapphire.opacity(coreAwakened ? 0.84 : 0.66),
                                            Color(red: 0.14, green: 0.42, blue: 0.88).opacity(0.86)
                                        ],
                                    startPoint: .topLeading,
                                    endPoint: .bottomTrailing
                                )
                            )

                        // Left-facet optical light plane (creates the crisp central vertical prism ridge)
                        PointedCrystalShieldLeftHalfShape()
                            .fill(
                                LinearGradient(
                                    colors: [
                                        Color.white.opacity(isDark ? 0.26 : 0.34),
                                        Color.white.opacity(isDark ? 0.07 : 0.10)
                                    ],
                                    startPoint: .top,
                                    endPoint: .bottom
                                )
                            )

                        // Subtle lower-right internal luminous refraction sheen
                        PointedCrystalShieldShape()
                            .fill(
                                RadialGradient(
                                    colors: [
                                        DSTheme.cyan.opacity(coreAwakened ? (isDark ? 0.34 : 0.26) : 0.08),
                                        .clear
                                    ],
                                    center: UnitPoint(x: 0.68, y: 0.78),
                                    startRadius: 2,
                                    endRadius: 56
                                )
                            )

                        // Crisp inner glass rim refraction
                        PointedCrystalShieldShape()
                            .stroke(
                                LinearGradient(
                                    colors: [
                                        Color.white.opacity(isDark ? 0.86 : 0.94),
                                        DSTheme.cyan.opacity(0.68),
                                        DSTheme.sapphire.opacity(0.32),
                                        DSTheme.cyan.opacity(0.72)
                                    ],
                                    startPoint: .topLeading,
                                    endPoint: .bottomTrailing
                                ),
                                lineWidth: 1.15
                            )

                        // Etched dual curved signal arcs (matching AppIcon.png)
                        ZStack {
                            // Subtle recessed depth shadow
                            ShieldSignalArcShape(isUpper: true)
                                .stroke(
                                    Color(red: 0.03, green: 0.15, blue: 0.48).opacity(isDark ? 0.45 : 0.26),
                                    style: StrokeStyle(lineWidth: 4.8, lineCap: .round)
                                )
                                .offset(y: 1.1)

                            ShieldSignalArcShape(isUpper: false)
                                .stroke(
                                    Color(red: 0.03, green: 0.15, blue: 0.48).opacity(isDark ? 0.45 : 0.26),
                                    style: StrokeStyle(lineWidth: 4.6, lineCap: .round)
                                )
                                .offset(y: 1.1)

                            // Luminous frosted crystal upper arc
                            ShieldSignalArcShape(isUpper: true)
                                .stroke(
                                    LinearGradient(
                                        colors: [
                                            Color.white.opacity(isDark ? 0.94 : 0.96),
                                            Color(red: 0.78, green: 0.94, blue: 1.0).opacity(0.88)
                                        ],
                                        startPoint: .top,
                                        endPoint: .bottom
                                    ),
                                    style: StrokeStyle(lineWidth: 4.4, lineCap: .round)
                                )

                            // Luminous frosted crystal lower arc
                            ShieldSignalArcShape(isUpper: false)
                                .stroke(
                                    LinearGradient(
                                        colors: [
                                            Color.white.opacity(isDark ? 0.92 : 0.95),
                                            Color(red: 0.76, green: 0.92, blue: 1.0).opacity(0.86)
                                        ],
                                        startPoint: .top,
                                        endPoint: .bottom
                                    ),
                                    style: StrokeStyle(lineWidth: 4.2, lineCap: .round)
                                )
                        }
                        .opacity(coreAwakened ? 1.0 : 0.72)
                    }
                    .frame(width: 90, height: 105)
                    .shadow(
                        color: DSTheme.cyan.opacity(coreAwakened ? (isDark ? 0.44 : 0.24) : 0.08),
                        radius: coreAwakened ? 14 : 6,
                        x: 0,
                        y: 2
                    )
                    .scaleEffect(coreScale)
                }
                .offset(y: dissolving && !reduceMotion ? -6 : 0)

                Spacer()

                // Layer 4: Luminous hairline divider + DSVPN brand lockup
                VStack(spacing: 10) {
                    Rectangle()
                        .fill(
                            LinearGradient(
                                colors: [
                                    .clear,
                                    DSTheme.sapphire.opacity(isDark ? 0.60 : 0.45),
                                    DSTheme.cyan.opacity(isDark ? 0.75 : 0.50),
                                    DSTheme.sapphire.opacity(isDark ? 0.60 : 0.45),
                                    .clear
                                ],
                                startPoint: .leading,
                                endPoint: .trailing
                            )
                        )
                        .frame(width: wordmarkVisible ? 128 : 48, height: 1)
                        .padding(.bottom, 4)

                    VStack(spacing: 6) {
                        HStack(spacing: 0) {
                            Text("DS")
                                .foregroundStyle(
                                    LinearGradient(
                                        colors: [DSTheme.cyan, DSTheme.sapphire],
                                        startPoint: .topLeading,
                                        endPoint: .bottomTrailing
                                    )
                                )
                            Text("VPN")
                                .foregroundStyle(isDark ? Color.white : Color(red: 0.08, green: 0.11, blue: 0.18))
                        }
                        .font(.system(size: 31, weight: .bold, design: .rounded))
                        .tracking(0.8)
                        .environment(\.layoutDirection, .leftToRight)

                        Text("SECURE PRIVATE NETWORK")
                            .font(.system(size: 11, weight: .medium, design: .rounded))
                            .tracking(2.6)
                            .foregroundStyle(subtitleColor)
                            .environment(\.layoutDirection, .leftToRight)
                    }
                }
                .opacity(wordmarkVisible ? 1.0 : 0.0)
                .offset(y: wordmarkOffset)
                .padding(.bottom, 44)
            }
        }
        // Single unified opacity curve (no double-multiplied opacity drop)
        .opacity(dissolving ? 0.0 : 1.0)
        .allowsHitTesting(!allowPassThrough)
        .accessibilityHidden(true)
        .task {
            await runLaunchSequence()
        }
        .onChange(of: scenePhase) { _, newPhase in
            if newPhase != .active {
                beginDissolveIfNeeded()
                finishIfNeeded()
            }
        }
    }

    private var outerScale: CGFloat {
        if dissolving {
            return reduceMotion ? 1.0 : 1.08
        }
        if outerSettled || reduceMotion {
            return 1.0
        }
        return 0.92
    }

    private var middleScale: CGFloat {
        if dissolving {
            return reduceMotion ? 1.0 : 1.06
        }
        if middleSettled || reduceMotion {
            return 1.0
        }
        return 0.91
    }

    private var coreScale: CGFloat {
        if dissolving {
            return reduceMotion ? 1.0 : 1.05
        }
        if coreAwakened || reduceMotion {
            return 1.0
        }
        return 0.88
    }

    private var wordmarkOffset: CGFloat {
        if reduceMotion { return 0 }
        if dissolving { return -4 }
        return wordmarkVisible ? 0 : 6
    }

    @MainActor
    private func runLaunchSequence() async {
        defer {
            beginDissolveIfNeeded()
            finishIfNeeded()
        }

        if reduceMotion {
            outerSettled = true
            middleSettled = true
            coreAwakened = true
            wordmarkVisible = true
            do {
                try await Task.sleep(for: .milliseconds(240))
            } catch {
                return
            }
            allowPassThrough = true
            beginDissolveIfNeeded()
            withAnimation(.easeOut(duration: 0.26)) {
                dissolving = true
            }
            try? await Task.sleep(for: .milliseconds(270))
            return
        }

        // Phase 1 (0.02s): Outer & middle optical crystal glass layers settle smoothly
        do {
            try await Task.sleep(for: .milliseconds(20))
        } catch {
            return
        }
        withAnimation(.timingCurve(0.22, 1.0, 0.36, 1.0, duration: 0.38)) {
            outerSettled = true
            middleSettled = true
        }

        // Phase 2 (0.08s): Sapphire-azure core & signal arcs awaken + wordmark & hairline reveal
        do {
            try await Task.sleep(for: .milliseconds(60))
        } catch {
            return
        }
        withAnimation(.timingCurve(0.22, 1.0, 0.36, 1.0, duration: 0.36)) {
            coreAwakened = true
            wordmarkVisible = true
        }

        // Brief calm hold so the brand lockup reads cleanly without feeling sluggish (~0.52s total)
        do {
            try await Task.sleep(for: .milliseconds(440))
        } catch {
            return
        }

        // Phase 3 (0.52s -> 0.94s): Coordinated dissolve with ContentView scaling/fading in together
        allowPassThrough = true
        beginDissolveIfNeeded()
        withAnimation(.timingCurve(0.22, 1.0, 0.36, 1.0, duration: 0.42)) {
            dissolving = true
        }
        try? await Task.sleep(for: .milliseconds(440))
    }

    @MainActor
    private func beginDissolveIfNeeded() {
        guard !didBeginDissolve else { return }
        didBeginDissolve = true
        onBeginDissolve()
    }

    @MainActor
    private func finishIfNeeded() {
        guard !didFinish else { return }
        didFinish = true
        allowPassThrough = true
        onFinished()
    }
}

/// Pointed-crown heraldic shield matching `AppIcon.png` & Scheme 2C.
private struct PointedCrystalShieldShape: InsettableShape {
    var insetAmount: CGFloat = 0

    func inset(by amount: CGFloat) -> PointedCrystalShieldShape {
        var copy = self
        copy.insetAmount += amount
        return copy
    }

    func path(in rect: CGRect) -> Path {
        let r = rect.insetBy(dx: insetAmount, dy: insetAmount)
        let ox = r.minX
        let oy = r.minY
        let w = r.width
        let h = r.height
        func pt(_ x: CGFloat, _ y: CGFloat) -> CGPoint {
            CGPoint(x: ox + w * x, y: oy + h * y)
        }

        var path = Path()
        // Smooth pointed top crown
        path.move(to: pt(0.465, 0.036))
        path.addQuadCurve(to: pt(0.535, 0.036), control: pt(0.50, 0.015))
        // Right upper gable slope to shoulder
        path.addLine(to: pt(0.905, 0.145))
        path.addQuadCurve(to: pt(0.96, 0.215), control: pt(0.96, 0.162))
        // Right side tapering gracefully to bottom point
        path.addCurve(
            to: pt(0.54, 0.956),
            control1: pt(0.96, 0.575),
            control2: pt(0.79, 0.835)
        )
        // Smooth rounded bottom apex
        path.addQuadCurve(to: pt(0.46, 0.956), control: pt(0.50, 0.985))
        // Left side rising symmetrically to left shoulder
        path.addCurve(
            to: pt(0.04, 0.215),
            control1: pt(0.21, 0.835),
            control2: pt(0.04, 0.575)
        )
        path.addQuadCurve(to: pt(0.095, 0.145), control: pt(0.04, 0.162))
        // Left upper gable slope back to crown
        path.addLine(to: pt(0.465, 0.036))
        path.closeSubpath()
        return path
    }
}

/// Left half of `PointedCrystalShieldShape` for the crisp vertical prism facet ridge.
private struct PointedCrystalShieldLeftHalfShape: Shape {
    func path(in rect: CGRect) -> Path {
        let ox = rect.minX
        let oy = rect.minY
        let w = rect.width
        let h = rect.height
        func pt(_ x: CGFloat, _ y: CGFloat) -> CGPoint {
            CGPoint(x: ox + w * x, y: oy + h * y)
        }

        var path = Path()
        path.move(to: pt(0.50, 0.025))
        path.addLine(to: pt(0.50, 0.971))
        path.addQuadCurve(to: pt(0.46, 0.956), control: pt(0.48, 0.971))
        path.addCurve(
            to: pt(0.04, 0.215),
            control1: pt(0.21, 0.835),
            control2: pt(0.04, 0.575)
        )
        path.addQuadCurve(to: pt(0.095, 0.145), control: pt(0.04, 0.162))
        path.addLine(to: pt(0.465, 0.036))
        path.addQuadCurve(to: pt(0.50, 0.025), control: pt(0.482, 0.025))
        path.closeSubpath()
        return path
    }
}

/// Concentric curved signal arcs centered inside the sapphire core (matching `AppIcon.png`).
private struct ShieldSignalArcShape: Shape {
    let isUpper: Bool

    func path(in rect: CGRect) -> Path {
        let ox = rect.minX
        let oy = rect.minY
        let w = rect.width
        let h = rect.height
        var path = Path()
        if isUpper {
            path.move(to: CGPoint(x: ox + w * 0.25, y: oy + h * 0.56))
            path.addQuadCurve(
                to: CGPoint(x: ox + w * 0.75, y: oy + h * 0.56),
                control: CGPoint(x: ox + w * 0.50, y: oy + h * 0.425)
            )
        } else {
            path.move(to: CGPoint(x: ox + w * 0.34, y: oy + h * 0.665))
            path.addQuadCurve(
                to: CGPoint(x: ox + w * 0.66, y: oy + h * 0.665),
                control: CGPoint(x: ox + w * 0.50, y: oy + h * 0.575)
            )
        }
        return path
    }
}
