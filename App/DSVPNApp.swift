import SwiftUI

@main
struct DSVPNApp: App {
    @State private var model = VPNModel.shared
    @State private var showLaunchOverlay = true
    @State private var contentRevealed = false
    @State private var didRequestNotificationOnLaunch = false
    @Environment(\.scenePhase) private var scenePhase
    @Environment(\.accessibilityReduceMotion) private var reduceMotion

    init() {
        ForegroundNotificationDelegate.installIfNeeded()
        BackgroundRefreshManager.shared.register(model: VPNModel.shared)
    }

    var body: some Scene {
        WindowGroup {
            ZStack {
                ContentView(model: model)
                    .scaleEffect((contentRevealed || reduceMotion) ? 1.0 : 0.975)
                    .opacity((contentRevealed || reduceMotion) ? 1.0 : 0.0)

                if showLaunchOverlay {
                    LiquidGlassLaunchOverlay(
                        onBeginDissolve: {
                            withAnimation(.timingCurve(0.22, 1.0, 0.36, 1.0, duration: reduceMotion ? 0.26 : 0.42)) {
                                contentRevealed = true
                            }
                        },
                        onFinished: {
                            contentRevealed = true
                            showLaunchOverlay = false
                        }
                    )
                    .zIndex(100)
                }
            }
            .environment(\.locale, model.settings.language.locale)
            .environment(\.layoutDirection, model.settings.language.isRightToLeft ? .rightToLeft : .leftToRight)
            .preferredColorScheme(model.settings.theme.colorScheme)
            .tint(DSTheme.sapphire)
            .task {
                // Runs immediately in parallel with the cold-launch overlay (zero startup delay).
                await model.prepare()
            }
            .task(id: showLaunchOverlay) {
                // Defer system notification permission alert until after the splash overlay dismisses
                // so OS alerts never pop up on top of the launch animation.
                guard !showLaunchOverlay, !didRequestNotificationOnLaunch else { return }
                didRequestNotificationOnLaunch = true
                await model.requestNotificationPermissionOnLaunchIfNeeded()
            }
            .task(id: scenePhase == .active) {
                guard scenePhase == .active else { return }
                while !Task.isCancelled {
                    _ = await model.refreshAllSplitRules(onlyDue: true)
                    do { try await Task.sleep(for: .seconds(30 * 60)) } catch { break }
                }
            }
            .onChange(of: scenePhase) { _, phase in
                if phase == .background {
                    model.enteredBackground()
                    BackgroundRefreshManager.shared.scheduleNextRefresh()
                }
                if phase == .active { model.enteredForeground() }
            }
        }
    }
}
