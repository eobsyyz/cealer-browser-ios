import SwiftUI

@main
struct CealerBrowserApp: App {
    @StateObject private var controller = AppController()
    @Environment(\.scenePhase) private var scenePhase

    var body: some Scene {
        WindowGroup {
            MainView(controller: controller)
                .task {
                    await controller.bootstrapAsync()
                }
                .onChange(of: scenePhase) { _, phase in
                    switch phase {
                    case .active:
                        controller.handleSceneActive()
                    case .inactive:
                        controller.handleSceneInactive()
                    case .background:
                        controller.handleSceneBackground()
                    default:
                        break
                    }
                }
        }
    }
}
