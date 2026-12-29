import NativeShell
import UIKit

@main
final class AppDelegate: UIResponder, UIApplicationDelegate {
    func application(_ application: UIApplication,
                     configurationForConnecting session: UISceneSession,
                     options: UIScene.ConnectionOptions) -> UISceneConfiguration {
        let config = UISceneConfiguration(name: nil, sessionRole: session.role)
        config.delegateClass = SceneDelegate.self
        return config
    }
}

final class SceneDelegate: UIResponder, UIWindowSceneDelegate {
    var window: UIWindow?

    func scene(_ scene: UIScene, willConnectTo session: UISceneSession,
               options connectionOptions: UIScene.ConnectionOptions) {
        guard let scene = scene as? UIWindowScene else { return }
        let window = UIWindow(windowScene: scene)
        window.rootViewController = WayLineController()
        window.makeKeyAndVisible()
        self.window = window
    }
}

final class WayLineController: UIViewController {
    override func loadView() {
        let app = NshAppView()
        let host = WayLineHost()
        app.handle("wayline.vpn") { data, reply in
            guard let message = data as? String else { reply.reject("Expected a control message"); return }
            host.dispatch(message) { result in
                if let result { reply.resolve(result) }
                else { reply.reject("VPN command failed") }
            }
        }
        view = app
        do {
            let bundle = Bundle.main.bundleURL.appendingPathComponent("nsh/bundle.nshc")
            try app.loadBundle(at: bundle)
        } catch {
            let label = UILabel()
            label.text = error.localizedDescription
            label.numberOfLines = 0
            label.textAlignment = .center
            label.backgroundColor = .systemBackground
            view = label
        }
    }
}
