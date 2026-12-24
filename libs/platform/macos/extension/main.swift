import Foundation
import NetworkExtension

/// Keep in sync with `Info.plist` and `apps/service/src/capture/macos.rs`.
let clients = Clients(service: "group.dev.wayline.app.capture", sameTeam: true)

Socket.raiseLimit()
clients.listen()
NEProvider.startSystemExtensionMode()
dispatchMain()
