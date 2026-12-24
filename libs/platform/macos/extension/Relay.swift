import Foundation

/// The application's side of a connection.
protocol Application: Sendable {
    /// The next bytes for the service, or nil once the application sends no more.
    func read() async throws -> Data?
    func write(_ data: Data) async throws
    /// Tells the application that nothing more comes.
    func finish()
    /// Ends both directions, including the calls that wait.
    func abort()
}

/// Carries a connection between the application and the user's service until
/// both are done.
func relay(_ application: some Application, _ service: Socket) async {
    await withTaskGroup(of: Void.self) { directions in
        directions.addTask {
            do {
                while let data = try await application.read() {
                    try await service.send(data)
                }
                service.finish()
            } catch {
                service.abort()
                application.abort()
            }
        }
        directions.addTask {
            do {
                while let data = try await service.receive() {
                    try await application.write(data)
                }
                application.finish()
            } catch {
                service.abort()
                application.abort()
            }
        }
    }
}
