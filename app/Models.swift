import Foundation

enum RunPhase: Equatable {
    case idle, processing, done, error
}

struct LogLine: Identifiable {
    let id = UUID()
    let timestamp = Date()
    let text: String
}
