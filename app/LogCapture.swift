import Foundation

final class LogCapture: ObservableObject {
    static let shared = LogCapture()
    @Published var lines: [LogLine] = []

    func append(_ text: String) {
        let line = LogLine(text: text)
        if Thread.isMainThread {
            lines.append(line)
        } else {
            DispatchQueue.main.async { [weak self] in
                self?.lines.append(line)
            }
        }
    }

    func clear() {
        if Thread.isMainThread {
            lines.removeAll()
        } else {
            DispatchQueue.main.async { [weak self] in
                self?.lines.removeAll()
            }
        }
    }
}
