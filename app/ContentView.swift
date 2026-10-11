import SwiftUI

struct ContentView: View {
    @StateObject private var engine = JailbreakEngine()
    @StateObject private var log = LogCapture.shared
    @State private var showSettings = false

    var body: some View {
        ZStack {
            AmbientBackground()

            VStack(spacing: 0) {
                ScreenHeader(eyebrow: "SNOW HAZE", title: "Jailbreak") {
                    Button { showSettings = true } label: {
                        Image(systemName: "gearshape")
                            .font(.title2)
                            .foregroundStyle(Theme.mutedText)
                    }
                }

                Spacer()

                ActionButton(
                    phase: engine.phase,
                    progress: engine.progress,
                    stepIndex: engine.stepIndex,
                    stepTitle: engine.stepTitle
                ) {
                    switch engine.phase {
                    case .idle, .error: engine.run()
                    case .done:         engine.reset()
                    case .processing:   break
                    }
                }

                if !engine.deviceInfo.isEmpty {
                    Text(engine.deviceInfo)
                        .font(.mono(12))
                        .foregroundStyle(Theme.mutedText)
                        .padding(.top, 8)
                }

                Spacer()

                LogView(lines: log.lines)
                    .frame(maxHeight: 260)
                    .padding(.horizontal, 16)
                    .padding(.bottom, 16)
            }
        }
        .sheet(isPresented: $showSettings) {
            SettingsView()
        }
    }
}
