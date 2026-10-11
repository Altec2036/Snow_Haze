import SwiftUI

struct SettingsView: View {
    @AppStorage(PrefKey.theme) private var theme = AppTheme.system.rawValue
    @AppStorage(PrefKey.verboseLogs) private var verbose = false
    @AppStorage(PrefKey.haptics) private var haptics = true
    @AppStorage(PrefKey.autoScroll) private var autoScroll = true
    @Environment(\.dismiss) private var dismiss

    var body: some View {
        NavigationStack {
            ZStack {
                AmbientBackground()
                ScrollView {
                    VStack(spacing: 16) {
                        section("Appearance") {
                            Picker("Theme", selection: $theme) {
                                ForEach(AppTheme.allCases) { t in
                                    Text(t.title).tag(t.rawValue)
                                }
                            }
                            .pickerStyle(.segmented)
                        }

                        section("Logs") {
                            toggle("Verbose output", isOn: $verbose)
                            toggle("Auto-scroll", isOn: $autoScroll)
                        }

                        section("Feedback") {
                            toggle("Haptics", isOn: $haptics)
                        }

                        deviceCard
                    }
                    .padding(16)
                }
            }
            .navigationTitle("Settings")
            .navigationBarTitleDisplayMode(.inline)
            .toolbar {
                ToolbarItem(placement: .topBarTrailing) {
                    Button("Done") { dismiss() }
                        .foregroundStyle(Theme.accent)
                }
            }
        }
    }

    private func section(_ title: String, @ViewBuilder content: () -> some View) -> some View {
        VStack(alignment: .leading, spacing: 12) {
            Text(title.uppercased())
                .font(.eyebrow)
                .tracking(1.7)
                .foregroundStyle(Theme.mutedText)
                .padding(.leading, 4)
            VStack(spacing: 0) { content() }
                .padding(16)
                .card()
        }
    }

    private func toggle(_ label: String, isOn: Binding<Bool>) -> some View {
        Toggle(label, isOn: isOn)
            .tint(Theme.accent)
            .foregroundStyle(Theme.text)
    }

    private var deviceCard: some View {
        VStack(alignment: .leading, spacing: 8) {
            Text("DEVICE")
                .font(.eyebrow)
                .tracking(1.7)
                .foregroundStyle(Theme.mutedText)
                .padding(.leading, 4)
            VStack(alignment: .leading, spacing: 6) {
                row("Target", "iPhone 16 Pro (t8140)")
                row("iOS", "26.0 (23A341)")
                row("Stage", "1 \u{2014} Read-only probe")
                row("Build", Bundle.main.object(forInfoDictionaryKey: "CFBundleShortVersionString") as? String ?? "dev")
            }
            .padding(16)
            .card()
        }
    }

    private func row(_ label: String, _ value: String) -> some View {
        HStack {
            Text(label).font(.mono(12, weight: .medium)).foregroundStyle(Theme.mutedText)
            Spacer()
            Text(value).font(.mono(12)).foregroundStyle(Theme.text)
        }
    }
}
