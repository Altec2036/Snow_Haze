import SwiftUI

/// The big round "rite" button: idle (pulses) → processing (progress ring) → done / error.
struct ActionButton: View {
    let phase: RunPhase
    let progress: Double
    let stepIndex: Int
    let stepTitle: String
    var diameter: CGFloat = 200
    let action: @MainActor () -> Void

    @AppStorage(PrefKey.haptics) private var hapticsEnabled = true
    @Environment(\.accessibilityReduceMotion) private var reduceMotion

    var body: some View {
        ZStack {
            if phase == .idle {
                PulseRings(diameter: diameter, paused: reduceMotion)
                    .transition(.opacity)
            }

            Button(action: action) {
                ZStack {
                    surface

                    if phase == .processing {
                        Circle()
                            .stroke(Theme.track, lineWidth: 6)
                            .padding(5)
                        Circle()
                            .trim(from: 0, to: progress)
                            .stroke(Theme.accent, style: StrokeStyle(lineWidth: 6, lineCap: .round))
                            .rotationEffect(.degrees(-90))
                            .padding(5)
                            .animation(.linear(duration: 0.12), value: progress)
                    }

                    label
                        .foregroundStyle(foreground)
                }
                .frame(width: diameter, height: diameter)
                .contentShape(.circle)
            }
            .buttonStyle(ActionPressStyle())
            .shadow(color: glow, radius: 30, y: 14)
            .modifier(Breathing(active: phase == .idle && !reduceMotion))
            .accessibilityLabel(accessibilityTitle)
            .accessibilityValue(phase == .processing ? "\(Int(progress * 100)) percent, \(stepTitle)" : "")
            .accessibilityHint(phase == .idle ? "Runs all five steps" : "")
        }
        .frame(width: diameter + 40, height: diameter + 40)
        .animation(.spring(response: 0.45, dampingFraction: 0.8), value: phase)
        // Haptics: press / finish / fail
        .sensoryFeedback(trigger: phase) { _, new in
            guard hapticsEnabled else { return nil }
            switch new {
            case .processing: return .impact(weight: .heavy, intensity: 0.9)
            case .done:       return .success
            case .error:      return .error
            case .idle:       return .impact(weight: .light, intensity: 0.6)
            }
        }
        // Haptics: a tick on every step boundary
        .sensoryFeedback(trigger: stepIndex) { old, new in
            hapticsEnabled && phase == .processing && new > old ? .selection : nil
        }
    }

    // MARK: Phase-dependent content

    @ViewBuilder
    private var label: some View {
        switch phase {
        case .idle:
            VStack(spacing: 6) {
                Image(systemName: "bolt.fill")
                    .font(.system(size: diameter * 0.21, weight: .semibold))
                Text("Begin")
                    .font(.gothic(diameter * 0.15, relativeTo: .title))
            }
            .transition(.scale(scale: 0.8).combined(with: .opacity))

        case .processing:
            VStack(spacing: 4) {
                Text(progress, format: .percent.precision(.fractionLength(0)))
                    .font(.system(size: diameter * 0.22, weight: .bold))
                    .monospacedDigit()
                    .contentTransition(.numericText(value: progress))
                Text(stepTitle.uppercased())
                    .font(.footnote.weight(.semibold))
                    .tracking(1.6)
                    .foregroundStyle(Theme.mutedText)
                    .contentTransition(.opacity)
            }
            .transition(.scale(scale: 0.9).combined(with: .opacity))

        case .done:
            VStack(spacing: 6) {
                Image(systemName: "checkmark")
                    .font(.system(size: diameter * 0.26, weight: .bold))
                    .transition(.symbolEffect(.appear))
                Text("Sealed")
                    .font(.gothic(diameter * 0.14, relativeTo: .title))
            }
            .transition(.scale(scale: 0.6).combined(with: .opacity))

        case .error:
            VStack(spacing: 6) {
                Image(systemName: "xmark")
                    .font(.system(size: diameter * 0.24, weight: .bold))
                    .symbolEffect(.wiggle, options: .nonRepeating)
                Text("Retry")
                    .font(.gothic(diameter * 0.14, relativeTo: .title))
            }
            .transition(.scale(scale: 0.6).combined(with: .opacity))
        }
    }

    /// Liquid surfaces: pink liquid (idle), clear interactive glass (processing),
    /// blush liquid (done), rose liquid (error).
    @ViewBuilder
    private var surface: some View {
        switch phase {
        case .idle:
            LiquidFill(shape: AnyShape(Circle()))
        case .processing:
            #if GLASS_EFFECT
            Color.clear
                .glassEffect(.regular.tint(Theme.glassTint).interactive(), in: .circle)
            #else
            Color.clear
                .background(.ultraThinMaterial, in: .circle)
            #endif
        case .done:
            LiquidFill(shape: AnyShape(Circle()),
                       colors: [Color(hex: 0xFFF3F8), Theme.blush, Theme.blush],
                       glow: Theme.blush)
        case .error:
            LiquidFill(shape: AnyShape(Circle()),
                       colors: [Color(hex: 0xFFD0D8), Theme.error, Theme.error],
                       glow: Theme.error)
        }
    }

    private var foreground: Color {
        switch phase {
        case .idle, .done: Theme.onAccent
        case .processing:  Theme.text
        case .error:       Color(hex: 0x3A0E14)
        }
    }

    private var glow: Color {
        switch phase {
        case .idle:       Theme.accent.opacity(0.35)
        case .processing: .black.opacity(0.25)
        case .done:       Theme.blush.opacity(0.3)
        case .error:      Theme.error.opacity(0.25)
        }
    }

    private var accessibilityTitle: String {
        switch phase {
        case .idle:       "Begin"
        case .processing: "Processing"
        case .done:       "Completed. Reset"
        case .error:      "Failed. Retry"
        }
    }
}

// MARK: - Pieces

/// Two expanding rings that loop while idle.
private struct PulseRings: View {
    let diameter: CGFloat
    var paused: Bool

    var body: some View {
        TimelineView(.animation(paused: paused)) { context in
            let t = context.date.timeIntervalSinceReferenceDate
            ZStack {
                ForEach(0..<2, id: \.self) { i in
                    let f = (t / 2.4 + Double(i) * 0.5).truncatingRemainder(dividingBy: 1)
                    Circle()
                        .stroke(Theme.accent, lineWidth: 1.5)
                        .frame(width: diameter, height: diameter)
                        .scaleEffect(1 + 0.42 * f)
                        .opacity(0.55 * (1 - f))
                }
            }
        }
        .allowsHitTesting(false)
        .accessibilityHidden(true)
    }
}

/// Slow "breathing" scale for the idle button.
private struct Breathing: ViewModifier {
    let active: Bool

    func body(content: Content) -> some View {
        TimelineView(.animation(paused: !active)) { context in
            let t = context.date.timeIntervalSinceReferenceDate
            content.scaleEffect(active ? 1 + 0.03 * sin(t * 2 * .pi / 2.4) : 1)
        }
    }
}

private struct ActionPressStyle: ButtonStyle {
    func makeBody(configuration: Configuration) -> some View {
        configuration.label
            .scaleEffect(configuration.isPressed ? 0.94 : 1)
            .animation(.spring(response: 0.25, dampingFraction: 0.6), value: configuration.isPressed)
    }
}
