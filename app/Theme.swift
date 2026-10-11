import SwiftUI
import UIKit
import CoreText

// MARK: - Palette
//
// Every colour is dynamic: it resolves against the current trait collection,
// so the whole UI follows `.preferredColorScheme` without passing a palette around.

enum Theme {
    // Surfaces — glass sits on `bg` + `AmbientBackground` glow
    static let bg        = Color.dynamic(dark: 0x0C0A0D, light: 0xFFF4F8)
    static let glassTint = Color.dynamic(dark: 0xFFFFFF, light: 0xFFFFFF, darkAlpha: 0.04, lightAlpha: 0.35)
    static let inner     = Color.dynamic(dark: 0xFFFFFF, light: 0xFFFFFF, darkAlpha: 0.04, lightAlpha: 0.5)
    static let track     = Color.dynamic(dark: 0xFFFFFF, light: 0x24131B, darkAlpha: 0.09, lightAlpha: 0.08)
    static let switchOff = Color.dynamic(dark: 0xFFFFFF, light: 0x24131B, darkAlpha: 0.2, lightAlpha: 0.15)
    static let hairline  = Color.dynamic(dark: 0xFFFFFF, light: 0x24131B, darkAlpha: 0.10, lightAlpha: 0.07)

    // Text
    static let text      = Color.dynamic(dark: 0xF5EAF0, light: 0x24131B)
    /// Decorative / timestamps.
    static let muted     = Color.dynamic(dark: 0x8A7A82, light: 0xA8939D)
    /// Small secondary text (≥4.5:1).
    static let mutedText = Color.dynamic(dark: 0xA3929B, light: 0x6E5A64)

    // Accents — soft pink family, no violet
    static let accent    = Color.dynamic(dark: 0xFF8FBF, light: 0xE0559A)   // primary
    static let accentHi  = Color.dynamic(dark: 0xFFD6E6, light: 0xFFC2DA)   // highlight end of gradients
    static let accentLo  = Color.dynamic(dark: 0xF06AA6, light: 0xD9418A)   // deep end of gradients
    static let blush     = Color.dynamic(dark: 0xFFC9DE, light: 0xF7B3CF)   // secondary (done state, details)
    /// Text / icons placed on pink fills.
    static let onAccent  = Color.dynamic(dark: 0x3A0E22, light: 0x2A0A18)

    // Semantic (log levels, status) — softened
    static let ok        = Color.dynamic(dark: 0x6EE7B7, light: 0x0F9D6B)
    static let warn      = Color.dynamic(dark: 0xFCD34D, light: 0xB7791F)
    static let error     = Color.dynamic(dark: 0xFB7185, light: 0xE11D48)
    static let warnText  = Color.dynamic(dark: 0xFDE9A8, light: 0x8A5A12)
    static let errorText = Color.dynamic(dark: 0xFECDD6, light: 0xB42339)

    // Shapes
    static let cardRadius: CGFloat = 28
    static let innerRadius: CGFloat = 16

    /// Pink "liquid" gradient used on the primary button.
    static var accentGradient: LinearGradient { LinearGradient(
        colors: [accentHi, accent, accentLo],
        startPoint: .topLeading, endPoint: .bottomTrailing
    ) }
}

// MARK: - Typography

enum GothicFont {
    /// PostScript name of the bundled display face (Grenze Gotisch Bold, SIL OFL).
    static let postScriptName = "GrenzeGotisch-Bold"

    static let isAvailable: Bool = UIFont(name: postScriptName, size: 12) != nil

    /// Registers every .ttf/.otf in the main bundle, so no Info.plist `UIAppFonts` entry is needed.
    static func registerBundledFonts() {
        let urls = (Bundle.main.urls(forResourcesWithExtension: "ttf", subdirectory: nil) ?? [])
                 + (Bundle.main.urls(forResourcesWithExtension: "otf", subdirectory: nil) ?? [])
        for url in urls {
            CTFontManagerRegisterFontsForURL(url as CFURL, .process, nil)
        }
    }
}

extension Font {
    /// Gothic display face for screen titles and hero labels.
    /// Scales with Dynamic Type; falls back to a bold serif when the font isn't bundled.
    static func gothic(_ size: CGFloat, relativeTo style: Font.TextStyle = .largeTitle) -> Font {
        if GothicFont.isAvailable {
            return .custom(GothicFont.postScriptName, size: size, relativeTo: style)
        }
        return .system(size: size, weight: .bold, design: .serif)
    }

    static func mono(_ size: CGFloat, weight: Font.Weight = .regular) -> Font {
        .system(size: size, weight: weight, design: .monospaced)
    }

    /// Small uppercase eyebrow above titles and section headers.
    static let eyebrow = Font.system(size: 12, weight: .semibold)
}

// MARK: - App theme setting

enum AppTheme: String, CaseIterable, Identifiable {
    case system, dark, light
    var id: String { rawValue }

    var title: String {
        switch self {
        case .system: "System"
        case .dark:   "Dark"
        case .light:  "Light"
        }
    }

    var colorScheme: ColorScheme? {
        switch self {
        case .system: nil
        case .dark:   .dark
        case .light:  .light
        }
    }
}

// MARK: - Preference keys

enum PrefKey {
    static let theme        = "theme"
    static let verboseLogs  = "verboseLogs"
    static let autoStart    = "autoStart"
    static let haptics      = "haptics"
    static let liveActivity = "liveActivity"
    static let autoScroll   = "autoScroll"
    static let onboarded    = "hasOnboarded"
}

// MARK: - Colour helpers

extension UIColor {
    convenience init(hex: UInt32, alpha: CGFloat = 1) {
        self.init(
            red:   CGFloat((hex >> 16) & 0xFF) / 255,
            green: CGFloat((hex >> 8) & 0xFF) / 255,
            blue:  CGFloat(hex & 0xFF) / 255,
            alpha: alpha
        )
    }
}

extension Color {
    init(hex: UInt32, opacity: Double = 1) {
        self.init(uiColor: UIColor(hex: hex, alpha: opacity))
    }

    static func dynamic(dark: UInt32, light: UInt32, darkAlpha: CGFloat = 1, lightAlpha: CGFloat = 1) -> Color {
        Color(uiColor: UIColor { traits in
            traits.userInterfaceStyle == .light
                ? UIColor(hex: light, alpha: lightAlpha)
                : UIColor(hex: dark, alpha: darkAlpha)
        })
    }
}

// MARK: - Shared view pieces

/// Gothic screen header: small uppercase eyebrow + large display title + optional trailing controls.
struct ScreenHeader<Trailing: View>: View {
    let eyebrow: String
    let title: String
    @ViewBuilder var trailing: Trailing

    var body: some View {
        HStack(alignment: .bottom, spacing: 12) {
            VStack(alignment: .leading, spacing: 2) {
                Text(eyebrow)
                    .font(.eyebrow)
                    .tracking(1.7)
                    .textCase(.uppercase)
                    .foregroundStyle(Theme.mutedText)
                Text(title)
                    .font(.gothic(44))
                    .foregroundStyle(Theme.text)
                    .lineLimit(1)
                    .minimumScaleFactor(0.7)
                    .accessibilityAddTraits(.isHeader)
            }
            Spacer(minLength: 0)
            trailing
        }
        .padding(.horizontal, 20)
        .padding(.top, 8)
    }
}

extension ScreenHeader where Trailing == EmptyView {
    init(eyebrow: String, title: String) {
        self.init(eyebrow: eyebrow, title: title) { EmptyView() }
    }
}

/// iOS 26 Liquid Glass card.
struct GlassCard: ViewModifier {
    var radius: CGFloat = Theme.cardRadius
    var tint: Color = Theme.glassTint
    var interactive = false

    func body(content: Content) -> some View {
        #if GLASS_EFFECT
        content
            .glassEffect(interactive ? .regular.tint(tint).interactive() : .regular.tint(tint),
                         in: .rect(cornerRadius: radius, style: .continuous))
        #else
        content
            .background(.ultraThinMaterial, in: RoundedRectangle(cornerRadius: radius, style: .continuous))
        #endif
    }
}

extension View {
    func card(radius: CGFloat = Theme.cardRadius, tint: Color = Theme.glassTint, interactive: Bool = false) -> some View {
        modifier(GlassCard(radius: radius, tint: tint, interactive: interactive))
    }
}

/// Soft pink light behind every screen — gives the glass something to refract.
struct AmbientBackground: View {
    @Environment(\.colorScheme) private var scheme
    @Environment(\.accessibilityReduceMotion) private var reduceMotion

    var body: some View {
        TimelineView(.animation(minimumInterval: 1 / 30, paused: reduceMotion)) { context in
            let t = context.date.timeIntervalSinceReferenceDate
            let drift = CGSize(width: sin(t / 7) * 18, height: cos(t / 9) * 14)
            GeometryReader { geo in
                let w = geo.size.width, h = geo.size.height
                ZStack {
                    Theme.bg
                    Circle()
                        .fill(Theme.accent.opacity(scheme == .dark ? 0.30 : 0.45))
                        .frame(width: w * 0.95)
                        .blur(radius: 90)
                        .position(x: w * 0.95 + drift.width, y: h * 0.02 + drift.height)
                    Circle()
                        .fill(Theme.blush.opacity(scheme == .dark ? 0.16 : 0.6))
                        .frame(width: w * 0.75)
                        .blur(radius: 80)
                        .position(x: -w * 0.05 - drift.width, y: h * 0.72)
                    Circle()
                        .fill(Theme.accent.opacity(scheme == .dark ? 0.22 : 0.3))
                        .frame(width: w * 0.6)
                        .blur(radius: 100)
                        .position(x: w * 0.5, y: h * 0.58 + drift.height)
                }
            }
        }
        .ignoresSafeArea()
        .accessibilityHidden(true)
    }
}

/// Liquid-glass fill for primary actions: soft gradient + specular highlight + rim light.
struct LiquidFill: View {
    var shape: AnyShape = AnyShape(Capsule())
    var colors: [Color] = [Theme.accentHi, Theme.accent, Theme.accentLo]
    var glow: Color = Theme.accent

    var body: some View {
        ZStack {
            shape.fill(LinearGradient(colors: colors, startPoint: .topLeading, endPoint: .bottomTrailing))
            shape.fill(
                LinearGradient(colors: [.white.opacity(0.55), .white.opacity(0)],
                               startPoint: .top, endPoint: .center)
            )
            .padding(2)
            .blendMode(.screen)
            shape.stroke(.white.opacity(0.55), lineWidth: 1)
        }
        .shadow(color: glow.opacity(0.4), radius: 20, y: 12)
    }
}
