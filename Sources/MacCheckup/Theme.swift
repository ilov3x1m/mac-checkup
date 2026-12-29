import AppKit
import CheckupCore
import SwiftUI

/// Warm paper, white cards and black ink. Every text colour is readable on every background, see WindowTests.
enum Theme {
    static let background = color(light: 0xF5EEE1, dark: 0x1D1A17)
    static let sidebar = color(light: 0xEBE1CF, dark: 0x171412)
    static let card = color(light: 0xFFFDF9, dark: 0x292521)
    static let line = color(light: 0xE0D5C1, dark: 0x3F3933)
    static let text = color(light: 0x221D18, dark: 0xF7F0E3)
    static let quiet = color(light: 0x675B4C, dark: 0xBDB09D)
    static let accent = color(light: 0x7D5228, dark: 0xE3BD8B)
    static let button = color(light: 0x221D18, dark: 0xF1E5CF)
    static let onButton = color(light: 0xFFFDF9, dark: 0x221D18)
    static let green = color(light: 0x3B6637, dark: 0x9CC48F)
    static let orange = color(light: 0x8F4E10, dark: 0xEBA75C)
    static let red = color(light: 0xA23426, dark: 0xF08A78)
    static let off = color(light: 0xC9BCA6, dark: 0x5B5249)
    static let corner: CGFloat = 14
    static let smallCorner: CGFloat = 10

    private static func color(light: Int, dark: Int) -> Color {
        Color(nsColor: NSColor(name: nil) { appearance in
            let value = appearance.bestMatch(from: [.aqua, .darkAqua]) == .darkAqua ? dark : light
            return NSColor(srgbRed: CGFloat(value >> 16 & 0xff) / 255, green: CGFloat(value >> 8 & 0xff) / 255, blue: CGFloat(value & 0xff) / 255, alpha: 1)
        })
    }
}

extension Status {
    var color: Color {
        switch self {
        case .good: return Theme.green
        case .info, .unknown: return Theme.quiet
        case .warning: return Theme.orange
        case .problem: return Theme.red
        }
    }
    /// Each status has its own shape, so nobody has to rely on colour.
    var symbol: String {
        switch self {
        case .good: return "checkmark.circle.fill"
        case .info: return "info.circle.fill"
        case .unknown: return "questionmark.circle"
        case .warning: return "exclamationmark.triangle.fill"
        case .problem: return "xmark.octagon.fill"
        }
    }
}

/// A switch that is dark when it is on. The one of macOS turns grey as soon as another window is in front, and then
/// nobody can see whether the protection is on. Its knob has a face: asleep when off, awake when on.
struct CozySwitch: ToggleStyle {
    @Environment(\.accessibilityReduceMotion) private var reducesMotion
    func makeBody(configuration: Configuration) -> some View {
        Button { configuration.isOn.toggle() } label: {
            Capsule().fill(configuration.isOn ? Theme.button : Theme.off).frame(width: 44, height: 26)
                .overlay(alignment: configuration.isOn ? .trailing : .leading) { knob(isOn: configuration.isOn).padding(3) }
                .animation(reducesMotion ? nil : .spring(duration: 0.32, bounce: 0.35), value: configuration.isOn)
                .contentShape(Capsule())
        }
        .buttonStyle(.plain)
        .accessibilityRepresentation { Toggle(isOn: configuration.$isOn) { configuration.label } }
    }

    private func knob(isOn: Bool) -> some View {
        Circle().fill(isOn ? Theme.onButton : Color(red: 1, green: 0.97, blue: 0.91)).frame(width: 20, height: 20)
            .overlay { HStack(spacing: 4) { ForEach(0..<2, id: \.self) { _ in Capsule().fill(isOn ? Theme.button : Color(red: 0.13, green: 0.11, blue: 0.09)).frame(width: isOn ? 2.6 : 4, height: isOn ? 4.6 : 1.4) } } }
            .shadow(color: .black.opacity(0.2), radius: 1, y: 0.5)
    }
}

/// Gives way a little when it is pressed.
private struct Press: ViewModifier {
    @Environment(\.accessibilityReduceMotion) private var reducesMotion
    let isPressed: Bool
    func body(content: Content) -> some View {
        content.scaleEffect(isPressed && !reducesMotion ? 0.95 : 1).animation(.spring(duration: 0.25, bounce: 0.5), value: isPressed)
    }
}

struct MainButton: ButtonStyle {
    @Environment(\.isEnabled) private var isEnabled
    func makeBody(configuration: Configuration) -> some View {
        configuration.label.font(.system(size: 13, weight: .semibold)).foregroundStyle(Theme.onButton)
            .padding(.horizontal, 16).frame(height: 32)
            .background(Theme.button.opacity(isEnabled ? (configuration.isPressed ? 0.8 : 1) : 0.45), in: Capsule())
            .contentShape(Capsule()).modifier(Press(isPressed: configuration.isPressed))
    }
}

struct QuietButton: ButtonStyle {
    @Environment(\.isEnabled) private var isEnabled
    func makeBody(configuration: Configuration) -> some View {
        configuration.label.font(.system(size: 13, weight: .medium)).foregroundStyle(Theme.text.opacity(isEnabled ? 1 : 0.45))
            .padding(.horizontal, 14).frame(height: 32)
            .background(configuration.isPressed ? Theme.line : Theme.card, in: Capsule(style: .circular))
            .overlay(Capsule(style: .circular).stroke(Theme.line, lineWidth: 1.5))
            .contentShape(Capsule()).modifier(Press(isPressed: configuration.isPressed))
    }
}

extension View {
    func card() -> some View {
        frame(maxWidth: .infinity, alignment: .leading)
            .background { RoundedRectangle(cornerRadius: Theme.corner).fill(Theme.card).shadow(color: Color(red: 0.35, green: 0.25, blue: 0.12).opacity(0.1), radius: 5, y: 2) }
            .overlay(RoundedRectangle(cornerRadius: Theme.corner).stroke(Theme.line))
    }
}
