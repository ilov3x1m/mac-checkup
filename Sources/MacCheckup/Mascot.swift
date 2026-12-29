import CheckupCore
import SwiftUI

/// The mascot is Stealth, a small jet that takes off, because the app watches over the Mac. A tiny sign at the end of its trail and the
/// eyes of the jet stand for something real, so one look says how the Mac is doing.
enum Mood: CaseIterable {
    case asleep         // nothing is wrong, but live protection is off
    case content        // nothing is wrong, and live protection is on
    case busy           // checking or sweeping
    case curious        // something deserves a look
    case alarmed        // a problem, or a suspicious file that waits for an answer

    /// The most urgent thing wins. Sleep comes last, so it never hides a warning.
    static func of(hasAlerts: Bool, isBusy: Bool, worst: Status?, isProtected: Bool) -> Mood {
        if hasAlerts { return .alarmed }
        if isBusy { return .busy }
        if worst == .problem { return .alarmed }
        if worst == .warning { return .curious }
        return isProtected ? .content : .asleep
    }

    var words: String {
        switch self {
        case .asleep: return "asleep, because live protection is off"
        case .content: return "content"
        case .busy: return "busy checking"
        case .curious: return "curious about something"
        case .alarmed: return "alarmed"
        }
    }
}

// MARK: The drawings

/// A drawing made of square dots. Every letter is a dot, and a full stop is nothing.
struct Drawing {
    let width: CGFloat, height: CGFloat
    fileprivate let path: Path              // one dot is one point

    init(_ rows: String...) {
        (width, height) = (CGFloat(rows.map(\.count).max() ?? 0), CGFloat(rows.count))
        var all = Path()
        for (y, row) in rows.enumerated() {
            for (x, dot) in row.enumerated() where dot != "." { all = all.union(Path(CGRect(x: x, y: y, width: 1, height: 1))) }      // one outline, without seams
        }
        path = all
    }

    static let jet = Drawing(
        "..........#..........",
        ".........###.........",
        ".........###.........",
        "........#####........",
        ".......#######.......",
        ".......#######.......",
        "......#########......",
        ".....###########.....",
        "....#############....",
        "...###############...",
        "..#################..",
        ".###################.",
        "######.#######.######",
        "###.....##.##.....###")
    static let flames = [Drawing("##.##", "##.##", ".#.#."), Drawing("##.##", "##.##", "#...#")]
    static let trail = [Drawing("#", ".", "#"), Drawing(".", "#", ".")]
    static let padlock = Drawing(".###.", ".#.#.", "#####", "#####", "#####")

    // The tiny signs, never more than 7 by 5 dots
    static let check = Drawing("......#", ".....##", "#...##.", "##.##..", ".###...")
    static let pulse = Drawing("..#....", "..#....", ".#.#...", "#..#.##", "....#..")
    static let question = Drawing("###", "..#", ".##", "...", ".#.")
    static let warning = Drawing("##", "##", "##", "..", "##")
    static let sleep = [Drawing("####", "..#.", ".#..", "####"), Drawing("#####", "...#.", "..#..", ".#...", "#####")]
}

private struct Dots: Shape {
    let drawing: Drawing
    func path(in area: CGRect) -> Path { drawing.path.applying(CGAffineTransform(scaleX: area.width / drawing.width, y: area.height / drawing.height)) }
}

/// The colours of the jet itself. They are the same in light and dark, like those of a toy.
enum Paint {
    static let ink = Color(red: 0.067, green: 0.067, blue: 0.067), paper = Color(red: 0.969, green: 0.922, blue: 0.839)
    static let green = Color(red: 0.23, green: 0.45, blue: 0.24), smoke = Color(red: 0.80, green: 0.70, blue: 0.55), orange = Color(red: 0.76, green: 0.40, blue: 0.10), red = Color(red: 0.74, green: 0.20, blue: 0.14)
    static let flame = Color(red: 0.93, green: 0.55, blue: 0.20)
}

private extension Drawing {
    /// "x" and "y" are the place of the top left dot, counted in dots.
    func filled(_ colour: Color, dot: CGFloat, x: CGFloat = 0, y: CGFloat = 0) -> some View {
        Dots(drawing: self).fill(colour).frame(width: width * dot, height: height * dot).offset(x: x * dot, y: y * dot)
    }
    /// A light edge like that of a sticker, so that black can be seen on any wallpaper
    func edge(dot: CGFloat, width edge: CGFloat = 1) -> some View {
        Dots(drawing: self).stroke(Paint.paper, style: StrokeStyle(lineWidth: edge * dot, lineJoin: .miter)).frame(width: width * dot, height: height * dot)
    }
}

/// Only the jet, 21 by 14 dots
struct Jet: View {
    let dot: CGFloat
    var mood = Mood.content
    var isBlinking = false
    var look: CGFloat = 0           // -1 is left, 1 is right
    var body: some View {
        ZStack(alignment: .topLeading) {
            Drawing.jet.edge(dot: dot)
            Drawing.jet.filled(Paint.ink, dot: dot)
            eyes
        }
        .frame(width: 21 * dot, height: 14 * dot, alignment: .topLeading)
    }

    fileprivate var eyes: some View {
        ForEach([CGFloat(8), 12], id: \.self) { x in
            if isBlinking, mood != .asleep { eye(x: x, y: 6, width: 1, height: 1) }
            else {
                switch mood {
                case .asleep: eye(x: x == 8 ? 7 : 12, y: 7, width: 2, height: 1)
                case .alarmed: eye(x: x, y: 4, width: 1, height: 3)
                case .curious: eye(x: x, y: x == 8 ? 5 : 4, width: 1, height: x == 8 ? 2 : 3)        // one eyebrow up
                default: eye(x: x, y: 5, width: 1, height: 2)
                }
            }
        }
    }

    private func eye(x: CGFloat, y: CGFloat, width: CGFloat, height: CGFloat) -> some View {
        Rectangle().fill(.white).frame(width: width * dot, height: height * dot).offset(x: (x + look * 0.5) * dot, y: y * dot)
    }
}

// MARK: The mascot

/// Draws the jet on a field of 20 by 20 dots: nose up on the right, trail and sign down on the left.
struct Mascot: View {
    static let name = "Stealth"
    static let climbing = 45.0

    let mood: Mood
    var isVPNOn = false             // shows a tiny padlock
    var isWaving = false
    var size: CGFloat = 100
    /// Small pictures inside the window stand still.
    var isLively = true

    @Environment(\.accessibilityReduceMotion) private var reducesMotion
    @Environment(\.displayScale) private var displayScale
    @State private var pose = Pose()
    @State private var hasWarned = false

    /// What moves
    private struct Pose: Equatable {
        var isBlinking = false
        var look: CGFloat = 0
        var rise: CGFloat = 0       // in dots
        var squash: CGFloat = 0     // above 0 is flat, below 0 is tall
        var tilt: Double = 0
        var flame = 0
        var columns: CGFloat = 7    // how much of the heartbeat can be seen
        var isFlashing = false
        var dream = 1
    }

    /// Dots look best if they are made of whole pixels.
    private func whole(_ length: CGFloat) -> CGFloat {
        let pixels = length * displayScale
        return (pixels < 1 ? pixels : pixels.rounded(.down)) / displayScale
    }
    private var dot: CGFloat { whole(size / 20) }
    private var small: CGFloat { whole(size / 20 * 0.6) }         // the signs are meant to be tiny

    var body: some View {
        ZStack {
            Paint.paper.opacity(0.01).frame(width: 9 * dot, height: 9 * dot).position(x: 4.5 * dot, y: 15.5 * dot)         // a click on the sign counts as well
            jet.scaleEffect(x: 1 + pose.squash * 0.6, y: 1 - pose.squash, anchor: .bottom)
                .offset(y: -pose.rise * dot)
                .rotationEffect(.degrees(Self.climbing + pose.tilt + (isWaving && !isLively ? -14 : 0)))
                .position(x: 14.2 * dot, y: 5.8 * dot)
            sign.opacity(pose.isFlashing ? 0 : 1).position(x: 3 * dot, y: 17 * dot)
            if isVPNOn {
                Sign(drawing: .padlock, colour: Paint.ink, dot: small).position(x: 8.4 * dot, y: 17 * dot).transition(.scale(scale: 0.3).combined(with: .opacity))
            }
        }
        .frame(width: 20 * dot, height: 20 * dot)
        .frame(width: size, height: size)
        .animation(reducesMotion ? nil : .spring(duration: 0.45, bounce: 0.35), value: mood)
        .animation(reducesMotion ? nil : .spring(duration: 0.45, bounce: 0.35), value: isVPNOn)
        .task(id: Moving(mood: mood, isWaving: isWaving, isAllowed: isLively && !reducesMotion)) { await live() }
        .accessibilityElement(children: .ignore)
        .accessibilityLabel("\(Self.name) is \(mood.words)" + (isVPNOn ? ", and the VPN is on" : ""))
    }

    /// The trail belongs to the jet, so it moves along. Asleep the engines are off.
    private var jet: some View {
        ZStack(alignment: .topLeading) {
            if mood != .asleep {
                Drawing.flames[pose.flame].filled(Paint.flame, dot: dot, x: 8, y: 14)
                Drawing.trail[pose.flame].filled(trail, dot: dot, x: 10, y: 18)
            }
            Jet(dot: dot, mood: mood, isBlinking: pose.isBlinking, look: pose.look)
        }
        .frame(width: 21 * dot, height: 14 * dot, alignment: .topLeading)
    }

    private var trail: Color {
        switch mood {
        case .asleep, .content, .busy: return Paint.smoke
        case .curious: return Paint.orange
        case .alarmed: return Paint.red
        }
    }

    @ViewBuilder private var sign: some View {
        switch mood {
        case .asleep: Sign(drawing: .sleep[pose.dream], colour: Paint.ink, dot: small)
        case .content: Sign(drawing: .check, colour: Paint.green, dot: small)
        case .busy: Sign(drawing: .pulse, colour: Paint.green, dot: small).mask(alignment: .leading) { Rectangle().frame(width: (pose.columns + 1) * small).padding(-small) }
        case .curious: Sign(drawing: .question, colour: Paint.orange, dot: small)
        case .alarmed: Sign(drawing: .warning, colour: Paint.red, dot: small)
        }
    }

    private struct Sign: View {
        let drawing: Drawing, colour: Color, dot: CGFloat
        var body: some View {
            ZStack(alignment: .topLeading) { drawing.edge(dot: dot, width: 2); drawing.filled(colour, dot: dot) }.frame(width: drawing.width * dot, height: drawing.height * dot, alignment: .topLeading)
        }
    }

    // MARK: The movements

    private struct Moving: Equatable { let mood: Mood, isWaving: Bool, isAllowed: Bool }

    /// Short movements with long pauses. A drawing that never stands still would keep the processor awake all day.
    private func live() async {
        withAnimation(.easeOut(duration: 0.2)) { pose = Pose() }
        if mood != .alarmed { hasWarned = false }
        guard isLively, !reducesMotion else { return }
        if isWaving { await waggle() }
        while !Task.isCancelled {
            switch mood {
            case .content:
                await rest(.random(in: 3...7))
                switch Int.random(in: 0..<10) {
                case 0..<4: await blink()
                case 4..<6: await glance()
                case 6..<8: await burn()
                default: await climb()
                }
            case .curious:
                await rest(.random(in: 3...7))
                if Bool.random() { await blink() } else { await glance() }
            case .busy:
                // A heartbeat runs along, and the eyes follow it.
                for column in 0...7 { await move(nil, wait: 0.09) { ($0.columns, $0.look, $0.flame) = (CGFloat(column), CGFloat(column) / 3.5 - 1, column % 2) } }
                await rest(0.6)
            case .alarmed:
                // Once with all its might. Some problems last for weeks, and nobody wants to see it jump all day.
                if !hasWarned {
                    hasWarned = true
                    for _ in 0..<2 { await climb() }
                    for _ in 0..<3 { await flash() }
                }
                await rest(.random(in: 6...10))
                if Bool.random() { await blink() } else { await flash() }
            case .asleep:
                await move(.easeInOut(duration: 1.1), wait: 1.1) { ($0.squash, $0.dream) = (0.05, 0) }
                await move(.easeInOut(duration: 1.1), wait: 5) { ($0.squash, $0.dream) = (0, 1) }
            }
        }
    }

    private func blink() async {
        await move(nil, wait: 0.13) { $0.isBlinking = true }
        await move(nil, wait: 0.12) { $0.isBlinking = false }
    }

    private func flash() async {
        await move(nil, wait: 0.25) { $0.isFlashing = true }
        await move(nil, wait: 0.25) { $0.isFlashing = false }
    }

    private func glance() async {
        let side: CGFloat = Bool.random() ? 1 : -1
        await move(.spring(duration: 0.3), wait: 0.9) { ($0.look, $0.tilt) = (side, Double(side) * 3) }
        await move(.spring(duration: 0.3), wait: 0.3) { ($0.look, $0.tilt) = (0, 0) }
    }

    /// Back first, then up along its nose with the engines roaring, and a soft return
    private func climb() async {
        await move(.easeOut(duration: 0.12), wait: 0.12) { ($0.squash, $0.rise) = (0.07, -0.4) }
        await move(.easeOut(duration: 0.2), wait: 0.1) { ($0.squash, $0.rise) = (-0.03, 1.3) }
        await burn()
        await move(.easeIn(duration: 0.2), wait: 0.2) { ($0.squash, $0.rise) = (0.05, 0) }
        await move(.spring(duration: 0.3, bounce: 0.5), wait: 0.3) { $0.squash = 0 }
    }

    /// The flames flicker.
    private func burn() async { for number in 1...6 { await move(nil, wait: 0.08) { $0.flame = number % 2 } } }

    /// Pilots rock their wings to say hello.
    private func waggle() async {
        for angle in [-14.0, 12, -9, 6] { await move(.easeInOut(duration: 0.16), wait: 0.16) { $0.tilt = angle } }
        await move(.spring(duration: 0.3, bounce: 0.4), wait: 0.3) { $0.tilt = 0 }
    }

    private func move(_ animation: Animation?, wait: Double, _ change: (inout Pose) -> Void) async {
        guard !Task.isCancelled else { return }
        var next = pose
        change(&next)
        withAnimation(animation) { pose = next }
        await rest(wait)
    }

    private func rest(_ seconds: Double) async { try? await Task.sleep(for: .seconds(seconds)) }
}
