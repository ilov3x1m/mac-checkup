import CSensors
import Foundation

/// Keeps every processor core busy for a moment and watches what heat does to the speed.
/// Safe to run: macOS slows the chip down by itself long before anything could be damaged.
public final class CoolingTest: @unchecked Sendable {
    public struct Sample: Equatable, Sendable {
        public var second: Int
        public var celsius: Double?
        public var speed: Double          // work done per second of processor time
        public var state: ProcessInfo.ThermalState

        public init(second: Int, celsius: Double?, speed: Double, state: ProcessInfo.ThermalState) {
            self.second = second
            self.celsius = celsius
            self.speed = speed
            self.state = state
        }
    }

    private let lock = NSLock()
    private var stopped = false
    private var work = 0.0             // blocks of work done by all cores
    private var spent = 0.0            // processor time that took

    public init() {}
    public func stop() { lock.withLock { stopped = true } }
    private var isStopped: Bool { lock.withLock { stopped } }

    /// Blocks until done, so call it away from the main thread.
    public func run(seconds: Int = 45, onSample: @escaping (Sample) -> Void) -> [Sample] {
        let cores = ProcessInfo.processInfo.activeProcessorCount
        let workers = DispatchGroup()
        for _ in 0..<cores {
            // Threads of their own: on the shared queues they would leave no room for the rest of the app.
            workers.enter()
            let worker = Thread { [self] in
                defer { workers.leave() }
                while !isStopped {
                    let start = mc_thread_seconds()
                    _ = mc_hard_work()
                    let seconds = mc_thread_seconds() - start
                    lock.withLock { work += 1; spent += seconds }
                }
            }
            worker.qualityOfService = .userInitiated
            worker.start()
        }
        var samples: [Sample] = []
        var before = (work: 0.0, spent: 0.0)
        for second in 1...max(1, seconds) {
            Thread.sleep(forTimeInterval: 1)
            if isStopped { break }
            // Counting processor time instead of clock time keeps other busy apps out of the result:
            // they take turns away from the test, but only heat makes a turn less productive.
            let now = lock.withLock { (work: work, spent: spent) }
            let sample = Sample(second: second, celsius: Temperatures.read().chip,
                                speed: now.spent > before.spent ? (now.work - before.work) / (now.spent - before.spent) : 0,
                                state: ProcessInfo.processInfo.thermalState)
            before = now
            samples.append(sample)
            onSample(sample)
        }
        stop()
        workers.wait()
        return samples
    }

    /// Compares the best five seconds with the last five.
    public static func judge(_ samples: [Sample], hasFan: Bool) -> Finding {
        let title = "Cooling test"
        let meaning = "The test keeps every processor core busy. A Mac that cools well keeps most of its speed; one with blocked vents or a dead fan slows down sharply. This is a short test: it finds cooling that has failed, not cooling that is a little weak."
        guard samples.count >= 10 else {
            return Finding("cooling-test", .health, title, .unknown, "The test was stopped too early to judge.", meaning: meaning)
        }
        func average(_ part: ArraySlice<Sample>) -> Double { part.map(\.speed).reduce(0, +) / Double(part.count) }
        let best = (0...samples.count - 5).map { average(samples[$0..<$0 + 5]) }.max() ?? 0
        let kept = best > 0 ? Int((average(samples.suffix(5)) / best * 100).rounded()) : 0
        let peak = samples.compactMap(\.celsius).max()
        let worst = samples.map(\.state.rawValue).max() ?? 0
        let details = [Detail("Speed kept", "\(kept)%"), peak.map { Detail("Hottest", HealthChecks.degrees($0)) },
                       Detail("Length", "\(samples.count) seconds")].compactMap { $0 }

        if worst >= ProcessInfo.ThermalState.critical.rawValue || kept < 50 {
            return Finding("cooling-test", .health, title, .warning, kept < 50 ? "It slowed down to \(kept)% of its speed." : "macOS says the Mac overheated.", meaning: meaning,
                           advice: hasFan ? "Clean the vents and listen for the fan. If the fan stays silent while the Mac is hot, have it checked."
                               : "Try again on a hard, cool surface. If it is still this low, have the Mac checked.", details: details)
        }
        return Finding("cooling-test", .health, title, .good, "Cooling works. It kept \(kept)% of its speed\(peak.map { " and reached \(HealthChecks.degrees($0))" } ?? "").", meaning: meaning, details: details)
    }
}
