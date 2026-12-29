import Foundation

/// Runs one of the tools that come with macOS and returns what it printed.
public enum Shell {
    /// Returns nil if the tool is missing or does not finish in time.
    /// Some tools print their answer as an error message, so both outputs are kept.
    public static func run(_ tool: String, _ arguments: [String] = [], timeout: TimeInterval = 10) -> String? {
        guard FileManager.default.isExecutableFile(atPath: tool) else { return nil }
        let process = Process()
        process.executableURL = URL(fileURLWithPath: tool)
        process.arguments = arguments
        process.standardInput = FileHandle.nullDevice
        let pipe = Pipe()
        process.standardOutput = pipe
        process.standardError = pipe

        do { try process.run() } catch { return nil }
        // Read before waiting: a full pipe would otherwise block the tool for ever.
        let data = answer(within: timeout) {
            let data = pipe.fileHandleForReading.readDataToEndOfFile()
            process.waitUntilExit()
            return data
        }
        guard let data else {
            // First politely, so that it can tidy up. Some tools do not listen.
            process.terminate()
            DispatchQueue.global().asyncAfter(deadline: .now() + 3) { if process.isRunning { kill(process.processIdentifier, SIGKILL) } }
            return nil
        }
        return process.terminationReason == .exit ? String(decoding: data, as: UTF8.self) : nil
    }
}

/// Does the work on a thread of its own, but waits only so long for the answer. For everything that a broken or hostile
/// file could keep busy for ever.
func answer<Value>(within seconds: TimeInterval, _ work: @escaping () -> Value) -> Value? {
    let (box, done) = (Box<Value>(), DispatchSemaphore(value: 0))
    Thread.detachNewThread {
        box.value = work()
        done.signal()
    }
    return done.wait(timeout: .now() + seconds) == .success ? box.value : nil
}
private final class Box<Value>: @unchecked Sendable { var value: Value? }
