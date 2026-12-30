import Foundation

private final class BlockingIOResumeGate: @unchecked Sendable {
    private let lock = NSLock()
    private var resumed = false
    
    func tryClaim() -> Bool {
        lock.lock()
        defer { lock.unlock() }
        if resumed { return false }
        resumed = true
        return true
    }
}

/// Runs blocking POSIX / FileManager / FileHandle I/O on a dedicated GCD queue
/// so slow SMB / NAS syscalls never starve Swift's cooperative thread pool.
enum BlockingIO {
    private static let queue = DispatchQueue(
        label: "com.finddup.blocking.io",
        qos: .userInitiated,
        attributes: .concurrent
    )
    
    /// Execute blocking work off the Swift cooperative thread pool.
    static func run<T: Sendable>(_ work: @escaping @Sendable () -> T) async -> T {
        await withCheckedContinuation { continuation in
            queue.async {
                continuation.resume(returning: work())
            }
        }
    }
    
    /// Execute blocking work with a wall-clock timeout. If a single NAS file stalls
    /// (e.g., unresponsive SMB handle), resumes with `fallback` so the scan keeps moving.
    static func runWithTimeout<T: Sendable>(
        seconds: TimeInterval,
        fallback: T,
        _ work: @escaping @Sendable () -> T
    ) async -> T {
        await withCheckedContinuation { continuation in
            let gate = BlockingIOResumeGate()
            
            queue.async {
                let value = work()
                if gate.tryClaim() {
                    continuation.resume(returning: value)
                }
            }
            
            queue.asyncAfter(deadline: .now() + seconds) {
                if gate.tryClaim() {
                    continuation.resume(returning: fallback)
                }
            }
        }
    }
}
