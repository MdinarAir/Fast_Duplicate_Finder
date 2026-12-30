import Foundation

/// One on-disk cache file per volume. Prefer the volume UUID so remounts stay stable;
/// fall back to a path prefix when the volume is offline.
struct CacheShardID: Hashable, Sendable {
    let token: String
    
    private static let cacheLock = NSLock()
    private static var shardByMountKey: [String: CacheShardID] = [:]
    
    var fileName: String {
        "scan_cache_\(token).plist"
    }
    
    /// Primary id for a live URL (mounted volume).
    /// Cached per mount-point prefix so bucketing 100k+ NAS paths does zero SMB RPCs.
    static func id(for url: URL) -> CacheShardID {
        let mountKey = mountPrefix(for: url.path)
        cacheLock.lock()
        if let cached = shardByMountKey[mountKey] {
            cacheLock.unlock()
            return cached
        }
        cacheLock.unlock()
        
        let probeURL = (mountKey == "/" || mountKey == "/Volumes") ? url : URL(fileURLWithPath: mountKey)
        let resolved: CacheShardID
        if let uuid = volumeUUID(probeURL) ?? volumeUUID(url) {
            resolved = CacheShardID(token: "u-\(uuid)")
        } else {
            resolved = fallback(forPath: url.path)
        }
        
        cacheLock.lock()
        shardByMountKey[mountKey] = resolved
        cacheLock.unlock()
        return resolved
    }
    
    static func resetCacheForTests() {
        cacheLock.lock()
        shardByMountKey.removeAll()
        cacheLock.unlock()
    }
    
    /// Ids to open when scanning `url` — UUID plus path fallback so a migrate-while-unmounted
    /// shard is still found and can be absorbed into the UUID file.
    static func lookupIDs(for url: URL) -> [CacheShardID] {
        let primary = id(for: url)
        let fallbackID = fallback(forPath: url.path)
        if fallbackID.token == primary.token { return [primary] }
        return [primary, fallbackID]
    }
    
    static func fallback(forPath raw: String) -> CacheShardID {
        let path = raw.standardizedPath
        if path.hasPrefix("/Volumes/") {
            let parts = path.split(separator: "/", omittingEmptySubsequences: true)
            if parts.count >= 2 {
                return CacheShardID(token: "p-Volumes-\(sanitize(String(parts[1])))")
            }
            return CacheShardID(token: "p-Volumes")
        }
        return CacheShardID(token: "p-boot")
    }
    
    static func id(forPath path: String) -> CacheShardID {
        let mountKey = mountPrefix(for: path)
        cacheLock.lock()
        if let cached = shardByMountKey[mountKey] {
            cacheLock.unlock()
            return cached
        }
        cacheLock.unlock()
        return id(for: URL(fileURLWithPath: path))
    }
    
    private static func mountPrefix(for path: String) -> String {
        if path.hasPrefix("/Volumes/") {
            let parts = path.split(separator: "/", omittingEmptySubsequences: true)
            if parts.count >= 2 {
                return "/Volumes/\(parts[1])"
            }
            return "/Volumes"
        }
        return "/"
    }
    
    private static func volumeUUID(_ url: URL) -> String? {
        let uuid = try? url.resourceValues(forKeys: [.volumeUUIDStringKey]).volumeUUIDString
        guard let uuid, !uuid.isEmpty else { return nil }
        return uuid
    }
    
    private static func sanitize(_ name: String) -> String {
        let allowed = CharacterSet.alphanumerics.union(CharacterSet(charactersIn: "-._"))
        return name.unicodeScalars.map { allowed.contains($0) ? Character($0) : "_" }.map(String.init).joined()
    }
}
