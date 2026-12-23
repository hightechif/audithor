import Foundation
import CryptoKit

/// A scratch directory holding everything derived from one scan.
///
/// The input is **never** modified: tools only read it, and all decoded
/// output is written here. The directory lives under the user's Caches folder
/// and is removed after the scan unless the user opts to keep it.
struct Workspace: Sendable {
    let root: URL
    var apktoolDir: URL { root.appendingPathComponent("apktool", isDirectory: true) }
    var jadxDir: URL { root.appendingPathComponent("jadx", isDirectory: true) }
    var bundleDir: URL { root.appendingPathComponent("bundle", isDirectory: true) }
    var frameworkDir: URL { root.appendingPathComponent("apktool-framework", isDirectory: true) }
    var metaInfDir: URL { root.appendingPathComponent("meta-inf", isDirectory: true) }
    /// Unzipped .ipa contents.
    var ipaDir: URL { root.appendingPathComponent("ipa", isDirectory: true) }
    /// Text extracted from iOS binaries and property lists.
    var extractedDir: URL { root.appendingPathComponent("extracted", isDirectory: true) }

    static func create(scanID: UUID) throws -> Workspace {
        let caches = try FileManager.default.url(for: .cachesDirectory, in: .userDomainMask,
                                                 appropriateFor: nil, create: true)
        let root = caches.appendingPathComponent("AudiThor/workspaces/\(scanID.uuidString)", isDirectory: true)
        try FileManager.default.createDirectory(at: root, withIntermediateDirectories: true)
        return Workspace(root: root)
    }

    func remove() { try? FileManager.default.removeItem(at: root) }

    /// Path relative to the workspace root, used in evidence so reports don't leak
    /// local directory names.
    func relativePath(_ url: URL) -> String {
        let r = root.standardizedFileURL.path
        let p = url.standardizedFileURL.path
        if p.hasPrefix(r) { return String(p.dropFirst(r.count + 1)) }
        return url.lastPathComponent
    }
}

enum FileHasher {
    /// SHA-256 and total size of a file, or of a folder (.xcarchive and .xcframework are folders).
    static func digest(of url: URL) throws -> (sha256: String, size: Int64) {
        let values = try url.resourceValues(forKeys: [.isDirectoryKey, .fileSizeKey])
        guard values.isDirectory == true else { return (try sha256(of: url), Int64(values.fileSize ?? 0)) }
        return try folderDigest(of: url)
    }

    /// Hashes every file's relative path and contents in sorted order. Symlinks contribute their
    /// target, not what they point to. `.DS_Store` is skipped because opening the folder in Finder adds it.
    private static func folderDigest(of root: URL) throws -> (String, Int64) {
        let fm = FileManager.default
        var total: Int64 = 0
        var hasher = SHA256()
        for path in try fm.subpathsOfDirectory(atPath: root.path).sorted() where !path.hasSuffix(".DS_Store") {
            try Task.checkCancellation()
            let file = root.appendingPathComponent(path)
            let attrs = try fm.attributesOfItem(atPath: file.path)
            let content: String
            switch attrs[.type] as? FileAttributeType {
            case .typeRegular:
                content = try sha256(of: file)
                total += (attrs[.size] as? NSNumber)?.int64Value ?? 0
            case .typeSymbolicLink: content = "-> " + (try fm.destinationOfSymbolicLink(atPath: file.path))
            default: continue
            }
            hasher.update(data: Data("\(path)\0\(content)\n".utf8))
        }
        return (hasher.finalize().map { String(format: "%02x", $0) }.joined(), total)
    }

    /// Streams the file through SHA-256 so large APKs don't need to fit in memory.
    static func sha256(of url: URL) throws -> String {
        let handle = try FileHandle(forReadingFrom: url)
        defer { try? handle.close() }
        var hasher = SHA256()
        while true {
            let chunk = try handle.read(upToCount: 1 << 20) ?? Data()
            if chunk.isEmpty { break }
            hasher.update(data: chunk)
        }
        return hasher.finalize().map { String(format: "%02x", $0) }.joined()
    }
}
