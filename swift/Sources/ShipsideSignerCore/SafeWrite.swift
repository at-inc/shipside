import Foundation

/// Writing signature files without following symbolic links (FORMAT §8.2).
public enum SafeWrite {
    /// Writes `bytes` to a new file at `path`:
    /// - every existing path component from `ledgerRoot` (if the path is inside it) down to the file
    ///   must not be a symbolic link, and missing directories are created without following links;
    /// - the file is created with `O_CREAT | O_EXCL | O_NOFOLLOW` (an existing file or link is refused);
    /// - the resolved directory must not be inside any of `forbidden` (the signer's own home).
    public static func write(_ bytes: [UInt8], to path: String, ledgerRoot: String?, forbidden: [URL]) throws {
        let target = URL(fileURLWithPath: path).standardizedFileURL
        let dir = target.deletingLastPathComponent()
        if let ledgerRoot {
            let root = URL(fileURLWithPath: ledgerRoot, isDirectory: true).standardizedFileURL
            let rootPath = root.path.hasSuffix("/") ? root.path : root.path + "/"
            if target.path.hasPrefix(rootPath) {
                try refuseLink(root.path)
                var cur = root
                for comp in dir.path.dropFirst(rootPath.count).split(separator: "/") {
                    cur = cur.appendingPathComponent(String(comp))
                    if try refuseLink(cur.path) == false {
                        guard mkdir(cur.path, 0o755) == 0 || errno == EEXIST else {
                            throw SignerCoreError("cannot create \(cur.path)")
                        }
                        _ = try refuseLink(cur.path)
                    }
                }
            }
        }
        try FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)
        let realDir = URL(fileURLWithPath: dir.path).resolvingSymlinksInPath().path
        for f in forbidden {
            let fr = f.resolvingSymlinksInPath().path
            if realDir == fr || realDir.hasPrefix(fr + "/") {
                throw SignerCoreError("refusing to write \(path): it is inside \(fr), the signer's own directory")
            }
        }
        let fd = open(target.path, O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW, 0o644)
        guard fd >= 0 else {
            let e = errno
            throw SignerCoreError(e == EEXIST ? "\(path) already exists (remove it first; it may be a planted link)"
                                  : "cannot create \(path): \(String(cString: strerror(e)))")
        }
        defer { close(fd) }
        var off = 0
        while off < bytes.count {
            let n = bytes[off...].withUnsafeBytes { Darwin.write(fd, $0.baseAddress, $0.count) }
            guard n > 0 else { throw SignerCoreError("cannot write \(path)") }
            off += n
        }
    }

    /// Throws if `path` is a symbolic link; returns whether it exists.
    @discardableResult
    static func refuseLink(_ path: String) throws -> Bool {
        var st = stat()
        guard lstat(path, &st) == 0 else { return false }
        if (st.st_mode & S_IFMT) == S_IFLNK {
            throw SignerCoreError("refusing: \(path) is a symbolic link inside the ledger")
        }
        return true
    }
}
