import Foundation
import SwiftData
import SQLite3

/// One-time import of the `history.sqlite` database written by versions that used GRDB.
///
/// All rows are saved in one transaction, and only then is the old file renamed to
/// `history-grdb-backup.sqlite`. If anything fails first, the old file stays where it
/// is and the next launch tries again; `scanID` is unique, so a retry can't duplicate rows.
struct LegacyHistory: Sendable {
    struct ImportError: LocalizedError {
        var message: String
        var errorDescription: String? { message }
    }

    private let source: URL
    private let backup: URL

    init(directory: URL) {
        source = directory.appendingPathComponent("history.sqlite")
        backup = directory.appendingPathComponent("history-grdb-backup.sqlite")
    }

    func importIfPresent(into container: ModelContainer) throws {
        let fm = FileManager.default
        guard fm.fileExists(atPath: source.path) else { return }

        let context = ModelContext(container)
        try readRows { context.insert($0) }
        try context.save()

        do {
            if fm.fileExists(atPath: backup.path) { try fm.removeItem(at: backup) }
            try fm.moveItem(at: source, to: backup)
        } catch {
            // Another AudiThor process may have finished the same import first.
            if fm.fileExists(atPath: source.path) { throw error }
        }
    }

    func deleteFiles() throws {
        for url in [source, backup] where FileManager.default.fileExists(atPath: url.path) {
            try FileManager.default.removeItem(at: url)
        }
    }

    private func readRows(_ body: (ScanRecord) -> Void) throws {
        var db: OpaquePointer?
        defer { sqlite3_close(db) }
        func check(_ code: Int32, _ expected: Int32 = SQLITE_OK) throws {
            guard code == expected else { throw ImportError(message: String(cString: sqlite3_errmsg(db))) }
        }

        // Read-write so SQLite can roll back an interrupted write; nothing is modified otherwise.
        try check(sqlite3_open_v2(source.path, &db, SQLITE_OPEN_READWRITE, nil))
        sqlite3_busy_timeout(db, 5000)

        var stmt: OpaquePointer?
        defer { sqlite3_finalize(stmt) }
        try check(sqlite3_prepare_v2(db, """
            SELECT id, startedAt, packageName, appLabel, versionName, fileName, sha256, riskScore, findingCount, payload
            FROM scan
            """, -1, &stmt, nil))

        func text(_ column: Int32) -> String? { sqlite3_column_text(stmt, column).map { String(cString: $0) } }

        // GRDB stores dates as UTC text.
        let dates = DateFormatter()
        dates.locale = Locale(identifier: "en_US_POSIX")
        dates.timeZone = TimeZone(identifier: "UTC")
        dates.dateFormat = "yyyy-MM-dd HH:mm:ss.SSS"

        var code = sqlite3_step(stmt)
        while code == SQLITE_ROW {
            guard let id = text(0).flatMap(UUID.init(uuidString:)),
                  let startedAt = text(1).flatMap(dates.date(from:)),
                  let blob = sqlite3_column_blob(stmt, 9) else {
                throw ImportError(message: "Unreadable scan record \(text(0) ?? "(no ID)")")
            }
            body(ScanRecord(scanID: id, startedAt: startedAt, packageName: text(2) ?? "unknown",
                            appLabel: text(3), versionName: text(4), fileName: text(5) ?? "",
                            sha256: text(6) ?? "", riskScore: Int(sqlite3_column_int64(stmt, 7)),
                            findingCount: Int(sqlite3_column_int64(stmt, 8)),
                            payload: Data(bytes: blob, count: Int(sqlite3_column_bytes(stmt, 9)))))
            code = sqlite3_step(stmt)
        }
        try check(code, SQLITE_DONE)
    }
}
