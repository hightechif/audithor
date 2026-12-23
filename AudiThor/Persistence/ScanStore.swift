import Foundation
import SwiftData

/// One saved scan. The summary fields are denormalised for the sidebar; the full
/// `ScanResult` is stored as a JSON payload so the schema can evolve without
/// migrations for every new field.
@Model
final class ScanRecord {
    @Attribute(.unique) var scanID: UUID
    var startedAt: Date
    var packageName: String
    var appLabel: String?
    var versionName: String?
    var fileName: String
    var sha256: String
    var riskScore: Int
    var findingCount: Int
    var payload: Data

    init(scanID: UUID, startedAt: Date, packageName: String, appLabel: String?, versionName: String?,
         fileName: String, sha256: String, riskScore: Int, findingCount: Int, payload: Data) {
        self.scanID = scanID
        self.startedAt = startedAt
        self.packageName = packageName
        self.appLabel = appLabel
        self.versionName = versionName
        self.fileName = fileName
        self.sha256 = sha256
        self.riskScore = riskScore
        self.findingCount = findingCount
        self.payload = payload
    }
}

/// Local scan history, stored with SwiftData at
/// `~/Library/Application Support/AudiThor/history.store`.
///
/// Every operation uses its own `ModelContext`, so the store can be called from
/// any thread; models never leave this type.
final class ScanStore: Sendable {
    private let container: ModelContainer
    private let legacy: LegacyHistory?

    /// Set when history from an older version exists but could not be imported.
    /// The old file is left in place, so the import is retried on the next launch.
    let legacyImportError: Error?

    static func defaultURL() throws -> URL {
        let support = try FileManager.default.url(for: .applicationSupportDirectory, in: .userDomainMask,
                                                  appropriateFor: nil, create: true)
        let dir = support.appendingPathComponent("AudiThor", isDirectory: true)
        try FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)
        return dir.appendingPathComponent("history.store")
    }

    init(url: URL? = nil) throws {
        let url = try url ?? ScanStore.defaultURL()
        let container = try ModelContainer(for: ScanRecord.self,
                                           configurations: ModelConfiguration(url: url, cloudKitDatabase: .none))
        let legacy = LegacyHistory(directory: url.deletingLastPathComponent())
        self.container = container
        self.legacy = legacy
        do {
            try legacy.importIfPresent(into: container)
            legacyImportError = nil
        } catch {
            legacyImportError = error
        }
    }

    /// In-memory store (used when the on-disk database cannot be opened).
    init(inMemory: Void) throws {
        container = try ModelContainer(for: ScanRecord.self,
                                       configurations: ModelConfiguration(isStoredInMemoryOnly: true,
                                                                          cloudKitDatabase: .none))
        legacy = nil
        legacyImportError = nil
    }

    private static let encoder: JSONEncoder = {
        let e = JSONEncoder()
        e.dateEncodingStrategy = .iso8601
        return e
    }()

    private static let decoder: JSONDecoder = {
        let d = JSONDecoder()
        d.dateDecodingStrategy = .iso8601
        return d
    }()

    /// Inserts the scan, or replaces the saved one with the same ID.
    func save(_ scan: ScanResult) throws {
        let context = ModelContext(container)
        context.insert(ScanRecord(scanID: scan.id, startedAt: scan.startedAt, packageName: scan.app.packageName,
                                  appLabel: scan.app.appLabel, versionName: scan.app.versionName,
                                  fileName: scan.input.fileName, sha256: scan.input.sha256,
                                  riskScore: scan.riskScore, findingCount: scan.findings.count,
                                  payload: try Self.encoder.encode(scan)))
        try context.save()
    }

    func summaries() throws -> [ScanSummary] {
        var descriptor = FetchDescriptor<ScanRecord>(sortBy: [SortDescriptor(\.startedAt, order: .reverse)])
        // Everything except `payload`, which can be large.
        descriptor.propertiesToFetch = [\.scanID, \.startedAt, \.packageName, \.appLabel, \.versionName,
                                        \.fileName, \.sha256, \.riskScore, \.findingCount]
        let context = ModelContext(container)
        return try context.fetch(descriptor).map { r in
            ScanSummary(id: r.scanID, startedAt: r.startedAt, packageName: r.packageName,
                        appLabel: r.appLabel, versionName: r.versionName, fileName: r.fileName,
                        sha256: r.sha256, riskScore: r.riskScore, findingCount: r.findingCount)
        }
    }

    func load(_ id: UUID) throws -> ScanResult? {
        let context = ModelContext(container)
        guard let record = try context.fetch(Self.descriptor(for: id)).first else { return nil }
        return try Self.decoder.decode(ScanResult.self, from: record.payload)
    }

    func delete(_ id: UUID) throws {
        let context = ModelContext(container)
        for record in try context.fetch(Self.descriptor(for: id)) { context.delete(record) }
        try context.save()
    }

    /// Deletes every scan, including the pre-SwiftData files kept by the import.
    func deleteAll() throws {
        let context = ModelContext(container)
        try context.delete(model: ScanRecord.self)
        try context.save()
        try legacy?.deleteFiles()
    }

    private static func descriptor(for id: UUID) -> FetchDescriptor<ScanRecord> {
        FetchDescriptor(predicate: #Predicate { $0.scanID == id })
    }
}
