import SwiftUI
import Combine
import AppKit
import UniformTypeIdentifiers

enum SidebarItem: Hashable {
    case newScan
    case compare
    case tools
    case scan(UUID)
}

/// Keys for user preferences (shared with @AppStorage in views).
enum PrefKey {
    static let acceptedNotice = "acceptedAuthorizedUseNotice.v1"
    static let cveMode = "cveMode"
    static let runJadx = "runJadx"
    static let scanThirdParty = "scanThirdPartyCode"
    static let keepWorkspace = "keepWorkspace"
    static let maxEvidence = "maxEvidencePerFinding"
}

/// An alert shown over the main window.
struct AppAlert {
    var title: String
    var message: String
    var offersToolSetup = false

    init(title: String, message: String) {
        self.title = title
        self.message = message
    }

    init(scanError error: Error) {
        let pipelineError = error as? PipelineError
        title = pipelineError?.alertTitle ?? "The scan didn't finish"
        message = error.localizedDescription
        if case .missingTools = pipelineError { offersToolSetup = true }
    }
}

@MainActor
final class AppModel: ObservableObject {
    struct RunState {
        var platform: Platform
        var fileName: String
        var progress: PipelineProgress
        var completedStages: Set<PipelineStage> = []
        var log: [String] = []
        var task: Task<Void, Never>?
    }

    @Published var tools: ToolEnvironment?
    @Published var isDetectingTools = false
    @Published var history: [ScanSummary] = []
    @Published var selection: SidebarItem? = .newScan
    @Published var run: RunState?
    @Published var alert: AppAlert?
    @Published private(set) var scanCache: [UUID: ScanResult] = [:]

    let store: ScanStore
    let storeWarning: String?

    init() {
        do {
            store = try ScanStore()
            storeWarning = store.legacyImportError.map {
                "Scans saved by an older version could not be imported (\($0.localizedDescription)). They were left untouched."
            }
        } catch {
            // Fall back to an in-memory database so the app remains usable.
            store = try! ScanStore(inMemory: ())
            storeWarning = "Scan history could not be opened (\(error.localizedDescription)). Scans will not be saved this session."
        }
        reloadHistory()
        Task { await refreshTools() }
    }

    // MARK: Tools

    func refreshTools() async {
        isDetectingTools = true
        tools = await Task.detached(priority: .userInitiated) { await ToolLocator.detect() }.value
        isDetectingTools = false
    }

    // MARK: History

    func reloadHistory() {
        history = (try? store.summaries()) ?? []
    }

    func scan(_ id: UUID) -> ScanResult? {
        if let s = scanCache[id] { return s }
        guard let s = try? store.load(id) else { return nil }
        scanCache[id] = s
        return s
    }

    func delete(_ id: UUID) {
        try? store.delete(id)
        scanCache[id] = nil
        if selection == .scan(id) { selection = .newScan }
        reloadHistory()
    }

    func scans(for platform: Platform) -> [ScanSummary] {
        history.filter { $0.platform == platform }
    }

    // MARK: Scanning

    /// Required tools missing for one platform; empty while tools are still being detected.
    func missingTools(for platform: Platform) -> [ExternalTool] {
        tools?.missingRequired(for: platform) ?? []
    }

    func chooseAndScan(_ platform: Platform) {
        let panel = NSOpenPanel()
        let filter = OpenPanelFilter(platform: platform)
        panel.delegate = filter
        panel.allowsMultipleSelection = false
        // .xcarchive and .xcframework are folders, and macOS only treats them as files when Xcode is installed.
        panel.canChooseDirectories = platform == .ios
        panel.message = "Choose an \(platform.title) build (\(platform.extensionList)) you are authorized to assess."
        panel.prompt = "Scan"
        let response = withExtendedLifetime(filter) { panel.runModal() }
        if response == .OK, let url = panel.url { startScan(url) }
    }

    func options() -> ScanOptions {
        let d = UserDefaults.standard
        var o = ScanOptions()
        o.cveMode = CVEMode(rawValue: d.string(forKey: PrefKey.cveMode) ?? "") ?? .off
        o.runJadx = d.object(forKey: PrefKey.runJadx) as? Bool ?? true
        o.scanThirdPartyCode = d.bool(forKey: PrefKey.scanThirdParty)
        o.keepWorkspace = d.bool(forKey: PrefKey.keepWorkspace)
        let maxEv = d.integer(forKey: PrefKey.maxEvidence)
        o.maxEvidencePerFinding = maxEv > 0 ? maxEv : 25
        return o
    }

    func startScan(_ url: URL) {
        guard run == nil else {
            alert = AppAlert(title: "A scan is already running", message: "Cancel it before starting another.")
            return
        }
        guard let platform = Platform(fileExtension: url.pathExtension) else {
            alert = AppAlert(scanError: PipelineError.unsupportedFile(url.pathExtension.lowercased()))
            return
        }
        guard let tools else {
            alert = AppAlert(title: "Still checking your tools", message: "Try again in a moment.")
            return
        }
        let missing = tools.missingRequired(for: platform)
        guard missing.isEmpty else {
            alert = AppAlert(scanError: PipelineError.missingTools(missing))
            return
        }

        let opts = options()
        let initial = PipelineProgress(stage: .hashing, fraction: 0, message: "Starting…")
        run = RunState(platform: platform, fileName: url.lastPathComponent, progress: initial, log: ["Input: \(url.path)"])
        selection = .newScan

        let pipeline = AnalysisPipeline(tools: tools, options: opts) { [self] p in
            Task { @MainActor in self.apply(p) }
        }
        let task = Task.detached(priority: .userInitiated) { [self] in
            let accessing = url.startAccessingSecurityScopedResource()
            defer { if accessing { url.stopAccessingSecurityScopedResource() } }
            do {
                let result = try await pipeline.run(input: url)
                await self.finish(result)
            } catch is CancellationError {
                await self.fail(nil)
            } catch {
                await self.fail(AppAlert(scanError: error))
            }
        }
        run?.task = task
    }

    func cancelScan() {
        run?.task?.cancel()
    }

    private func apply(_ p: PipelineProgress) {
        guard var r = run else { return }
        if p.stage != r.progress.stage { r.completedStages.insert(r.progress.stage) }
        if p.message != r.progress.message { r.log.append(p.message) }
        if r.log.count > 300 { r.log.removeFirst(r.log.count - 300) }
        r.progress = p
        run = r
    }

    private func finish(_ result: ScanResult) {
        do { try store.save(result) } catch { alert = AppAlert(title: "The scan couldn't be saved", message: error.localizedDescription) }
        scanCache[result.id] = result
        run = nil
        reloadHistory()
        selection = .scan(result.id)
    }

    private func fail(_ alert: AppAlert?) {
        run = nil
        if let alert { self.alert = alert }
    }

    // MARK: Export

    func export(_ scan: ScanResult, as format: ExportFormat) {
        let panel = NSSavePanel()
        let base = "\(scan.app.packageName)-\(scan.app.versionName ?? "unknown")-audithor"
            .replacingOccurrences(of: "/", with: "_")
        panel.nameFieldStringValue = "\(base).\(format.fileExtension)"
        panel.allowedContentTypes = [UTType(filenameExtension: format.fileExtension) ?? .data]
        guard panel.runModal() == .OK, let url = panel.url else { return }
        do {
            let data: Data
            switch format {
            case .json: data = try ReportExporter.json(scan)
            case .html: data = Data(ReportExporter.html(scan).utf8)
            case .pdf: data = try ReportExporter.pdf(scan)
            }
            try data.write(to: url, options: .atomic)
            NSWorkspace.shared.activateFileViewerSelecting([url])
        } catch {
            alert = AppAlert(title: "The report couldn't be exported", message: error.localizedDescription)
        }
    }
}

extension Platform {
    /// "iOS build" / "Android app", for buttons and messages.
    var inputName: String { self == .ios ? "iOS build" : "Android app" }

    /// ".ipa, .xcarchive, .xcframework"
    var extensionList: String { fileExtensions.map { "." + $0 }.joined(separator: ", ") }
}

/// Limits an open panel to one platform's inputs. Used instead of `allowedContentTypes` because
/// the iOS folder formats have no declared type on Macs without Xcode.
private final class OpenPanelFilter: NSObject, NSOpenSavePanelDelegate {
    let platform: Platform

    init(platform: Platform) { self.platform = platform }

    func panel(_ sender: Any, shouldEnable url: URL) -> Bool {
        // Folders stay enabled so the user can browse into them.
        url.hasDirectoryPath || Platform(fileExtension: url.pathExtension) == platform
    }

    func panel(_ sender: Any, validate url: URL) throws {
        guard Platform(fileExtension: url.pathExtension) == platform else {
            throw NSError(domain: NSCocoaErrorDomain, code: CocoaError.fileReadUnsupportedScheme.rawValue, userInfo: [
                NSLocalizedDescriptionKey: "“\(url.lastPathComponent)” isn't an \(platform.inputName)",
                NSLocalizedRecoverySuggestionErrorKey: "Choose one of these file types: \(platform.extensionList).",
            ])
        }
    }
}
