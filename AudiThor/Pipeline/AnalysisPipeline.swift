import Foundation

struct ScanOptions: Codable, Hashable, Sendable {
    var cveMode: CVEMode = .off
    var runJadx: Bool = true
    var scanThirdPartyCode: Bool = false
    var maxEvidencePerFinding: Int = 25
    var keepWorkspace: Bool = false
    var jadxTimeoutMinutes: Int = 20
}

enum PipelineStage: String, Identifiable, Sendable {
    case hashing = "Hashing & metadata"
    case unpacking = "Preparing input"
    case decoding = "Decoding manifest & resources (apktool)"
    case decompiling = "Decompiling DEX (jadx)"
    case readingBundle = "Reading Info.plist & entitlements"
    case inspecting = "Inspecting binaries"
    case signature = "Verifying signature"
    case scanning = "Running static checks"
    case libraries = "Inventorying SDKs"
    case finishing = "Scoring & saving"

    var id: String { rawValue }

    /// The stages a scan goes through, in order.
    static func stages(for platform: Platform) -> [PipelineStage] {
        switch platform {
        case .android: return [.hashing, .unpacking, .decoding, .decompiling, .signature, .scanning, .libraries, .finishing]
        case .ios: return [.hashing, .unpacking, .readingBundle, .signature, .inspecting, .scanning, .libraries, .finishing]
        }
    }
}

struct PipelineProgress: Sendable {
    var stage: PipelineStage
    /// Overall progress 0…1.
    var fraction: Double
    var message: String
}

enum PipelineError: LocalizedError {
    case unsupportedFile(String)
    case missingTools([ExternalTool])
    case bundleWithoutBaseAPK
    case apktoolFailed(String)
    case manifestUnreadable
    case appStoreIPA(String)
    case noIOSApp(String)
    case notIOS(String)
    case noIOSDeviceSlice([String])
    case bundleUnreadable(String)

    var errorDescription: String? {
        switch self {
        case let .unsupportedFile(ext):
            let types = Platform.allCases.map { p in "\(p.title): \(p.fileExtensions.map { "." + $0 }.joined(separator: ", "))" }
            return "Unsupported file type “.\(ext)”. Choose one of these:\n" + types.joined(separator: "\n")
        case let .missingTools(t): return "Required tools are missing: \(t.map(\.displayName).joined(separator: ", ")). Open Tool Setup for install instructions."
        case .bundleWithoutBaseAPK: return "No base APK was found inside the bundle."
        case let .apktoolFailed(msg): return "apktool could not decode the APK:\n\(msg)"
        case .manifestUnreadable: return "The decoded AndroidManifest.xml could not be parsed."
        case let .appStoreIPA(name):
            return "“\(name)” was downloaded from the App Store, so its code is encrypted and can't be analysed. Export an IPA from Xcode (Product › Archive, then Distribute App) or scan the .xcarchive instead."
        case let .noIOSApp(name): return "No iOS app was found inside “\(name)”."
        case let .notIOS(platform): return "This build is for \(platform), not iOS. AudiThor analyses iOS device builds only."
        case let .noIOSDeviceSlice(found):
            return "This XCFramework has no iOS device build. It contains: \(found.isEmpty ? "nothing readable" : found.joined(separator: ", "))."
        case let .bundleUnreadable(what): return "Couldn't read \(what). The file may be damaged or incomplete."
        }
    }

    /// Title for the alert shown in the app.
    var alertTitle: String {
        switch self {
        case .unsupportedFile: return "Unsupported file"
        case .missingTools: return "Tools missing"
        case .appStoreIPA: return "App Store IPAs can't be analysed"
        case .noIOSApp, .notIOS, .noIOSDeviceSlice: return "No iOS build to analyse"
        case .bundleWithoutBaseAPK, .apktoolFailed, .manifestUnreadable, .bundleUnreadable: return "This file couldn't be read"
        }
    }
}

/// What the platform-specific stages hand back to the shared ones.
struct PlatformAnalysis: Sendable {
    var app: AppInfo
    var signature: SignatureInfo
    var libraries: [DetectedLibrary]
    var findings: [Finding]
    /// APKs or XCFramework slices found in the input.
    var bundleContents: [String]
    var warnings: [String]
    /// Added after all other warnings, e.g. how many files were scanned.
    var closingNote: String
    var ios: IOSInfo? = nil
}

/// Orchestrates the analysis. All work runs off the main thread; progress is
/// delivered through the `progress` callback (which callers hop to the main actor).
///
/// Hashing, library checks and scoring are shared; the stages in between live in
/// `AndroidAnalysis.swift` and `IOSAnalysis.swift`.
///
/// The input is opened read-only and is never modified, repackaged or re-signed.
struct AnalysisPipeline: Sendable {
    let tools: ToolEnvironment
    let options: ScanOptions
    let progress: @Sendable (PipelineProgress) -> Void

    static func weights(for platform: Platform) -> [PipelineStage: (Double, Double)] {
        switch platform {
        case .android: return [
            .hashing: (0.00, 0.04), .unpacking: (0.04, 0.08), .decoding: (0.08, 0.30),
            .decompiling: (0.30, 0.65), .signature: (0.65, 0.70), .scanning: (0.70, 0.92),
            .libraries: (0.92, 0.97), .finishing: (0.97, 1.0),
        ]
        case .ios: return [
            .hashing: (0.00, 0.10), .unpacking: (0.10, 0.20), .readingBundle: (0.20, 0.25),
            .signature: (0.25, 0.30), .inspecting: (0.30, 0.65), .scanning: (0.65, 0.92),
            .libraries: (0.92, 0.97), .finishing: (0.97, 1.0),
        ]
        }
    }

    func report(_ stage: PipelineStage, _ within: Double = 0, _ message: String? = nil, platform: Platform = .android) {
        let (a, b) = Self.weights(for: platform)[stage] ?? (0, 1)
        progress(PipelineProgress(stage: stage, fraction: a + (b - a) * min(max(within, 0), 1),
                                  message: message ?? stage.rawValue))
    }

    func run(input: URL) async throws -> ScanResult {
        let started = Date()
        let scanID = UUID()

        let ext = input.pathExtension.lowercased()
        guard let platform = Platform(fileExtension: ext) else { throw PipelineError.unsupportedFile(ext) }
        let missing = tools.missingRequired(for: platform)
        guard missing.isEmpty else { throw PipelineError.missingTools(missing) }

        // Hash + metadata
        report(.hashing, 0, "Computing SHA-256…", platform: platform)
        let (sha, size) = try FileHasher.digest(of: input)
        try Task.checkCancellation()

        let workspace = try Workspace.create(scanID: scanID)
        defer { if !options.keepWorkspace { workspace.remove() } }

        var analysis: PlatformAnalysis
        switch platform {
        case .android: analysis = try await analyzeAndroid(input: input, ext: ext, workspace: workspace)
        case .ios: analysis = try await analyzeIOS(input: input, ext: ext, workspace: workspace)
        }
        await addLibraryFindings(to: &analysis, platform: platform)

        // Deduplicate by fingerprint (rare, but rules can overlap).
        var seen = Set<String>()
        let findings = analysis.findings.filter { seen.insert($0.fingerprint).inserted }

        report(.finishing, platform: platform)
        let result = ScanResult(
            id: scanID, startedAt: started, durationSeconds: Date().timeIntervalSince(started),
            input: InputFileInfo(fileName: input.lastPathComponent, fileSize: size, sha256: sha,
                                 containerType: ext, bundledAPKs: analysis.bundleContents),
            app: analysis.app, signature: analysis.signature, libraries: analysis.libraries, findings: findings,
            tools: tools.toolVersions(for: platform), warnings: analysis.warnings + [analysis.closingNote],
            cveMode: options.cveMode.rawValue, riskScore: ScanResult.computeRiskScore(findings),
            platform: platform, ios: analysis.ios)
        report(.finishing, 1, "Done", platform: platform)
        return result
    }

    /// Outdated-version checks, opt-in CVE matching and the SDK inventory finding.
    private func addLibraryFindings(to analysis: inout PlatformAnalysis, platform: Platform) async {
        let libs = analysis.libraries
        let db = LibraryDatabase.loadBundled()
        analysis.findings += VulnerabilityMatcher.outdatedFindings(libs, db: db, platform: platform)
        if options.cveMode != .off {
            analysis.findings += VulnerabilityMatcher.localCVEFindings(libs, db: db, platform: platform)
        }
        if options.cveMode == .online {
            switch platform {
            case .android:
                report(.libraries, 0.5, "Querying OSV.dev (library coordinates only)…")
                let (online, warning) = await VulnerabilityMatcher.onlineFindings(libs)
                // Avoid duplicating CVEs already matched locally.
                let existing = Set(analysis.findings.map(\.ruleID))
                analysis.findings += online.filter { !existing.contains($0.ruleID) }
                if let warning { analysis.warnings.append(warning) }
            case .ios:
                analysis.warnings.append("The OSV.dev lookup only covers Android libraries, so nothing was sent. iOS SDKs were checked against the local database.")
            }
        }
        guard !libs.isEmpty else { return }
        analysis.findings.append(Finding(
            ruleID: "CODE_SDK_INVENTORY", title: "Third-party SDK inventory (\(libs.count))",
            description: "Libraries and SDKs detected in the \(platform == .ios ? "app" : "APK"). Review each for necessity, data collection (privacy labels / Data safety form) and update status."
                + (platform == .ios ? " Swift modules compiled into the app are listed too, including any of your own." : ""),
            severity: .info, category: .code, control: "MASVS-CODE-3",
            mastg: VulnerabilityMatcher.mastg(for: platform), cwe: nil,
            remediation: "Keep an SBOM, remove unused SDKs, and monitor them for advisories.",
            evidence: libs.prefix(options.maxEvidencePerFinding * 4).map {
                Evidence(file: $0.source, line: nil, snippet: "\($0.displayName)  \($0.coordinate)\($0.version.map { " " + $0 } ?? "")")
            }, occurrenceCount: libs.count))
    }
}
