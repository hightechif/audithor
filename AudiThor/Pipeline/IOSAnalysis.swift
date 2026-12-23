import Foundation

/// iOS stages: locating the build, Info.plist and entitlements, binaries, static checks and the SDK list.
extension AnalysisPipeline {
    func analyzeIOS(input: URL, ext: String, workspace: Workspace) async throws -> PlatformAnalysis {
        func step(_ stage: PipelineStage, _ within: Double = 0, _ message: String? = nil) {
            report(stage, within, message, platform: .ios)
        }
        try FileManager.default.createDirectory(at: workspace.extractedDir, withIntermediateDirectories: true)
        let inspector = MachOInspector(tools: tools, workspace: workspace)

        // Locate the app or framework ---------------------------------------
        step(.unpacking)
        let bundle = try await locateBundle(input: input, ext: ext, workspace: workspace)
        var warnings = bundle.warnings
        try Task.checkCancellation()
        if try await inspector.isEncrypted(bundle.main.executable) {
            throw PipelineError.appStoreIPA(input.lastPathComponent)
        }

        // Info.plist, entitlements and signature ---------------------------------
        step(.readingBundle, 0, "Reading \(bundle.main.displayPath)…")
        let main = bundle.main
        var ios = IOSInfo(kind: bundle.kind)
        ios.urlSchemes = IOSBundleChecks.urlSchemes(main.info)
        ios.analysedSlice = bundle.analysedSlice
        ios.otherSlices = bundle.otherSlices
        for t in bundle.targets where !t.isThirdParty {
            for (key, value) in t.info where IOSBundleChecks.isUsageDescription(key) && ios.usageDescriptions[key] == nil {
                ios.usageDescriptions[key] = value.string ?? ""
            }
        }
        ios.extensions = bundle.nested.filter { $0.role == .appExtension }.map { t in
            ExtensionInfo(bundleIdentifier: t.bundleIdentifier ?? t.name, name: t.info["CFBundleDisplayName"]?.string ?? t.name,
                          kind: t.info["NSExtension"]?.dictionary["NSExtensionPointIdentifier"]?.string
                              ?? t.info["EXAppExtensionAttributes"]?.dictionary["EXExtensionPointIdentifier"]?.string ?? "App Clip")
        }

        step(.signature)
        // An XCFramework can be signed as a whole; otherwise look at the framework inside.
        var signature = IOSSignature.Result()
        if bundle.kind == .framework { signature = await IOSSignature.collect(input, tools: tools, workspace: workspace) }
        if signature.info.source == "none" { signature = await IOSSignature.collect(main.bundle ?? main.executable, tools: tools, workspace: workspace) }
        if let note = signature.note { warnings.append(note) }
        var entitlements = [(path: main.displayPath, values: signature.entitlements)]
        for t in bundle.nested where t.role == .appExtension {
            guard let url = t.bundle else { continue }
            entitlements.append((t.displayPath, await IOSSignature.collect(url, tools: tools, workspace: workspace).entitlements))
        }
        for (_, values) in entitlements {
            for (key, value) in values where ios.entitlements[key] == nil { ios.entitlements[key] = value.display }
        }
        try Task.checkCancellation()

        // Binaries -----------------------------------------------------------
        var binaries: [InspectedBinary] = []
        for (i, t) in bundle.targets.enumerated() {
            step(.inspecting, Double(i) / Double(bundle.targets.count), "Inspecting \(t.name)…")
            binaries.append(try await inspector.inspect(t, index: i))
            try Task.checkCancellation()
        }
        ios.binaries = binaries.map(\.info)
        ios.minimumOS = main.info["MinimumOSVersion"]?.string ?? binaries[0].minimumOS
        ios.sdkVersion = binaries[0].sdkVersion ?? main.info["DTPlatformVersion"]?.string

        // Static checks --------------------------------------------------------
        step(.scanning, 0, "Collecting resources…")
        let resources = try IOSResources.collect(bundle, binaries: binaries, workspace: workspace)
        ios.hasPrivacyManifest = resources.hasPrivacyManifest
        if !resources.skippedLargeFiles.isEmpty {
            warnings.append("Skipped text files over \(SourceIndex.maxFileSize / 1_048_576) MB: \(resources.skippedLargeFiles.joined(separator: ", ")).")
        }
        let engine = RuleEngine(rules: IOSRules.all(), probes: [], maxEvidence: options.maxEvidencePerFinding,
                                includeThirdParty: options.scanThirdPartyCode)
        let progress = self.progress
        let (start, end) = Self.weights(for: .ios)[.scanning]!
        let scanned = engine.run(index: resources.index) { f in
            progress(PipelineProgress(stage: .scanning, fraction: start + (end - start) * f,
                                      message: "Scanning strings and resources… \(Int(f * 100))%"))
        }
        try Task.checkCancellation()

        var findings = scanned.findings
        findings += IOSBundleChecks.run(bundle: bundle, ios: ios, entitlements: entitlements, signature: signature.info,
                                        resources: resources, maxEvidence: options.maxEvidencePerFinding)
        findings += IOSBinaryChecks.run(binaries, includeThirdParty: options.scanThirdPartyCode)

        step(.libraries)
        let app = AppInfo(packageName: main.bundleIdentifier ?? main.name,
                          appLabel: main.info["CFBundleDisplayName"]?.string ?? main.info["CFBundleName"]?.string ?? main.name,
                          versionName: main.info["CFBundleShortVersionString"]?.string,
                          versionCode: main.info["CFBundleVersion"]?.string,
                          permissions: ios.usageDescriptions.keys.sorted())
        if let slice = bundle.analysedSlice, !bundle.otherSlices.isEmpty {
            warnings.append("Analysed the iOS device build (\(slice)). Not analysed: \(bundle.otherSlices.joined(separator: ", ")).")
        }
        warnings.append("Code checks use imported system APIs, strings and class names. They show that an API is used, not with which arguments.")
        return PlatformAnalysis(
            app: app, signature: signature.info, libraries: IOSLibraryDetector.detect(binaries, bundle: bundle), findings: findings,
            bundleContents: ([bundle.analysedSlice].compactMap { $0 } + bundle.otherSlices).sorted(), warnings: warnings,
            closingNote: "Scanned \(binaries.count) \(binaries.count == 1 ? "binary" : "binaries") and \(scanned.filesScanned - binaries.count) resource files.",
            ios: ios)
    }

    private func locateBundle(input: URL, ext: String, workspace: Workspace) async throws -> IOSBundle {
        let name = input.lastPathComponent
        switch ext {
        case "ipa":
            let r = try await ProcessRunner.run(tools.path(.unzip)!, arguments: ["-q", "-o", input.path, "Payload/*", "-d", workspace.ipaDir.path],
                                                environment: tools.processEnvironment, timeout: 600)
            // unzip exits 1 for harmless warnings; anything else without a Payload means a damaged file.
            let payload = workspace.ipaDir.appendingPathComponent("Payload")
            guard FileManager.default.fileExists(atPath: payload.path) else {
                if r.exitCode > 1 && r.exitCode != 11 { throw PipelineError.bundleUnreadable("the IPA") }
                throw PipelineError.noIOSApp(name)
            }
            var bundle = try IOSBundle.app(in: payload, inputName: name)
            if r.exitCode > 1 { bundle.warnings.append("unzip reported problems, so results may be incomplete: \(r.stderr.prefix(200))") }
            return bundle
        case "xcarchive":
            guard let info = PlistValue.dictionary(at: input.appendingPathComponent("Info.plist")) else {
                throw PipelineError.bundleUnreadable("the archive's Info.plist")
            }
            let path = info["ApplicationProperties"]?.dictionary["ApplicationPath"]?.string
            return try IOSBundle.app(in: input.appendingPathComponent("Products/Applications"),
                                     preferredName: path.map { ($0 as NSString).lastPathComponent }, inputName: name)
        default:
            return try IOSBundle.xcframework(at: input)
        }
    }
}
