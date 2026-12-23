import Foundation

/// Android stages: apktool, jadx, signature, static checks and the SDK list.
extension AnalysisPipeline {
    func analyzeAndroid(input: URL, ext: String, workspace: Workspace) async throws -> PlatformAnalysis {
        let env = tools.processEnvironment
        let unzip = tools.path(.unzip)!
        var warnings: [String] = []

        // 2. Unpack bundles ----------------------------------------------
        report(.unpacking)
        var apk = input
        var bundled: [String] = []
        if ext != "apk" {
            // .xapk / .apks are zip containers of split APKs. Extract to the workspace (input untouched).
            let r = try await ProcessRunner.run(unzip, arguments: ["-q", "-o", input.path, "*.apk", "-d", workspace.bundleDir.path],
                                                environment: env, timeout: 300)
            if !r.succeeded && r.exitCode != 1 { warnings.append("unzip reported: \(r.stderr.prefix(300))") }
            let apks = Self.findAPKs(in: workspace.bundleDir)
            bundled = apks.map { workspace.relativePath($0).replacingOccurrences(of: "bundle/", with: "") }.sorted()
            let base = apks.first(where: { $0.lastPathComponent == "base.apk" || $0.lastPathComponent.hasPrefix("base-master") })
                ?? apks.first(where: { !$0.lastPathComponent.lowercased().contains("config.") && !$0.lastPathComponent.contains("split_") })
                ?? apks.max(by: { (fileSize($0)) < (fileSize($1)) })
            guard let base else { throw PipelineError.bundleWithoutBaseAPK }
            apk = base
            warnings.append("Bundle contains \(apks.count) APK(s); analysed base APK “\(base.lastPathComponent)”. Split APKs (resources/ABI) were not decompiled.")
        }

        // Entry listing (for v1 signature files, native libs) and META-INF metadata.
        let listing = try await ProcessRunner.run(unzip, arguments: ["-Z1", apk.path], environment: env, timeout: 120)
        let entries = listing.stdout.split(separator: "\n").map(String.init)
        _ = try? await ProcessRunner.run(unzip, arguments: ["-q", "-o", apk.path, "META-INF/*.version", "META-INF/maven/*",
                                                            "-d", workspace.metaInfDir.path], environment: env, timeout: 120)
        try Task.checkCancellation()

        // 3. apktool -----------------------------------------------------
        report(.decoding, 0.1, "Decoding with apktool…")
        let apktoolArgs = ["d", "-f", "-o", workspace.apktoolDir.path, "-p", workspace.frameworkDir.path, apk.path]
        let apktool = try await ProcessRunner.run(tools.path(.apktool)!, arguments: apktoolArgs, environment: env,
                                                  workingDirectory: workspace.root, timeout: 900)
        let manifestURL = workspace.apktoolDir.appendingPathComponent("AndroidManifest.xml")
        guard FileManager.default.fileExists(atPath: manifestURL.path) else {
            throw PipelineError.apktoolFailed(String((apktool.stderr + apktool.stdout).suffix(1500)))
        }
        if !apktool.succeeded { warnings.append("apktool exited with code \(apktool.exitCode); results may be partial.") }
        guard let parsed = ManifestParser.parse(apktoolDir: workspace.apktoolDir) else { throw PipelineError.manifestUnreadable }
        var appInfo = parsed.info
        report(.decoding, 1, "Manifest decoded: \(appInfo.packageName)")
        try Task.checkCancellation()

        // aapt2 badging cross-check (optional).
        if let aapt2 = tools.path(.aapt2),
           let r = try? await ProcessRunner.run(aapt2, arguments: ["dump", "badging", apk.path], environment: env, timeout: 120),
           r.succeeded {
            let b = r.stdout
            if appInfo.appLabel == nil { appInfo.appLabel = b.firstGroup("application-label:'([^']*)'") }
            if appInfo.minSdk == nil { appInfo.minSdk = b.firstGroup("sdkVersion:'(\\d+)'").flatMap(Int.init) }
            if appInfo.targetSdk == nil { appInfo.targetSdk = b.firstGroup("targetSdkVersion:'(\\d+)'").flatMap(Int.init) }
            if appInfo.compileSdk == nil { appInfo.compileSdk = b.firstGroup("compileSdkVersion='(\\d+)'").flatMap(Int.init) }
        }

        // 4. jadx (optional) ----------------------------------------------
        if options.runJadx, let jadx = tools.path(.jadx) {
            report(.decompiling, 0.05, "Decompiling with jadx (this can take a few minutes)…")
            let threads = max(2, ProcessInfo.processInfo.activeProcessorCount - 1)
            do {
                let r = try await ProcessRunner.run(jadx, arguments: [
                    "-d", workspace.jadxDir.path, "--no-res", "--show-bad-code", "--no-debug-info",
                    "-j", String(threads), apk.path,
                ], environment: env, workingDirectory: workspace.root, timeout: TimeInterval(options.jadxTimeoutMinutes * 60))
                if !r.succeeded {
                    // jadx returns non-zero when some methods fail to decompile; output is still usable.
                    let errs = r.stdout.components(separatedBy: "\n").last(where: { $0.contains("ERROR") && $0.contains("count") })
                    warnings.append("jadx finished with errors (exit \(r.exitCode))\(errs.map { ": \($0)" } ?? ""). Some classes may be missing.")
                }
            } catch let e as ProcessRunnerError {
                warnings.append("\(e.localizedDescription) Falling back to smali for code checks.")
            }
        } else if options.runJadx {
            warnings.append("jadx not installed — code checks ran against smali and are less precise.")
        }
        try Task.checkCancellation()

        // 5. Signature ----------------------------------------------------
        report(.signature)
        let signature = await SignatureAnalyzer.collect(apk: apk, entries: entries, tools: tools)
        if !tools.has(.apksigner) { warnings.append("apksigner not installed — signature schemes detected natively but not cryptographically verified.") }
        try Task.checkCancellation()

        // 6. Static checks ---------------------------------------------------
        report(.scanning, 0, "Indexing sources…")
        let index = SourceIndex.build(workspace: workspace, appPackage: appInfo.packageName)
        report(.scanning, 0.05, "Scanning \(index.files.count) files…")
        let engine = RuleEngine(rules: CodeRules.all(), probes: CodeRules.probes,
                                maxEvidence: options.maxEvidencePerFinding, includeThirdParty: options.scanThirdPartyCode)
        let progressCopy = progress
        let w = Self.weights(for: .android)[.scanning]!
        let engineResult = engine.run(index: index) { f in
            progressCopy(PipelineProgress(stage: .scanning, fraction: w.0 + (w.1 - w.0) * (0.05 + 0.85 * f),
                                          message: "Scanning sources… \(Int(f * 100))%"))
        }
        try Task.checkCancellation()

        var findings = engineResult.findings
        findings += ManifestChecks.run(parsed: ManifestParser.Parsed(root: parsed.root, info: appInfo, manifestURL: parsed.manifestURL),
                                       apktoolDir: workspace.apktoolDir, workspace: workspace,
                                       presentTokens: engineResult.presentTokens, hasJavaSources: index.hasJavaSources)
        findings += SignatureAnalyzer.findings(signature, minSdk: appInfo.minSdk)

        // External storage permission + usage combo raises confidence.
        if appInfo.permissions.contains("android.permission.WRITE_EXTERNAL_STORAGE"),
           let i = findings.firstIndex(where: { $0.ruleID == "STORAGE_EXTERNAL" }) {
            findings[i].description += "\n\nThe app also requests WRITE_EXTERNAL_STORAGE."
        }

        // 7. Libraries ---------------------------------------------------------
        report(.libraries)
        let libs = LibraryDetector.detect(entries: entries, metaInfDir: workspace.metaInfDir, workspace: workspace, sources: index)

        return PlatformAnalysis(
            app: appInfo, signature: signature, libraries: libs, findings: findings, bundleContents: bundled,
            warnings: warnings,
            closingNote: "Scanned \(engineResult.filesScanned) files (\(index.javaCount) Java, \(index.smaliCount) smali).")
    }

    private static func findAPKs(in dir: URL) -> [URL] {
        var apks: [URL] = []
        if let e = FileManager.default.enumerator(at: dir, includingPropertiesForKeys: [.fileSizeKey]) {
            for case let u as URL in e where u.pathExtension.lowercased() == "apk" { apks.append(u) }
        }
        return apks
    }

    private func fileSize(_ u: URL) -> Int {
        (try? u.resourceValues(forKeys: [.fileSizeKey]).fileSize) ?? 0
    }
}
