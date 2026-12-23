import Foundation

/// Text files, keys and config files found in an iOS bundle.
struct IOSResources: Sendable {
    /// Input for the rule engine: extracted binary strings, flattened property lists and text resources.
    var index: SourceIndex
    var privateKeys: [Evidence] = []
    var protectedKeys: [Evidence] = []
    var certificates: [Evidence] = []
    var serviceConfigs: [Evidence] = []
    var hasPrivacyManifest = false
    var skippedLargeFiles: [String] = []

    private static let keyExtensions: Set<String> = ["pem", "key", "p8", "p12", "pfx", "cer", "crt", "der"]
    private static let plistExtensions: Set<String> = ["plist", "strings", "stringsdict"]
    private static let textExtensions = SourceIndex.assetExtensions.union(["jsbundle", "md", "csv", "sql", "graphql"])
    private static let configNames: Set<String> = [
        "google-services.json", "amplifyconfiguration.json", "awsconfiguration.json", "msal_config.json",
    ]

    static func collect(_ bundle: IOSBundle, binaries: [InspectedBinary], workspace: Workspace) throws -> IOSResources {
        var files: [SourceFile] = binaries.compactMap { b in
            b.stringsFile.map {
                SourceFile(url: $0, relativePath: b.info.path, kind: .binaryStrings, packagePath: nil,
                           isThirdParty: b.target.isThirdParty, hasLineNumbers: false)
            }
        }
        var out = IOSResources(index: SourceIndex(files: [], hasJavaSources: false))
        let thirdParty = bundle.nested.filter(\.isThirdParty).map { $0.displayPath + "/" }
        let binaryPaths = Set(binaries.map(\.info.path))
        let base = bundle.main.bundle == nil ? "" : bundle.main.displayPath + "/"
        let plistFolder = workspace.extractedDir.appendingPathComponent("plists")
        try FileManager.default.createDirectory(at: plistFolder, withIntermediateDirectories: true)

        for sub in try FileManager.default.subpathsOfDirectory(atPath: bundle.root.path).sorted() {
            try Task.checkCancellation()
            let parts = sub.split(separator: "/")
            if parts.contains(where: { $0 == "_CodeSignature" || $0 == "SC_Info" }) || parts.first == "Watch" { continue }
            let url = bundle.root.appendingPathComponent(sub)
            // Symlinks are skipped: they repeat another file, or point outside the input.
            let values = try? url.resourceValues(forKeys: [.isRegularFileKey, .fileSizeKey])
            guard values?.isRegularFile == true else { continue }
            let size = values?.fileSize ?? 0
            let path = base + sub
            if binaryPaths.contains(path) { continue }
            let name = url.lastPathComponent, ext = url.pathExtension.lowercased()

            if name == "PrivacyInfo.xcprivacy" {
                if !thirdParty.contains(where: path.hasPrefix), !path.contains(".appex/") { out.hasPrivacyManifest = true }
                continue
            }
            if (name.hasPrefix("GoogleService-Info") && ext == "plist") || configNames.contains(name) || ext == "env" {
                out.serviceConfigs.append(Evidence(file: path, line: nil, snippet: configSummary(url)))
            }
            if keyExtensions.contains(ext) {
                if size <= SourceIndex.maxFileSize, let data = try? Data(contentsOf: url) { out.classifyKey(data, ext: ext, path: path) }
                continue // never indexed, so key material can't reach a report
            }

            let isPlist = plistExtensions.contains(ext)
            guard isPlist || textExtensions.contains(ext) else { continue }
            guard size <= SourceIndex.maxFileSize else { out.skippedLargeFiles.append(path); continue }
            var textURL = url
            if isPlist {
                guard let data = try? Data(contentsOf: url), let plist = PlistValue.parse(data) else { continue }
                textURL = plistFolder.appendingPathComponent("\(files.count).txt")
                try plist.flattened().joined(separator: "\n").write(to: textURL, atomically: true, encoding: .utf8)
            }
            files.append(SourceFile(url: textURL, relativePath: path, kind: .asset, packagePath: nil,
                                    isThirdParty: thirdParty.contains(where: path.hasPrefix), hasLineNumbers: !isPlist))
        }
        out.index = SourceIndex(files: files, hasJavaSources: false)
        return out
    }

    private mutating func classifyKey(_ data: Data, ext: String, path: String) {
        let text = String(decoding: data, as: UTF8.self)
        if let kind = text.firstGroup("-----BEGIN ((?:[A-Z]+ )?PRIVATE KEY)-----") {
            if kind.hasPrefix("ENCRYPTED") || text.contains("Proc-Type: 4,ENCRYPTED") {
                protectedKeys.append(Evidence(file: path, line: nil, snippet: "Password-protected private key"))
            } else {
                privateKeys.append(Evidence(file: path, line: nil, snippet: "Unencrypted private key (PEM, contents not shown)"))
            }
        } else if ext == "p12" || ext == "pfx" {
            protectedKeys.append(Evidence(file: path, line: nil, snippet: "PKCS#12 keystore (usually holds a private key)"))
        } else if text.contains("-----BEGIN CERTIFICATE-----") || ["cer", "crt", "der"].contains(ext) {
            certificates.append(Evidence(file: path, line: nil, snippet: "X.509 certificate"))
        }
    }

    /// Names the project a config belongs to, which shows staging settings shipped in a release build.
    private static func configSummary(_ url: URL) -> String {
        guard let project = PlistValue.dictionary(at: url)?["PROJECT_ID"]?.string else { return "Service configuration file" }
        return "Firebase project “\(project)”"
    }
}
