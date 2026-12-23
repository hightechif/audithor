import Foundation

/// What the Apple command-line tools report about one binary.
struct InspectedBinary: Sendable {
    var target: IOSTarget
    var info: BinaryInfo
    /// Undefined symbols without the leading underscore, e.g. `CC_MD5`.
    var imports: Set<String> = []
    /// Swift modules whose types are defined in this binary.
    var swiftModules: Set<String> = []
    var objcNames: Set<String> = []
    var linkedLibraries: [String] = []
    var sdkVersion: String?
    var minimumOS: String?
    /// Text file with one quoted string per line.
    var stringsFile: URL?

    func importsAny(_ names: Set<String>) -> [String] { imports.intersection(names).sorted() }
}

/// Runs lipo, otool, nm and strings. Only one architecture is read, arm64 when present.
struct MachOInspector: Sendable {
    let tools: ToolEnvironment
    let workspace: Workspace

    /// Whether App Store encryption (FairPlay) is applied. Cheap enough to run before anything else.
    func isEncrypted(_ executable: URL) async throws -> Bool {
        Self.isEncrypted(loadCommands: try await run(.otool, ["-l", executable.path]))
    }

    static func isEncrypted(loadCommands: String) -> Bool {
        loadCommands.allGroups("(?m)^\\s*cryptid (\\d+)").contains { $0 != "0" }
    }

    func inspect(_ target: IOSTarget, index: Int) async throws -> InspectedBinary {
        var info = BinaryInfo(path: target.binaryPath, role: target.role)
        info.architectures = try await run(.lipo, ["-archs", target.executable.path])
            .split(whereSeparator: \.isWhitespace).map(String.init)

        let folder = workspace.extractedDir.appendingPathComponent("binary-\(index)")
        try FileManager.default.createDirectory(at: folder, withIntermediateDirectories: true)
        var binary = target.executable
        if info.architectures.count > 1 {
            let arch = info.architectures.contains("arm64") ? "arm64" : info.architectures[0]
            let thin = folder.appendingPathComponent("thin")
            _ = try await run(.lipo, [target.executable.path, "-thin", arch, "-output", thin.path])
            if FileManager.default.fileExists(atPath: thin.path) { binary = thin }
        }

        let header = try await run(.otool, ["-hv", binary.path])
        let commands = try await run(.otool, ["-l", binary.path])
        info.isStatic = !header.contains(" EXECUTE ") && !header.contains(" DYLIB ") && !header.contains(" BUNDLE ")
        if header.contains(" EXECUTE ") { info.pie = header.contains(" PIE") }
        info.encrypted = Self.isEncrypted(loadCommands: commands)
        info.signed = commands.contains("LC_CODE_SIGNATURE")

        var out = InspectedBinary(target: target, info: info)
        let build = commands.components(separatedBy: "cmd LC_BUILD_VERSION").dropFirst().first
        out.minimumOS = build?.firstGroup("minos ([\\d.]+)") ?? commands.firstGroup("LC_VERSION_MIN_IPHONEOS[\\s\\S]*?version ([\\d.]+)")
        out.sdkVersion = build?.firstGroup("sdk ([\\d.]+)") ?? commands.firstGroup("LC_VERSION_MIN_IPHONEOS[\\s\\S]*?sdk ([\\d.]+)")
        out.linkedLibraries = commands.components(separatedBy: "cmd LC_LOAD_").dropFirst()
            .compactMap { $0.firstGroup("name (\\S.*) \\(offset") }

        readSymbols(try await run(.nm, [binary.path]), into: &out)
        let hasObjC = commands.contains("__objc_classlist")
        if hasObjC {
            let names = try await run(.otool, ["-v", "-s", "__TEXT", "__objc_classname", binary.path])
            out.objcNames = Set(names.split(separator: "\n").compactMap { $0.split(separator: " ").last.map(String.init) })
            for name in out.objcNames { // `_TtC9Alamofire7Session` is a Swift class; survives symbol stripping.
                if name.hasPrefix("_TtC"), let module = Self.lengthPrefixed(name.dropFirst(4).drop { $0 == "C" })?.name {
                    out.swiftModules.insert(module)
                }
            }
        }
        // Swift classes show up as Objective-C classes but need neither ARC calls nor stack canaries,
        // so when these are missing from a Swift binary it proves nothing.
        let absent: Bool? = out.imports.contains { $0.hasPrefix("swift_") } ? nil : false
        out.info.stackCanary = out.imports.contains("__stack_chk_fail") ? true : absent
        if hasObjC { out.info.arc = out.imports.isDisjoint(with: Self.arcSymbols) ? absent : true }

        let text = try await run(.strings, ["-n", "6", binary.path])
        let file = folder.appendingPathComponent("strings.txt")
        let lines = text.split(separator: "\n").map { PlistValue.quoted(String($0)) }
        try lines.joined(separator: "\n").write(to: file, atomically: true, encoding: .utf8)
        out.stringsFile = file
        return out
    }

    /// Emitted by the compiler only under ARC. Plain `objc_retain`/`objc_release` also appear in manual code.
    private static let arcSymbols: Set<String> = [
        "objc_storeStrong", "objc_retainAutoreleasedReturnValue", "objc_claimAutoreleasedReturnValue",
        "objc_autoreleaseReturnValue", "objc_retainAutoreleaseReturnValue", "objc_storeWeak",
        "objc_loadWeakRetained", "objc_destroyWeak", "objc_unsafeClaimAutoreleasedReturnValue",
    ]

    /// Lines look like `0000000100004000 T _main` or `                 U _NSLog`.
    private func readSymbols(_ text: String, into out: inout InspectedBinary) {
        var localSymbols = 0
        for line in text.split(separator: "\n") {
            let parts = line.split(separator: " ", maxSplits: line.first == " " ? 1 : 2)
            guard parts.count >= 2, let type = parts[parts.count - 2].first, parts[parts.count - 2].count == 1 else { continue }
            var name = parts[parts.count - 1]
            if name.hasPrefix("_") { name = name.dropFirst() }
            if type == "U" {
                out.imports.insert(String(name))
            } else {
                if type.isLowercase, !name.hasPrefix("radr://") { localSymbols += 1 }
                if let module = Self.definedModule(name) { out.swiftModules.insert(module) }
            }
        }
        out.info.localSymbols = out.info.isStatic ? 0 : localSymbols
    }

    /// `$s9Alamofire7SessionCMn` (a type descriptor) → `Alamofire`. Types nested in extensions of
    /// other modules' types are skipped, because they start with the extended module's name.
    static func definedModule(_ symbol: Substring) -> String? {
        guard symbol.hasPrefix("$s"), symbol.hasSuffix("Mn"),
              let (module, rest) = lengthPrefixed(symbol.dropFirst(2)) else { return nil }
        if rest.first == "0" { return module } // type name shares words with the module name
        guard let (_, kind) = lengthPrefixed(rest), let k = kind.first, "CVO".contains(k) else { return nil }
        return module
    }

    /// Splits `9Alamofire7Session` into `Alamofire` and `7Session`.
    private static func lengthPrefixed(_ s: Substring) -> (name: String, rest: Substring)? {
        let digits = s.prefix { $0.isASCII && $0.isNumber }
        guard let n = Int(digits), n > 0, digits.first != "0" else { return nil }
        let rest = s.dropFirst(digits.count)
        guard let end = rest.index(rest.startIndex, offsetBy: n, limitedBy: rest.endIndex) else { return nil }
        return (String(rest[..<end]), rest[end...])
    }

    private func run(_ tool: ExternalTool, _ arguments: [String]) async throws -> String {
        guard let url = tools.path(tool) else { throw PipelineError.missingTools([tool]) }
        return try await ProcessRunner.run(url, arguments: arguments, environment: tools.processEnvironment, timeout: 600).stdout
    }
}
