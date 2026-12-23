import Foundation

/// A bundle or library inside the input whose binary gets inspected.
struct IOSTarget: Sendable {
    /// Folder of the .app, .appex or .framework; `nil` for a bare dylib or static library.
    var bundle: URL?
    var executable: URL
    var role: BinaryInfo.Role
    var info: [String: PlistValue]
    /// Shown in evidence, e.g. `Demo.app/PlugIns/Share.appex`.
    var displayPath: String

    var name: String { executable.deletingPathExtension().lastPathComponent }
    var binaryPath: String { bundle == nil ? displayPath : "\(displayPath)/\(executable.lastPathComponent)" }
    var bundleIdentifier: String? { info["CFBundleIdentifier"]?.string }
    /// Embedded frameworks are treated like third-party packages on Android.
    var isThirdParty = false
}

/// Where the app or framework sits inside an .ipa, .xcarchive or .xcframework.
struct IOSBundle: Sendable {
    var kind: IOSInfo.Kind
    /// The .app or .framework folder, or the folder holding a bare library. Resources are read from here.
    var root: URL
    var main: IOSTarget
    /// Extensions, App Clips and embedded frameworks.
    var nested: [IOSTarget] = []
    var analysedSlice: String?
    var otherSlices: [String] = []
    var warnings: [String] = []

    var targets: [IOSTarget] { [main] + nested }

    // MARK: Apps (.ipa, .xcarchive)

    static func app(in folder: URL, preferredName: String? = nil, inputName: String) throws -> IOSBundle {
        let apps = contents(of: folder).filter { $0.pathExtension == "app" }
        guard let root = apps.first(where: { $0.lastPathComponent == preferredName }) ?? apps.first else {
            throw PipelineError.noIOSApp(inputName)
        }
        // macOS apps keep Info.plist under Contents/.
        if FileManager.default.fileExists(atPath: root.appendingPathComponent("Contents/Info.plist").path) {
            throw PipelineError.notIOS("macOS")
        }
        guard let main = target(at: root, role: .app, displayPath: root.lastPathComponent, within: root) else {
            throw PipelineError.bundleUnreadable("the app's Info.plist or executable")
        }
        if let platform = main.info["CFBundleSupportedPlatforms"]?.strings.first, platform != "iPhoneOS" {
            throw PipelineError.notIOS(platformNames[platform] ?? platform)
        }

        var bundle = IOSBundle(kind: .app, root: root, main: main)
        if apps.count > 1 {
            bundle.warnings.append("The input contains \(apps.count) apps; only “\(root.lastPathComponent)” was analysed.")
        }
        bundle.nested += frameworks(in: root, displayPath: main.displayPath, root: root)
        for (folder, ext) in [("PlugIns", "appex"), ("Extensions", "appex"), ("AppClips", "app")] {
            for item in contents(of: root.appendingPathComponent(folder)) where item.pathExtension == ext {
                let path = "\(main.displayPath)/\(folder)/\(item.lastPathComponent)"
                guard let t = target(at: item, role: .appExtension, displayPath: path, within: root) else {
                    bundle.warnings.append("“\(item.lastPathComponent)” could not be read and was skipped.")
                    continue
                }
                bundle.nested.append(t)
                bundle.nested += frameworks(in: item, displayPath: path, root: root)
            }
        }
        let watch = contents(of: root.appendingPathComponent("Watch")).filter { $0.pathExtension == "app" }
        if !watch.isEmpty {
            bundle.warnings.append("The embedded watch app was not analysed: \(watch.map(\.lastPathComponent).joined(separator: ", ")).")
        }
        return bundle
    }

    // MARK: XCFrameworks

    static func xcframework(at url: URL) throws -> IOSBundle {
        guard let info = PlistValue.dictionary(at: url.appendingPathComponent("Info.plist")),
              case let .array(entries)? = info["AvailableLibraries"] else {
            throw PipelineError.bundleUnreadable("the XCFramework's Info.plist")
        }
        let slices = entries.compactMap { entry -> (id: String, platform: String, variant: String?, arches: [String], dict: [String: PlistValue])? in
            guard case let .dictionary(d) = entry, let id = d["LibraryIdentifier"]?.string,
                  let platform = d["SupportedPlatform"]?.string else { return nil }
            return (id, platform, d["SupportedPlatformVariant"]?.string, d["SupportedArchitectures"]?.strings ?? [], d)
        }
        let device = slices.filter { $0.platform == "ios" && $0.variant == nil }
        guard let slice = device.first(where: { $0.arches.contains("arm64") }) ?? device.first else {
            throw PipelineError.noIOSDeviceSlice(slices.map(\.id).sorted())
        }
        guard let libraryPath = slice.dict["LibraryPath"]?.string,
              let library = contained(url.appendingPathComponent(slice.id).appendingPathComponent(libraryPath), in: url) else {
            throw PipelineError.bundleUnreadable("the iOS device build (\(slice.id))")
        }

        let main: IOSTarget
        let root: URL
        if library.pathExtension == "framework" {
            guard let t = target(at: library, role: .framework, displayPath: library.lastPathComponent, within: url) else {
                throw PipelineError.bundleUnreadable("the framework binary for \(slice.id)")
            }
            main = t
            root = library
        } else {
            guard FileManager.default.fileExists(atPath: library.path) else {
                throw PipelineError.bundleUnreadable("the library for \(slice.id)")
            }
            main = IOSTarget(bundle: nil, executable: library, role: .framework, info: info, displayPath: library.lastPathComponent)
            root = url.appendingPathComponent(slice.id)
        }
        var bundle = IOSBundle(kind: .framework, root: root, main: main, analysedSlice: slice.id,
                               otherSlices: slices.map(\.id).filter { $0 != slice.id }.sorted())
        bundle.nested = frameworks(in: root, displayPath: main.displayPath, root: url)
        return bundle
    }

    // MARK: Helpers

    private static let platformNames = [
        "MacOSX": "macOS", "AppleTVOS": "tvOS", "WatchOS": "watchOS", "XROS": "visionOS",
        "iPhoneSimulator": "the iOS Simulator", "AppleTVSimulator": "the tvOS Simulator",
        "WatchSimulator": "the watchOS Simulator", "XRSimulator": "the visionOS Simulator",
    ]

    private static func frameworks(in folder: URL, displayPath: String, root: URL) -> [IOSTarget] {
        contents(of: folder.appendingPathComponent("Frameworks")).compactMap { item in
            let path = "\(displayPath)/Frameworks/\(item.lastPathComponent)"
            var t: IOSTarget?
            switch item.pathExtension {
            case "framework": t = target(at: item, role: .framework, displayPath: path, within: root)
            // Swift's own runtime, embedded for old iOS versions, is Apple code.
            case "dylib" where !item.lastPathComponent.hasPrefix("libswift"):
                t = contained(item, in: root).map { IOSTarget(bundle: nil, executable: $0, role: .framework, info: [:], displayPath: path) }
            default: break
            }
            t?.isThirdParty = true
            return t
        }
    }

    private static func target(at bundle: URL, role: BinaryInfo.Role, displayPath: String, within root: URL) -> IOSTarget? {
        guard let info = PlistValue.dictionary(at: bundle.appendingPathComponent("Info.plist")) else { return nil }
        let name = info["CFBundleExecutable"]?.string ?? bundle.deletingPathExtension().lastPathComponent
        guard let executable = contained(bundle.appendingPathComponent(name), in: root),
              FileManager.default.fileExists(atPath: executable.path) else { return nil }
        return IOSTarget(bundle: bundle, executable: executable, role: role, info: info, displayPath: displayPath)
    }

    static func contents(of folder: URL) -> [URL] {
        ((try? FileManager.default.contentsOfDirectory(at: folder, includingPropertiesForKeys: nil)) ?? [])
            .sorted { $0.lastPathComponent < $1.lastPathComponent }
    }

    /// The resolved URL, or nil when a `..` or a symlink in untrusted input would lead outside `root`.
    static func contained(_ url: URL, in root: URL) -> URL? {
        let resolved = url.resolvingSymlinksInPath().standardizedFileURL
        let base = root.resolvingSymlinksInPath().standardizedFileURL.path
        return resolved.path == base || resolved.path.hasPrefix(base + "/") ? resolved : nil
    }
}

/// A property list value that is safe to pass between tasks.
enum PlistValue: Hashable, Sendable {
    case string(String), bool(Bool), number(Double), date(Date), data(Int)
    case array([PlistValue]), dictionary([String: PlistValue])

    static func dictionary(at url: URL) -> [String: PlistValue]? {
        (try? Data(contentsOf: url)).flatMap(dictionary(from:))
    }

    static func dictionary(from data: Data) -> [String: PlistValue]? {
        guard case let .dictionary(d)? = parse(data) else { return nil }
        return d
    }

    /// Reads XML, binary and old-style (`.strings`) property lists.
    static func parse(_ data: Data) -> PlistValue? {
        (try? PropertyListSerialization.propertyList(from: data, options: [], format: nil)).map(PlistValue.init)
    }

    init(_ any: Any) {
        switch any {
        case let v as String: self = .string(v)
        case let v as NSNumber: self = CFGetTypeID(v) == CFBooleanGetTypeID() ? .bool(v.boolValue) : .number(v.doubleValue)
        case let v as Date: self = .date(v)
        case let v as Data: self = .data(v.count)
        case let v as [Any]: self = .array(v.map(PlistValue.init))
        case let v as [String: Any]: self = .dictionary(v.mapValues(PlistValue.init))
        default: self = .string(String(describing: any))
        }
    }

    var string: String? { if case let .string(v) = self { return v } else { return nil } }
    /// Accepts the string "YES" as well, which iOS also does.
    var isTrue: Bool {
        switch self {
        case let .bool(v): return v
        case let .number(v): return v != 0
        case let .string(v): return ["yes", "true", "1"].contains(v.lowercased())
        default: return false
        }
    }
    var strings: [String] { if case let .array(v) = self { return v.compactMap(\.string) } else { return string.map { [$0] } ?? [] } }
    var dictionary: [String: PlistValue] { if case let .dictionary(v) = self { return v } else { return [:] } }
    var array: [PlistValue] { if case let .array(v) = self { return v } else { return [] } }

    var display: String {
        switch self {
        case let .string(v): return v
        case let .bool(v): return v ? "true" : "false"
        case let .number(v): return v == v.rounded() && abs(v) < 1e15 ? String(Int64(v)) : String(v)
        case let .date(v): return v.formatted(.iso8601)
        case let .data(n): return "\(n) bytes"
        case let .array(v): return v.map(\.display).joined(separator: ", ")
        case let .dictionary(v): return v.keys.sorted().map { "\($0): \(v[$0]!.display)" }.joined(separator: ", ")
        }
    }

    /// One `key.path = "value"` line per leaf, so the line-based rules can read any property list.
    func flattened(_ path: String = "") -> [String] {
        switch self {
        case let .dictionary(d):
            return d.keys.sorted().flatMap { d[$0]!.flattened(path.isEmpty ? $0 : "\(path).\($0)") }
        case let .array(a):
            return a.enumerated().flatMap { $1.flattened("\(path)[\($0)]") }
        default: return ["\(path) = \(Self.quoted(display))"]
        }
    }

    /// Wraps text in quotes on a single line, the form the shared rules and secret masking expect.
    static func quoted(_ s: String) -> String {
        "\"" + s.replacingOccurrences(of: "\"", with: "'").replacingOccurrences(of: "\n", with: " ")
            .replacingOccurrences(of: "\r", with: " ") + "\""
    }
}
