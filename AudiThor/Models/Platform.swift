import Foundation

/// The mobile platform an input file targets. Decides the pipeline, the tools and the UI group.
enum Platform: String, Codable, CaseIterable, Identifiable, Sendable {
    case ios, android

    var id: String { rawValue }

    var title: String {
        switch self {
        case .ios: return "iOS"
        case .android: return "Android"
        }
    }

    var fileExtensions: [String] {
        switch self {
        case .ios: return ["ipa", "xcarchive", "xcframework"]
        case .android: return ["apk", "xapk", "apks", "apkm"]
        }
    }

    init?(fileExtension: String) {
        let ext = fileExtension.lowercased()
        guard let match = Platform.allCases.first(where: { $0.fileExtensions.contains(ext) }) else { return nil }
        self = match
    }

    /// Platform of a saved scan, from its input file name. Scans from before iOS support are all Android.
    init(fileName: String) {
        self = Platform(fileExtension: (fileName as NSString).pathExtension) ?? .android
    }
}
