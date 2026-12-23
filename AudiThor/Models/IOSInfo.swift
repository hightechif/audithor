import Foundation

/// iOS-specific metadata. Present only on scans of .ipa, .xcarchive and .xcframework files.
struct IOSInfo: Codable, Hashable, Sendable {
    enum Kind: String, Codable, Sendable { case app, framework }

    var kind: Kind
    var minimumOS: String?
    var sdkVersion: String?
    /// Entitlement key → readable value. Merged over the app and its extensions.
    var entitlements: [String: String] = [:]
    var urlSchemes: [String] = []
    /// `NS…UsageDescription` key → text shown to the user.
    var usageDescriptions: [String: String] = [:]
    var extensions: [ExtensionInfo] = []
    var binaries: [BinaryInfo] = []
    var hasPrivacyManifest = false
    /// XCFramework library identifier that was analysed, e.g. `ios-arm64`.
    var analysedSlice: String?
    /// XCFramework library identifiers that were listed but not analysed.
    var otherSlices: [String] = []
}

struct ExtensionInfo: Codable, Hashable, Identifiable, Sendable {
    var bundleIdentifier: String
    var name: String
    /// `NSExtensionPointIdentifier`, or `App Clip`.
    var kind: String
    var id: String { bundleIdentifier }
}

/// One Mach-O file and its hardening properties. `nil` means "doesn't apply or couldn't be determined".
struct BinaryInfo: Codable, Hashable, Identifiable, Sendable {
    enum Role: String, Codable, Sendable { case app, appExtension = "extension", framework }

    /// Path inside the analysed bundle, e.g. `Demo.app/Demo`.
    var path: String
    var role: Role
    var architectures: [String] = []
    var isStatic = false
    var pie: Bool?
    var stackCanary: Bool?
    var arc: Bool?
    var encrypted = false
    var signed = false
    /// Local symbols left in the binary; 0 when stripped.
    var localSymbols = 0

    var id: String { path }
}
