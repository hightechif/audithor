import Foundation

/// SDK inventory for iOS, from embedded frameworks, Swift modules compiled into the binaries,
/// Objective-C class names, and frameworks the host app has to provide.
enum IOSLibraryDetector {
    /// Objective-C class → (module, display name). For SDKs without Swift types of their own.
    private static let classes: [(name: String, module: String, title: String)] = [
        ("FIRApp", "Firebase", "Firebase"), ("FIRRemoteConfig", "FirebaseRemoteConfig", "Firebase Remote Config"),
        ("FIRMessaging", "FirebaseMessaging", "Firebase Cloud Messaging"), ("FIRAnalytics", "FirebaseAnalytics", "Firebase Analytics"),
        ("FIRCrashlytics", "FirebaseCrashlytics", "Firebase Crashlytics"), ("FIRAuth", "FirebaseAuth", "Firebase Authentication"),
        ("FIRFirestore", "FirebaseFirestore", "Cloud Firestore"), ("GADMobileAds", "GoogleMobileAds", "Google Mobile Ads"),
        ("GMSServices", "GoogleMaps", "Google Maps"), ("GIDSignIn", "GoogleSignIn", "Google Sign-In"),
        ("FBSDKApplicationDelegate", "FBSDKCoreKit", "Facebook SDK"), ("AFHTTPSessionManager", "AFNetworking", "AFNetworking"),
        ("SDWebImageManager", "SDWebImage", "SDWebImage"), ("SSZipArchive", "SSZipArchive", "SSZipArchive"),
        ("AppsFlyerLib", "AppsFlyerLib", "AppsFlyer"), ("Adjust", "Adjust", "Adjust"), ("Branch", "BranchSDK", "Branch"),
        ("OneSignal", "OneSignal", "OneSignal"), ("Mixpanel", "Mixpanel", "Mixpanel"), ("SentrySDK", "Sentry", "Sentry"),
        ("RLMRealm", "Realm", "Realm"), ("FMDatabase", "FMDB", "FMDB"), ("MBProgressHUD", "MBProgressHUD", "MBProgressHUD"),
        ("RCTBridge", "React", "React Native"), ("FlutterViewController", "Flutter", "Flutter"),
        ("UnityAppController", "UnityFramework", "Unity"), ("TrustKit", "TrustKit", "TrustKit"),
        ("BITHockeyManager", "HockeySDK", "HockeyApp (retired)"), ("ASIHTTPRequest", "ASIHTTPRequest", "ASIHTTPRequest (abandoned)"),
        ("GULAppDelegateSwizzler", "GoogleUtilities", "Google Utilities"), ("FBLPromise", "FBLPromises", "Google Promises"),
    ]

    /// Apple modules, which can look like embedded ones when an app extends their types.
    private static let systemModules: Set<String> = [
        "Swift", "Foundation", "FoundationEssentials", "SwiftUI", "SwiftUICore", "UIKit", "UIKitCore", "Combine", "CoreGraphics",
        "CoreFoundation", "Dispatch", "Network", "ObjectiveC", "Darwin", "CryptoKit", "Observation", "SwiftData", "CoreData",
        "UniformTypeIdentifiers", "PhotosUI", "Photos", "AVFoundation", "QuartzCore", "os", "OSLog", "WidgetKit", "AppIntents",
        "StoreKit", "MapKit", "CoreLocation", "WebKit", "Charts", "ActivityKit", "RegexBuilder", "Synchronization",
    ]

    static func detect(_ binaries: [InspectedBinary], bundle: IOSBundle) -> [DetectedLibrary] {
        var libs: [String: DetectedLibrary] = [:]
        func add(_ module: String, _ title: String? = nil, version: String? = nil, source: String, notes: [String] = []) {
            let coordinate = "ios:\(module)"
            guard libs[coordinate] == nil else { return }
            libs[coordinate] = DetectedLibrary(coordinate: coordinate, displayName: title ?? module, version: version, source: source, notes: notes)
        }

        // Embedded frameworks come first, because they carry a version.
        for t in bundle.nested where t.isThirdParty {
            let title = classes.first { $0.module == t.name }?.title
            add(t.name, title, version: t.info["CFBundleShortVersionString"]?.string, source: t.displayPath)
        }
        let own = Set(bundle.targets.map { $0.name.replacingOccurrences(of: "-", with: "_").replacingOccurrences(of: " ", with: "_") })
        for b in binaries {
            for c in classes where b.objcNames.contains(c.name) { add(c.module, c.title, source: "class \(c.name) in \(b.info.path)") }
            for module in b.swiftModules.subtracting(systemModules).sorted() where !own.contains(module) {
                add(module, source: "Swift module in \(b.info.path)", notes: ["May be one of the app's own modules."])
            }
        }
        // Linked but not embedded: whoever uses this framework has to supply these.
        for b in binaries {
            for path in b.linkedLibraries where path.hasPrefix("@rpath/") {
                let name = ((path as NSString).lastPathComponent as NSString).deletingPathExtension
                if name.hasPrefix("libswift") || own.contains(name) { continue }
                add(name, source: "linked by \(b.info.path), not included in the input")
            }
        }
        return libs.values.sorted { $0.displayName.lowercased() < $1.displayName.lowercased() }
    }
}
