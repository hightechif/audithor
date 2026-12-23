import Foundation

/// Checks on Info.plist, entitlements, bundled files and the code signature.
enum IOSBundleChecks {
    static func run(bundle: IOSBundle, ios: IOSInfo, entitlements: [(path: String, values: [String: PlistValue])],
                    signature: SignatureInfo, resources: IOSResources, maxEvidence: Int) -> [Finding] {
        let firstParty = bundle.targets.filter { !$0.isThirdParty && $0.bundle != nil }
        return transportSecurity(firstParty) + platform(bundle) + privacy(bundle, ios)
            + entitlementFindings(entitlements) + bundledFiles(resources, maxEvidence: maxEvidence)
            + signatureFindings(signature, bundle: bundle)
    }

    private static func plistPath(_ t: IOSTarget) -> String { "\(t.displayPath)/Info.plist" }

    // MARK: App Transport Security

    private static func transportSecurity(_ targets: [IOSTarget]) -> [Finding] {
        var arbitrary: [Evidence] = [], partial: [Evidence] = [], insecure: [Evidence] = [], weakTLS: [Evidence] = []
        for t in targets {
            guard let ats = t.info["NSAppTransportSecurity"]?.dictionary else { continue }
            func ev(_ s: String) -> Evidence { Evidence(file: plistPath(t), line: nil, snippet: s) }
            if ats["NSAllowsArbitraryLoads"]?.isTrue == true { arbitrary.append(ev("NSAllowsArbitraryLoads = true")) }
            for key in ["NSAllowsArbitraryLoadsInWebContent", "NSAllowsArbitraryLoadsForMedia"] where ats[key]?.isTrue == true {
                partial.append(ev("\(key) = true"))
            }
            for (domain, value) in (ats["NSExceptionDomains"]?.dictionary ?? [:]).sorted(by: { $0.key < $1.key }) {
                let d = value.dictionary
                let scope = d["NSIncludesSubdomains"]?.isTrue == true ? " (and subdomains)" : ""
                for key in ["NSExceptionAllowsInsecureHTTPLoads", "NSThirdPartyExceptionAllowsInsecureHTTPLoads"] where d[key]?.isTrue == true {
                    insecure.append(ev("\(domain)\(scope): \(key) = true"))
                }
                for key in ["NSExceptionMinimumTLSVersion", "NSThirdPartyExceptionMinimumTLSVersion"] {
                    if let v = d[key]?.string, ["TLSv1.0", "TLSv1.1"].contains(v) { weakTLS.append(ev("\(domain)\(scope): \(key) = \(v)")) }
                }
            }
        }
        var out: [Finding] = []
        if !arbitrary.isEmpty {
            out.append(Finding(
                ruleID: "NETWORK_ATS_ARBITRARY_LOADS", title: "App Transport Security is disabled",
                description: "NSAllowsArbitraryLoads turns off App Transport Security for every connection without its own exception, so the app can use plain HTTP and weak TLS.",
                severity: .high, category: .network, control: "MASVS-NETWORK-1",
                mastg: "MASTG-TEST-0065 (Testing Data Encryption on the Network)", cwe: "CWE-319",
                remediation: "Remove NSAllowsArbitraryLoads. If one server can't support HTTPS yet, add an exception for that domain only.",
                evidence: arbitrary))
        }
        if !partial.isEmpty {
            out.append(Finding(
                ruleID: "NETWORK_ATS_PARTIAL_EXCEPTION", title: "App Transport Security is relaxed for web or media content",
                description: "Web views or media players may load content over plain HTTP, which network attackers can read and change.",
                severity: .low, category: .network, control: "MASVS-NETWORK-1",
                mastg: "MASTG-TEST-0065 (Testing Data Encryption on the Network)", cwe: "CWE-319",
                remediation: "Remove the exception, or limit it to the domains that need it.", evidence: partial))
        }
        if !insecure.isEmpty {
            out.append(Finding(
                ruleID: "NETWORK_ATS_INSECURE_DOMAIN", title: "Plain HTTP allowed for specific domains",
                description: "App Transport Security exceptions let the app contact these domains without encryption.",
                severity: .medium, category: .network, control: "MASVS-NETWORK-1",
                mastg: "MASTG-TEST-0065 (Testing Data Encryption on the Network)", cwe: "CWE-319",
                remediation: "Move these domains to HTTPS and delete the exceptions.", evidence: insecure))
        }
        if !weakTLS.isEmpty {
            out.append(Finding(
                ruleID: "NETWORK_ATS_WEAK_TLS", title: "Outdated TLS versions allowed",
                description: "Exceptions accept TLS 1.0 or 1.1 for these domains. Both versions are deprecated and have known weaknesses.",
                severity: .medium, category: .network, control: "MASVS-NETWORK-1",
                mastg: "MASTG-TEST-0066 (Testing the TLS Settings)", cwe: "CWE-326",
                remediation: "Require TLS 1.2 or later on the server and remove the exception.", evidence: weakTLS))
        }
        return out
    }

    // MARK: Platform settings

    private static func platform(_ bundle: IOSBundle) -> [Finding] {
        var out: [Finding] = []
        let main = bundle.main
        let schemes = urlSchemes(main.info)
        if bundle.kind == .app, !schemes.isEmpty {
            out.append(Finding(
                ruleID: "PLATFORM_URL_SCHEME", title: "Custom URL schemes (\(schemes.count))",
                description: "Any app or web page can open these URLs, and another app can register the same scheme and receive them instead. Data that arrives this way is untrusted.",
                severity: .low, category: .platform, control: "MASVS-PLATFORM-1",
                mastg: "MASTG-TEST-0075 (Testing Custom URL Schemes)", cwe: "CWE-939",
                remediation: "Validate every parameter, never pass tokens or trigger sensitive actions through a custom scheme, and use universal links for sign-in callbacks.",
                evidence: schemes.map { Evidence(file: plistPath(main), line: nil, snippet: "\($0)://") }))
        }
        let sharing = ["UIFileSharingEnabled", "LSSupportsOpeningDocumentsInPlace"].filter { main.info[$0]?.isTrue == true }
        if bundle.kind == .app, !sharing.isEmpty {
            out.append(Finding(
                ruleID: "STORAGE_FILE_SHARING", title: "Documents folder is accessible outside the app",
                description: "The app's Documents folder can be opened from the Files app or a connected computer, so anything stored there leaves the app's control.",
                severity: .medium, category: .storage, control: "MASVS-STORAGE-2",
                mastg: "MASTG-TEST-0052 (Testing Local Data Storage)", cwe: "CWE-552",
                remediation: "Turn file sharing off unless users need it. Keep databases, tokens and caches in Application Support or the Keychain, not in Documents.",
                evidence: sharing.map { Evidence(file: plistPath(main), line: nil, snippet: "\($0) = true") }))
        }
        if let minimum = main.info["MinimumOSVersion"]?.string, VersionCompare.less(minimum, "15.0") {
            let old = VersionCompare.less(minimum, "13.0")
            out.append(Finding(
                ruleID: "CODE_MIN_OS", title: "Supports old iOS versions (\(minimum) and later)",
                description: "Devices on old iOS versions no longer get regular security updates and lack newer platform protections.",
                severity: old ? .medium : .low, category: .code, control: "MASVS-CODE-1",
                mastg: "MASTG-TEST-0080 (Testing Enforced Updating)", cwe: "CWE-1104",
                remediation: "Raise the minimum iOS version as far as your users allow, ideally to 15 or later.",
                evidence: [Evidence(file: main.bundle == nil ? main.displayPath : plistPath(main), line: nil, snippet: "MinimumOSVersion = \(minimum)")]))
        }
        return out
    }

    static func urlSchemes(_ info: [String: PlistValue]) -> [String] {
        var seen = Set<String>()
        return (info["CFBundleURLTypes"]?.array ?? []).flatMap { $0.dictionary["CFBundleURLSchemes"]?.strings ?? [] }
            .filter { seen.insert($0).inserted }
    }

    // MARK: Privacy

    private static func privacy(_ bundle: IOSBundle, _ ios: IOSInfo) -> [Finding] {
        var out: [Finding] = []
        let targets = bundle.targets.filter { !$0.isThirdParty }
        var all: [Evidence] = [], empty: [Evidence] = []
        for t in targets {
            for key in t.info.keys.sorted() where isUsageDescription(key) {
                let text = (t.info[key]?.string ?? "").trimmingCharacters(in: .whitespacesAndNewlines)
                all.append(Evidence(file: plistPath(t), line: nil, snippet: "\(key): \(text.isEmpty ? "(empty)" : text)"))
                if text.count < 10 { empty.append(Evidence(file: plistPath(t), line: nil, snippet: "\(key): \(text.isEmpty ? "(empty)" : text)")) }
            }
        }
        if !all.isEmpty {
            out.append(Finding(
                ruleID: "PRIVACY_USAGE_DESCRIPTIONS", title: "Access to protected data (\(all.count))",
                description: "The app can ask for access to this personal data or hardware. Check that each one is needed and that the text explains why.",
                severity: .info, category: .privacy, control: "MASVS-PRIVACY-1",
                mastg: "MASTG-TEST-0069 (Testing App Permissions)", cwe: "CWE-250",
                remediation: "Remove the usage descriptions, and the code behind them, that the app doesn't need.", evidence: all))
        }
        if !empty.isEmpty {
            out.append(Finding(
                ruleID: "PRIVACY_EMPTY_USAGE_DESCRIPTION", title: "Missing explanation for a permission request",
                description: "These permission prompts have no meaningful explanation, so users can't make an informed choice. App Review rejects this.",
                severity: .low, category: .privacy, control: "MASVS-PRIVACY-3",
                mastg: "MASTG-TEST-0069 (Testing App Permissions)", cwe: nil,
                remediation: "Say in one plain sentence what the data is used for.", evidence: empty))
        }
        if !ios.hasPrivacyManifest {
            out.append(Finding(
                ruleID: "PRIVACY_MANIFEST_MISSING", title: "No privacy manifest",
                description: "No PrivacyInfo.xcprivacy was found in the \(bundle.kind == .app ? "app" : "framework"). Apple uses it to declare collected data, tracking domains and the reasons for using certain system APIs, and requires it for many apps and SDKs.",
                severity: .low, category: .privacy, control: "MASVS-PRIVACY-3", mastg: nil, cwe: nil,
                remediation: "Add a PrivacyInfo.xcprivacy file that lists the data collected and the required-reason APIs used.",
                evidence: [Evidence(file: bundle.main.displayPath, line: nil, snippet: "PrivacyInfo.xcprivacy not found")]))
        }
        return out
    }

    static func isUsageDescription(_ key: String) -> Bool { key.hasPrefix("NS") && key.hasSuffix("UsageDescription") }

    // MARK: Entitlements

    private static func entitlementFindings(_ sets: [(path: String, values: [String: PlistValue])]) -> [Finding] {
        var debug: [Evidence] = [], shared: [Evidence] = [], developerLinks: [Evidence] = []
        for (path, e) in sets {
            func ev(_ s: String) -> Evidence { Evidence(file: "\(path) (entitlements)", line: nil, snippet: s) }
            if e["get-task-allow"]?.isTrue == true { debug.append(ev("get-task-allow = true")) }
            let keychain = e["keychain-access-groups"]?.strings ?? []
            if keychain.count > 1 { shared.append(ev("keychain-access-groups: \(keychain.joined(separator: ", "))")) }
            let groups = e["com.apple.security.application-groups"]?.strings ?? []
            if !groups.isEmpty { shared.append(ev("application-groups: \(groups.joined(separator: ", "))")) }
            for d in e["com.apple.developer.associated-domains"]?.strings ?? [] where d.contains("?mode=developer") {
                developerLinks.append(ev(d))
            }
        }
        var out: [Finding] = []
        if !debug.isEmpty {
            out.append(Finding(
                ruleID: "RESILIENCE_GET_TASK_ALLOW", title: "Debugging is allowed (get-task-allow)",
                description: "A debugger can attach to this build. That is normal for a development build or an archive signed for development, because Xcode removes the entitlement when it exports for distribution. It must not be in a build you ship.",
                severity: .info, category: .resilience, control: "MASVS-RESILIENCE-4",
                mastg: "MASTG-TEST-0082 (Testing whether the App is Debuggable)", cwe: "CWE-489",
                remediation: "Check the exported release IPA and make sure get-task-allow is false or missing.", evidence: debug))
        }
        if !shared.isEmpty {
            out.append(Finding(
                ruleID: "STORAGE_SHARED_GROUPS", title: "Data shared through keychain or app groups",
                description: "Other apps and extensions from the same team that are in these groups can read what is stored there.",
                severity: .info, category: .storage, control: "MASVS-STORAGE-2",
                mastg: "MASTG-TEST-0056 (Determining Whether Sensitive Data Is Exposed via IPC Mechanisms)", cwe: "CWE-668",
                remediation: "Remove unused groups and keep credentials in a keychain group that only this app uses.", evidence: shared))
        }
        if !developerLinks.isEmpty {
            out.append(Finding(
                ruleID: "PLATFORM_ASSOCIATED_DOMAINS_DEV", title: "Associated domains use developer mode",
                description: "With ?mode=developer, devices in developer mode fetch the association file straight from your server instead of through Apple. It is only meant for testing.",
                severity: .low, category: .platform, control: "MASVS-PLATFORM-1",
                mastg: "MASTG-TEST-0070 (Testing Universal Links)", cwe: "CWE-489",
                remediation: "Remove ?mode=developer from release entitlements.", evidence: developerLinks))
        }
        return out
    }

    // MARK: Bundled files

    private static func bundledFiles(_ r: IOSResources, maxEvidence: Int) -> [Finding] {
        func finding(_ ev: [Evidence], _ make: ([Evidence], Int) -> Finding) -> [Finding] {
            ev.isEmpty ? [] : [make(Array(ev.prefix(maxEvidence)), ev.count)]
        }
        return finding(r.privateKeys) { ev, n in Finding(
            ruleID: "STORAGE_BUNDLED_PRIVATE_KEY", title: "Unencrypted private key in the bundle (\(n))",
            description: "Private keys are shipped as plain files. Anyone who has the build can extract them and impersonate their owner, decrypt data or forge signatures.",
            severity: .critical, category: .crypto, control: "MASVS-CRYPTO-2",
            mastg: "MASTG-TEST-0062 (Testing Key Management)", cwe: "CWE-321",
            remediation: "Treat the keys as compromised: revoke and replace them. Keep private keys on the server, or generate a key per device in the Secure Enclave or Keychain.",
            evidence: ev, occurrenceCount: n)
        } + finding(r.protectedKeys) { ev, n in Finding(
            ruleID: "STORAGE_BUNDLED_KEYSTORE", title: "Password-protected key file in the bundle (\(n))",
            description: "The key file can be extracted, and the password to open it must also be in the app or come from a server the app talks to.",
            severity: .high, category: .crypto, control: "MASVS-CRYPTO-2",
            mastg: "MASTG-TEST-0062 (Testing Key Management)", cwe: "CWE-321",
            remediation: "Remove the file and replace the key. For client certificates, issue one per device and store it in the Keychain.",
            evidence: ev, occurrenceCount: n)
        } + finding(r.certificates) { ev, n in Finding(
            ruleID: "NETWORK_BUNDLED_CERTIFICATE", title: "Certificates in the bundle (\(n))",
            description: "Bundled certificates are usually used for certificate pinning. That is good practice, but the app stops connecting when a pinned certificate is replaced.",
            severity: .info, category: .network, control: "MASVS-NETWORK-2",
            mastg: "MASTG-TEST-0068 (Testing Custom Certificate Stores and Certificate Pinning)", cwe: nil,
            remediation: "Pin the public key, include a backup pin, and plan updates before the certificates expire.",
            evidence: ev, occurrenceCount: n)
        } + finding(r.serviceConfigs) { ev, n in Finding(
            ruleID: "STORAGE_BUNDLED_CONFIG", title: "Service configuration files in the bundle (\(n))",
            description: "These files name backend projects and contain client keys. Configurations for staging or test projects shouldn't be in a release build, because they reveal less protected environments.",
            severity: .low, category: .storage, control: "MASVS-STORAGE-1",
            mastg: "MASTG-TEST-0052 (Testing Local Data Storage)", cwe: "CWE-200",
            remediation: "Ship only the production file, restrict its API key by bundle identifier, and check the project's access rules.",
            evidence: ev, occurrenceCount: n)
        }
    }

    // MARK: Signature

    private static func signatureFindings(_ sig: SignatureInfo, bundle: IOSBundle) -> [Finding] {
        var out: [Finding] = []
        let file = "\(bundle.main.displayPath) (signature)"
        let mastg = "MASTG-TEST-0081 (Making Sure that the App Is Properly Signed)"
        if sig.source == "none" {
            let isApp = bundle.kind == .app
            out.append(Finding(
                ruleID: "SIGNATURE_UNSIGNED", title: isApp ? "App is not signed" : "XCFramework is not signed",
                description: isApp
                    ? "No code signature was found. That is fine for an archive that Xcode signs on export, but an unsigned build can't be installed."
                    : "No code signature was found, so Xcode can't warn the apps that use this framework if it has been swapped or changed.",
                severity: isApp ? .info : .low, category: .resilience, control: "MASVS-RESILIENCE-2", mastg: mastg, cwe: "CWE-347",
                remediation: isApp ? "Export the archive with a distribution profile before release." : "Sign the XCFramework with codesign --timestamp before publishing it.",
                evidence: [Evidence(file: file, line: nil, snippet: "code object is not signed")]))
        }
        if sig.verified == false {
            out.append(Finding(
                ruleID: "SIGNATURE_VERIFY_FAILED", title: "Code signature is broken",
                description: "The contents no longer match the signature, so files were changed after signing or the build is damaged.",
                severity: .high, category: .resilience, control: "MASVS-RESILIENCE-2", mastg: mastg, cwe: "CWE-347",
                remediation: "Get a fresh copy from a trusted source and scan it again.",
                evidence: [Evidence(file: file, line: nil, snippet: "codesign --verify --strict failed")]))
        }
        for cert in sig.certificates {
            guard let end = cert.notAfter, end < Date() else { continue }
            out.append(Finding(
                ruleID: "SIGNATURE_CERT_EXPIRED", title: "Signing certificate has expired",
                description: "The certificate expired on \(end.formatted(date: .abbreviated, time: .omitted)). Development, ad hoc and enterprise builds stop opening when their certificate expires.",
                severity: .low, category: .resilience, control: "MASVS-RESILIENCE-2", mastg: mastg, cwe: "CWE-298",
                remediation: "Sign the build again with a current certificate.",
                evidence: [Evidence(file: file, line: nil, snippet: cert.subject)]))
        }
        return out
    }
}
