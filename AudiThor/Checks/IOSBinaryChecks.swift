import Foundation

/// Checks on compiled code: hardening flags and the system APIs a binary imports.
///
/// Imports prove that an API is used, but not with which arguments, so most of these ask for a review.
enum IOSBinaryChecks {
    static func run(_ binaries: [InspectedBinary], includeThirdParty: Bool) -> [Finding] {
        hardening(binaries) + imports(binaries.filter { includeThirdParty || !$0.target.isThirdParty })
    }

    private static func ev(_ b: InspectedBinary, _ s: String) -> Evidence { Evidence(file: b.info.path, line: nil, snippet: s) }

    // MARK: Hardening (all binaries, embedded frameworks included)

    private static func hardening(_ binaries: [InspectedBinary]) -> [Finding] {
        var out: [Finding] = []
        func add(_ evidence: [Evidence], _ make: ([Evidence]) -> Finding) { if !evidence.isEmpty { out.append(make(evidence)) } }
        let features = "MASTG-TEST-0087 (Make Sure That Free Security Features Are Activated)"

        add(binaries.filter { $0.info.pie == false }.map { ev($0, "MH_PIE flag is not set") }) { Finding(
            ruleID: "CODE_NO_PIE", title: "Executable is not position-independent",
            description: "Without PIE the code always loads at the same address, which makes memory corruption bugs much easier to exploit.",
            severity: .medium, category: .code, control: "MASVS-CODE-4", mastg: features, cwe: "CWE-119",
            remediation: "Remove -no_pie from the linker flags and set “Generate Position-Dependent Executable” to No.", evidence: $0) }
        add(binaries.filter { $0.info.stackCanary == false }.map { ev($0, "__stack_chk_fail is not imported") }) { Finding(
            ruleID: "CODE_NO_STACK_CANARY", title: "No stack protection in C or Objective-C code",
            description: "The binary doesn't use stack canaries, so stack buffer overflows aren't detected. Very small binaries can be free of them because no function needs one.",
            severity: .low, category: .code, control: "MASVS-CODE-4", mastg: features, cwe: "CWE-121",
            remediation: "Compile with -fstack-protector-strong, Xcode's default, and check for -fno-stack-protector in the build settings.", evidence: $0) }
        add(binaries.filter { $0.info.arc == false }.map { ev($0, "No ARC runtime functions are imported") }) { Finding(
            ruleID: "CODE_NO_ARC", title: "Objective-C code without automatic reference counting",
            description: "Memory appears to be managed by hand, which makes use-after-free and double-free bugs more likely.",
            severity: .low, category: .code, control: "MASVS-CODE-4", mastg: features, cwe: "CWE-416",
            remediation: "Turn on Objective-C Automatic Reference Counting (CLANG_ENABLE_OBJC_ARC).", evidence: $0) }
        add(binaries.compactMap { b in
            let used = b.importsAny(unsafeC)
            return used.isEmpty ? nil : ev(b, "imports " + used.joined(separator: ", "))
        }) { Finding(
            ruleID: "CODE_UNSAFE_C_API", title: "Unsafe C string functions",
            description: "These functions don't check the size of the destination buffer. Whether that is exploitable depends on the calling code, so review it.",
            severity: .low, category: .code, control: "MASVS-CODE-4",
            mastg: "MASTG-TEST-0086 (Memory Corruption Bugs)", cwe: "CWE-676",
            remediation: "Use strlcpy, strlcat and snprintf, or Swift and Foundation strings.", evidence: $0) }
        add(binaries.filter { $0.info.localSymbols > 20 }.map { ev($0, "\($0.info.localSymbols) local symbols") }) { Finding(
            ruleID: "RESILIENCE_SYMBOLS", title: "Debug symbols left in the binary",
            description: "Internal function and class names are still in the binary, which makes reverse engineering easier.",
            severity: .low, category: .resilience, control: "MASVS-RESILIENCE-3",
            mastg: "MASTG-TEST-0083 (Testing for Debugging Symbols)", cwe: "CWE-215",
            remediation: "Set “Strip Linked Product” to Yes for release builds, and keep the dSYM files for crash reports.", evidence: $0) }
        return out
    }

    // MARK: System APIs (first-party code unless the third-party setting is on)

    private struct ImportRule {
        var names: Set<String>
        var prefix: String? = nil
        var finding: ([Evidence]) -> Finding
    }

    private static func imports(_ binaries: [InspectedBinary]) -> [Finding] {
        rules.compactMap { rule in
            let evidence = binaries.compactMap { b -> Evidence? in
                var used = b.importsAny(rule.names).map(readable)
                if let p = rule.prefix, b.imports.contains(where: { $0.hasPrefix(p) }) { used.append("CryptoKit Insecure") }
                return used.isEmpty ? nil : ev(b, "uses " + used.joined(separator: ", "))
            }
            return evidence.isEmpty ? nil : rule.finding(evidence)
        }
    }

    private static func readable(_ symbol: String) -> String {
        if symbol == swiftPrint { return "Swift print()" }
        return symbol.replacingOccurrences(of: "OBJC_CLASS_$_", with: "")
    }

    private static let unsafeC: Set<String> = ["strcpy", "strcat", "sprintf", "vsprintf", "gets", "stpcpy"]
    private static let swiftPrint = "$ss5print_9separator10terminatoryypd_S2StF"

    private static let rules: [ImportRule] = [
        ImportRule(names: ["CC_MD2", "CC_MD4", "CC_MD5", "CC_MD5_Init", "CC_MD5_Update", "CC_MD5_Final",
                           "CC_SHA1", "CC_SHA1_Init", "CC_SHA1_Update", "CC_SHA1_Final"],
                   prefix: "$s9CryptoKit8InsecureO") { Finding(
            ruleID: "CRYPTO_WEAK_HASH", title: "Weak hash functions used (MD5 / SHA-1)",
            description: "The code calls MD5 or SHA-1, which are broken for signatures, passwords and integrity checks. Cache keys and similar uses are harmless, so review where they are called.",
            severity: .low, category: .crypto, control: "MASVS-CRYPTO-1",
            mastg: "MASTG-TEST-0061 (Verifying the Configuration of Cryptographic Standard Algorithms)", cwe: "CWE-328",
            remediation: "Use SHA-256 or better from CryptoKit, and a password hash such as PBKDF2 or Argon2 for passwords.", evidence: $0) },
        ImportRule(names: ["CCCrypt", "CCCryptorCreate", "CCCryptorCreateWithMode", "CCCryptorCreateFromData"]) { Finding(
            ruleID: "CRYPTO_COMMONCRYPTO", title: "CommonCrypto encryption used: review the configuration",
            description: "CommonCrypto makes it easy to choose DES, ECB mode, a fixed IV or a key stored in the app. The algorithm and key can't be read from the compiled code, so check them in the source.",
            severity: .info, category: .crypto, control: "MASVS-CRYPTO-1",
            mastg: "MASTG-TEST-0061 (Verifying the Configuration of Cryptographic Standard Algorithms)", cwe: "CWE-327",
            remediation: "Use AES-GCM or ChaChaPoly from CryptoKit with keys kept in the Keychain or Secure Enclave.", evidence: $0) },
        ImportRule(names: ["rand", "rand_r", "srand", "random", "srandom", "drand48", "erand48", "lrand48", "mrand48", "srand48"]) { Finding(
            ruleID: "CRYPTO_INSECURE_RANDOM", title: "Predictable random number functions",
            description: "These functions return predictable numbers. They must not be used for keys, tokens, IVs or one-time codes.",
            severity: .low, category: .crypto, control: "MASVS-CRYPTO-1",
            mastg: "MASTG-TEST-0063 (Testing Random Number Generation)", cwe: "CWE-338",
            remediation: "Use SecRandomCopyBytes or SystemRandomNumberGenerator.", evidence: $0) },
        ImportRule(names: ["OBJC_CLASS_$_UIWebView"]) { Finding(
            ruleID: "PLATFORM_UIWEBVIEW", title: "Deprecated UIWebView is used",
            description: "UIWebView runs web content inside the app's own process, can't disable JavaScript and no longer gets fixes. App Review rejects updates that use it.",
            severity: .medium, category: .platform, control: "MASVS-PLATFORM-2",
            mastg: "MASTG-TEST-0076 (Testing iOS WebViews)", cwe: "CWE-477",
            remediation: "Move to WKWebView.", evidence: $0) },
        ImportRule(names: ["kSecAttrAccessibleAlways", "kSecAttrAccessibleAlwaysThisDeviceOnly"]) { Finding(
            ruleID: "STORAGE_KEYCHAIN_ALWAYS", title: "Keychain items readable while the device is locked",
            description: "kSecAttrAccessibleAlways keeps keychain items readable even before the first unlock, so a stolen, locked device protects them poorly. It has been deprecated since iOS 12.",
            severity: .medium, category: .storage, control: "MASVS-STORAGE-1",
            mastg: "MASTG-TEST-0052 (Testing Local Data Storage)", cwe: "CWE-522",
            remediation: "Use kSecAttrAccessibleWhenUnlockedThisDeviceOnly, or AfterFirstUnlockThisDeviceOnly for background tasks.", evidence: $0) },
        ImportRule(names: ["NSLog", "NSLogv", swiftPrint]) { Finding(
            ruleID: "STORAGE_LOGGING", title: "Console logging in the release build",
            description: "The code writes to the log. NSLog messages can be read from a connected computer, so check that no tokens or personal data are logged.",
            severity: .info, category: .storage, control: "MASVS-STORAGE-2",
            mastg: "MASTG-TEST-0053 (Checking Logs for Sensitive Data)", cwe: "CWE-532",
            remediation: "Remove debug logging from release builds, or use os.Logger with its privacy options.", evidence: $0) },
    ]
}
