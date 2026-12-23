import Foundation

/// Text rules for iOS. They share rule IDs and patterns with the Android rules, but not the advice.
enum IOSRules {
    static func all() -> [CodeRule] { [
        CodeRule(
            id: "NETWORK_CLEARTEXT_URL", title: "Hardcoded cleartext (http://) endpoints",
            description: "The app contains plain-HTTP URLs. Traffic to these endpoints can be read and modified by network attackers.",
            severity: .low, category: .network, control: "MASVS-NETWORK-1",
            mastg: "MASTG-TEST-0065 (Testing Data Encryption on the Network)", cwe: "CWE-319",
            remediation: "Use HTTPS for every endpoint and keep App Transport Security enabled.",
            kinds: [.binaryStrings, .asset], prefilter: ["http://"],
            matcher: .line(CodeRules.cleartextURL, exclude: NSRegularExpression.rx(
                CodeRules.benignCleartextURL.pattern + "|http://([a-z]+\\.)?apple\\.com/|http://\\d*%"))),
        CodeRule(
            id: "STORAGE_HARDCODED_SECRET", title: "Hardcoded credential or API token",
            description: "A value matching a known credential format (cloud API key, private key, OAuth secret, JWT…) is embedded in the app. Anything shipped in an app can be extracted and must be considered public.",
            severity: .high, category: .storage, control: "MASVS-STORAGE-1",
            mastg: "MASTG-TEST-0052 (Testing Local Data Storage)", cwe: "CWE-798",
            remediation: "Remove the secret from the client, rotate it, and move privileged operations behind your backend. Restrict client-side keys (e.g. Google API keys) by bundle identifier.",
            kinds: [.binaryStrings, .asset], prefilter: [],
            matcher: .file({ _, lines in secretHits(lines) }), masksSecrets: true),
        CodeRule(
            id: "STORAGE_GENERIC_SECRET", title: "Possible hardcoded secret (credential-like name)",
            description: "A value stored under a credential-like name (password, api_key, client_secret…) has high entropy and may be a real secret.",
            severity: .medium, category: .storage, control: "MASVS-STORAGE-1",
            mastg: "MASTG-TEST-0052 (Testing Local Data Storage)", cwe: "CWE-798",
            remediation: "Verify whether the value is a real secret. If so, remove it from the app, rotate it, and fetch short-lived credentials from your backend at runtime.",
            kinds: [.asset], prefilter: [],
            // Known token formats are already reported by the rule above.
            matcher: .file({ _, lines in
                CodeRules.genericSecretHits(lines).filter { !CodeRules.secretRegex.matches($0.snippet) }
            }), masksSecrets: true),
    ] }

    private static let keyBody = NSRegularExpression.rx("[A-Za-z0-9+/=]{40,}")

    /// A PEM header on its own is usually code that parses keys, so it only counts with key data
    /// on the same or the next line.
    private static func secretHits(_ lines: [Substring]) -> [RuleHit] {
        lines.indices.compactMap { i in
            let line = String(lines[i])
            guard CodeRules.secretRegex.matches(line) else { return nil }
            if line.contains("PRIVATE KEY-----"), !keyBody.matches(line),
               i + 1 >= lines.count || !keyBody.matches(String(lines[i + 1])) { return nil }
            // Never quote a key that follows its header on the same line.
            let snippet = line.contains("PRIVATE KEY-----") ? "\"-----BEGIN PRIVATE KEY-----\" (contents not shown)" : line
            return RuleHit(line: i + 1, snippet: snippet)
        }
    }
}
