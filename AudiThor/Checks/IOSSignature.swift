import Foundation

/// Code signing details of a bundle, read with codesign.
enum IOSSignature {
    struct Result: Sendable {
        var info = SignatureInfo()
        var entitlements: [String: PlistValue] = [:]
        var isAdHoc = false
        /// codesign failed for a reason other than changed files, such as an untrusted certificate.
        var note: String?
    }

    static func collect(_ bundle: URL, tools: ToolEnvironment, workspace: Workspace) async -> Result {
        var out = Result()
        guard let codesign = tools.path(.codesign) else { return out }
        func run(_ args: [String]) async -> ProcessResult? {
            try? await ProcessRunner.run(codesign, arguments: args, environment: tools.processEnvironment, timeout: 180)
        }

        guard let details = await run(["-d", "-vvv", bundle.path]), details.succeeded,
              !details.stderr.contains("linker-signed") else { return out } // the linker's own signature isn't an identity
        out.info.source = "codesign"
        out.info.rawOutput = String(details.stderr.replacingOccurrences(of: bundle.deletingLastPathComponent().path + "/", with: "").prefix(8000))
        out.isAdHoc = details.stderr.contains("Signature=adhoc")

        if let r = await run(["-d", "--entitlements", "-", "--xml", bundle.path]),
           let dict = PlistValue.dictionary(from: Data(r.stdout.utf8)) {
            out.entitlements = dict
        }

        if let r = await run(["--verify", "--strict", "--verbose=2", bundle.path]) {
            if r.succeeded {
                out.info.verified = true
            } else if ["invalid signature", "modified", "sealed resource", "resource envelope"].contains(where: r.stderr.contains) {
                out.info.verified = false
            } else {
                let reason = r.stderr.split(separator: "\n").first.map(String.init) ?? "unknown reason"
                out.note = "codesign could not verify the signature on this Mac: \(reason.replacingOccurrences(of: bundle.path + ": ", with: ""))"
            }
        }

        if !out.isAdHoc, let openssl = tools.path(.openssl) {
            let folder = workspace.extractedDir.appendingPathComponent("certificates")
            try? FileManager.default.createDirectory(at: folder, withIntermediateDirectories: true)
            _ = await run(["-d", "--extract-certificates=\(folder.path)/cert", bundle.path])
            // cert0 is the signing certificate; the rest are Apple's.
            if let der = try? Data(contentsOf: folder.appendingPathComponent("cert0")) {
                let pem = "-----BEGIN CERTIFICATE-----\n\(der.base64EncodedString(options: .lineLength64Characters))\n-----END CERTIFICATE-----\n"
                if let cert = await SignatureAnalyzer.parseWithOpenSSL(pem, openssl: openssl) { out.info.certificates = [cert] }
            }
        }
        return out
    }
}
