import Foundation
import Security

/// The TLS identity the server uses. Two sources, in this order:
///
/// 1. A certificate issued for a public name that resolves to this phone's
///    LAN address (ipa.kfilter.net, Let's Encrypt, renewed by CI). Fetched as
///    a .p12 from a fixed URL and cached in Documents/.ipa-server.
/// 2. Nothing. Then the app serves plain HTTP and says so, rather than
///    pretending an install button will work.
///
/// The same certificate is reused as long as it is valid: it is only fetched
/// again when the cached copy is missing or older than a week.
final class CertStore {
    struct Loaded {
        let identity: SecIdentity
        let hostname: String
        let notAfter: Date?
    }

    static let p12URL = URL(string: "https://raw.githubusercontent.com/yakovst3/ipa-server/main/certs/ipa.p12")!
    static let hostURL = URL(string: "https://raw.githubusercontent.com/yakovst3/ipa-server/main/certs/host.txt")!
    static let passphrase = "ipa-server-local"

    private let folder: URL
    private let p12File: URL
    private let hostFile: URL

    init(documents: URL) {
        folder = documents.appendingPathComponent(".ipa-server", isDirectory: true)
        p12File = folder.appendingPathComponent("ipa.p12")
        hostFile = folder.appendingPathComponent("host.txt")
        try? FileManager.default.createDirectory(at: folder, withIntermediateDirectories: true)
    }

    var cachedHost: String? {
        guard let text = try? String(contentsOf: hostFile, encoding: .utf8) else { return nil }
        let trimmed = text.trimmingCharacters(in: .whitespacesAndNewlines)
        return trimmed.isEmpty ? nil : trimmed
    }

    /// The cached identity, if there is one that still parses.
    func cached() -> Loaded? {
        guard let data = try? Data(contentsOf: p12File), let host = cachedHost else { return nil }
        return import(data, host: host)
    }

    /// Fetches a fresh copy when the cached one is old. Never throws: a phone
    /// without internet keeps the identity it already has.
    func refreshIfNeeded(maxAge: TimeInterval = 7 * 24 * 3600, done: @escaping (Loaded?) -> Void) {
        let attributes = try? FileManager.default.attributesOfItem(atPath: p12File.path)
        let modified = attributes?[.modificationDate] as? Date ?? .distantPast
        if Date().timeIntervalSince(modified) < maxAge, cached() != nil {
            done(cached())
            return
        }
        let group = DispatchGroup()
        var host: String?
        var data: Data?
        group.enter()
        URLSession.shared.dataTask(with: Self.hostURL) { body, _, _ in
            if let body = body, let text = String(data: body, encoding: .utf8) {
                host = text.trimmingCharacters(in: .whitespacesAndNewlines)
            }
            group.leave()
        }.resume()
        group.enter()
        URLSession.shared.dataTask(with: Self.p12URL) { body, _, _ in
            data = body
            group.leave()
        }.resume()
        group.notify(queue: .main) {
            guard let data = data, let host = host, !host.isEmpty, let loaded = self.import(data, host: host) else {
                done(self.cached())
                return
            }
            try? data.write(to: self.p12File, options: .atomic)
            try? host.write(to: self.hostFile, atomically: true, encoding: .utf8)
            done(loaded)
        }
    }

    private func import(_ data: Data, host: String) -> Loaded? {
        var items: CFArray?
        let options = [kSecImportExportPassphrase as String: Self.passphrase] as CFDictionary
        guard SecPKCS12Import(data as CFData, options, &items) == errSecSuccess,
              let list = items as? [[String: Any]],
              let first = list.first,
              let identity = first[kSecImportItemIdentity as String] else {
            return nil
        }
        let identityRef = identity as! SecIdentity
        return Loaded(identity: identityRef, hostname: host, notAfter: Self.expiry(of: identityRef))
    }

    private static func expiry(of identity: SecIdentity) -> Date? {
        var certificate: SecCertificate?
        guard SecIdentityCopyCertificate(identity, &certificate) == errSecSuccess, let certificate = certificate else { return nil }
        guard let values = SecCertificateCopyValues(certificate, [kSecOIDX509V1ValidityNotAfter] as CFArray, nil) as? [String: Any],
              let entry = values[kSecOIDX509V1ValidityNotAfter as String] as? [String: Any],
              let date = entry[kSecPropertyKeyValue as String] as? Double else { return nil }
        return Date(timeIntervalSinceReferenceDate: date)
    }
}
