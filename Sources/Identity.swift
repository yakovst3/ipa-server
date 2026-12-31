import Foundation
import Security

/// What the server signs with, and the name it is reachable at. Three modes,
/// in the order they are tried:
///
/// 1. `public` - a certificate for a public name that resolves to this phone
///    (ipa.kfilter.net, Let's Encrypt, renewed by CI). Nothing to install on
///    the target at all.
/// 2. `local-name` - a self-signed certificate for the phone's own Bonjour
///    name (`<name>.local`), signed by the app's local CA. The target installs
///    that CA once from the page.
/// 3. `local-ip` - the same, for the phone's current LAN address, when the
///    name cannot be resolved.
struct ServerIdentity {
    let identity: SecIdentity
    let hostname: String
    let caProfile: Data?
    let kind: String
    let detail: String
}

enum IdentityResolver {
    static func resolve(documents: URL) -> ServerIdentity? {
        let folder = documents.appendingPathComponent(".ipa-server", isDirectory: true)
        try? FileManager.default.createDirectory(at: folder, withIntermediateDirectories: true)

        let store = CertStore(documents: documents)
        if let loaded = store.cached() {
            return ServerIdentity(identity: loaded.identity, hostname: loaded.hostname,
                                  caProfile: nil, kind: "public",
                                  detail: "תעודה ציבורית: \(loaded.hostname)")
        }

        let host = localHostName()
        if let leaf = Certificate.leaf(for: host, in: folder),
           let ca = Certificate.caCertificate(in: folder) {
            return ServerIdentity(identity: leaf.identity, hostname: host,
                                  caProfile: Certificate.caProfile(caDER: ca.certificate, host: host),
                                  kind: "local-name", detail: "תעודה מקומית: \(host)")
        }

        if let address = LocalServer.wifiAddress(),
           let leaf = Certificate.leaf(for: address, in: folder),
           let ca = Certificate.caCertificate(in: folder) {
            return ServerIdentity(identity: leaf.identity, hostname: address,
                                  caProfile: Certificate.caProfile(caDER: ca.certificate, host: address),
                                  kind: "local-ip", detail: "תעודה מקומית: \(address)")
        }
        return nil
    }

    /// The name the phone answers to on the local network, as mDNS publishes
    /// it: `iPhone.local`, `uuuu.local`, whatever the device is called.
    static func localHostName() -> String {
        let name = ProcessInfo.processInfo.hostName
        return name.contains(".") ? name : name + ".local"
    }
}
