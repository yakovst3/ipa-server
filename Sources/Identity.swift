import Foundation
import Security

/// What the server signs with, and the name it is reachable at. Two modes,
/// in the order they are tried:
///
/// 1. `local-name` - a self-signed certificate for the phone's own Bonjour
///    name (`<name>.local`), signed by the app's local CA. The target installs
///    that CA once from the page. This is the only supported identity.
/// 2. `local-ip` - the same, for the phone's current LAN address, when the
///    name cannot be resolved.
///
/// Nothing here reaches the internet or any public name.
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
