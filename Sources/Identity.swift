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

/// The answer to "what can this app sign with", including why it has nothing.
struct IdentityResolution {
    let identity: ServerIdentity?
    let note: String
    let trace: String
}

enum IdentityResolver {
    static func resolve(documents: URL) -> IdentityResolution {
        var trace = CertTrace()
        let folder = documents.appendingPathComponent(".ipa-server", isDirectory: true)
        do {
            try FileManager.default.createDirectory(at: folder, withIntermediateDirectories: true)
        } catch {
            trace.add("יצירת התיקייה נכשלה: \(error.localizedDescription)")
        }

        let host = localHostName()
        trace.add("שם המכשיר: \(host)")

        // An identity dropped into the folder by hand wins over generating one.
        if let external = Certificate.fileIdentity(in: folder, trace: &trace) {
            let profile = external.ca.map { Certificate.caProfile(caDER: $0, host: host) }
            return IdentityResolution(
                identity: ServerIdentity(identity: external.identity, hostname: host,
                                         caProfile: profile, kind: "local-file",
                                         detail: "תעודה מהקבצים: \(host)"),
                note: "תעודה מהקבצים: \(host)",
                trace: trace.text)
        }

        if let leaf = Certificate.leaf(for: host, in: folder, trace: &trace),
           let ca = Certificate.caCertificate(in: folder, trace: &trace) {
            return IdentityResolution(
                identity: ServerIdentity(identity: leaf.identity, hostname: host,
                                         caProfile: Certificate.caProfile(caDER: ca.certificate, host: host),
                                         kind: "local-name", detail: "תעודה מקומית: \(host)"),
                note: "תעודה מקומית: \(host)",
                trace: trace.text)
        }

        trace.add("מצב שם נכשל - מנסה את כתובת ה-Wi-Fi")
        if let address = LocalServer.wifiAddress(),
           let leaf = Certificate.leaf(for: address, in: folder, trace: &trace),
           let ca = Certificate.caCertificate(in: folder, trace: &trace) {
            return IdentityResolution(
                identity: ServerIdentity(identity: leaf.identity, hostname: address,
                                         caProfile: Certificate.caProfile(caDER: ca.certificate, host: address),
                                         kind: "local-ip", detail: "תעודה מקומית: \(address)"),
                note: "תעודה מקומית: \(address)",
                trace: trace.text)
        }
        if LocalServer.wifiAddress() == nil {
            trace.add("אין כתובת Wi-Fi (ל-en0 אין IPv4)")
        }
        return IdentityResolution(identity: nil,
                                  note: "אין תעודה מקומית - התקנה מהדף כבויה. הפירוט למטה.",
                                  trace: trace.text)
    }

    /// The name the phone answers to on the local network, as mDNS publishes
    /// it: `iPhone.local`, `uuuu.local`, whatever the device is called.
    static func localHostName() -> String {
        let name = ProcessInfo.processInfo.hostName
        return name.contains(".") ? name : name + ".local"
    }
}
