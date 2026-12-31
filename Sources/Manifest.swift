import Foundation

/// The itms-services manifest for one IPA: the app's own identifier and
/// version, read out of the IPA itself so the manifest always matches the
/// file it points at.
enum Manifest {
    static func make(ipa: URL, base: String) throws -> Data {
        let data = try Data(contentsOf: ipa, options: .mappedIfSafe)
        let info = appInfo(in: data)
        let identifier = info?["CFBundleIdentifier"] as? String ?? "com.example.unknown"
        let version = info?["CFBundleShortVersionString"] as? String ?? "1.0"
        let title = (info?["CFBundleDisplayName"] as? String) ?? (info?["CFBundleName"] as? String) ?? ipa.deletingPathExtension().lastPathComponent
        let encoded = ipa.lastPathComponent.addingPercentEncoding(withAllowedCharacters: .urlPathAllowed) ?? ipa.lastPathComponent
        let package = base.hasSuffix("/") ? base + "files/" + encoded : base + "/files/" + encoded
        let plist = """
        <?xml version="1.0" encoding="UTF-8"?>
        <!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
        <plist version="1.0">
        <dict>
        \t<key>items</key>
        \t<array>
        \t\t<dict>
        \t\t\t<key>assets</key>
        \t\t\t<array>
        \t\t\t\t<dict>
        \t\t\t\t\t<key>kind</key><string>software-package</string>
        \t\t\t\t\t<key>url</key><string>\(escape(package))</string>
        \t\t\t\t</dict>
        \t\t\t</array>
        \t\t\t<key>metadata</key>
        \t\t\t<dict>
        \t\t\t\t<key>bundle-identifier</key><string>\(escape(identifier))</string>
        \t\t\t\t<key>bundle-version</key><string>\(escape(version))</string>
        \t\t\t\t<key>kind</key><string>software</string>
        \t\t\t\t<key>title</key><string>\(escape(title))</string>
        \t\t\t</dict>
        \t\t</dict>
        \t</array>
        </dict>
        </plist>
        """
        return Data(plist.utf8)
    }

    /// The Info.plist of the app inside the IPA (Payload/<name>.app/Info.plist).
    static func appInfo(in data: Data) -> [String: Any]? {
        for entry in ZipReader.entries(data) {
            guard entry.name.hasPrefix("Payload/"), entry.name.hasSuffix(".app/Info.plist") else { continue }
            let middle = entry.name.dropFirst("Payload/".count).dropLast(".app/Info.plist".count)
            if middle.contains("/") { continue }
            guard let bytes = ZipReader.extract(entry, from: data) else { continue }
            if let plist = try? PropertyListSerialization.propertyList(from: bytes, options: [], format: nil) as? [String: Any] {
                return plist
            }
        }
        return nil
    }

    private static func escape(_ text: String) -> String {
        text.replacingOccurrences(of: "&", with: "&amp;")
            .replacingOccurrences(of: "<", with: "&lt;")
            .replacingOccurrences(of: ">", with: "&gt;")
    }
}
