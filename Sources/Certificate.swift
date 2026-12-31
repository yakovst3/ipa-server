import Foundation
import Security

/// A minimal DER writer: just the pieces an X.509 certificate needs.
enum DER {
    static func length(_ count: Int) -> Data {
        if count < 0x80 { return Data([UInt8(count)]) }
        var bytes: [UInt8] = []
        var value = count
        while value > 0 { bytes.insert(UInt8(value & 0xff), at: 0); value >>= 8 }
        return Data([0x80 | UInt8(bytes.count)] + bytes)
    }

    static func tlv(_ tag: UInt8, _ content: Data) -> Data {
        var out = Data([tag])
        out.append(length(content.count))
        out.append(content)
        return out
    }

    static func sequence(_ parts: [Data]) -> Data { tlv(0x30, parts.reduce(Data(), +)) }
    static func set(_ parts: [Data]) -> Data { tlv(0x31, parts.reduce(Data(), +)) }
    static func boolean(_ value: Bool) -> Data { tlv(0x01, Data([value ? 0xff : 0x00])) }
    static func octets(_ data: Data) -> Data { tlv(0x04, data) }
    static func bitString(_ data: Data) -> Data { tlv(0x03, Data([0x00]) + data) }
    static func utf8(_ text: String) -> Data { tlv(0x0c, Data(text.utf8)) }
    static func printable(_ text: String) -> Data { tlv(0x13, Data(text.utf8)) }
    static func explicit(_ tag: UInt8, _ content: Data) -> Data { tlv(0xa0 | tag, content) }

    static func integer(_ value: Int) -> Data {
        var bytes: [UInt8] = []
        var v = value
        if v == 0 { bytes = [0] }
        while v > 0 { bytes.insert(UInt8(v & 0xff), at: 0); v >>= 8 }
        return integer(Data(bytes))
    }

    static func integer(_ bytes: Data) -> Data {
        var value = bytes
        while value.count > 1 && value[value.startIndex] == 0 { value = value.dropFirst() }
        if let first = value.first, first & 0x80 != 0 { value = Data([0]) + value }
        return tlv(0x02, value)
    }

    static func oid(_ dotted: String) -> Data {
        let parts = dotted.split(separator: ".").compactMap { Int($0) }
        guard parts.count >= 2 else { return tlv(0x06, Data()) }
        var body: [UInt8] = [UInt8(parts[0] * 40 + parts[1])]
        for part in parts.dropFirst(2) {
            var value = part
            var stack: [UInt8] = [UInt8(value & 0x7f)]
            value >>= 7
            while value > 0 {
                stack.insert(UInt8((value & 0x7f) | 0x80), at: 0)
                value >>= 7
            }
            body.append(contentsOf: stack)
        }
        return tlv(0x06, Data(body))
    }

    static func utcTime(_ date: Date) -> Data {
        let formatter = DateFormatter()
        formatter.locale = Locale(identifier: "en_US_POSIX")
        formatter.timeZone = TimeZone(identifier: "UTC")
        formatter.dateFormat = "yyMMddHHmmss'Z'"
        return tlv(0x17, Data(formatter.string(from: date).utf8))
    }
}

/// Self-signed identities for a name that no CA will ever issue for: the
/// phone's own `<name>.local`, or its LAN address. A local CA is created once
/// and kept; a leaf is made for the current name and cached beside it.
enum Certificate {
    static let caTag = "net.kfilter.ipa-server.ca".data(using: .utf8)!
    static let leafTag = "net.kfilter.ipa-server.leaf".data(using: .utf8)!

    /// A local CA certificate (DER), created once and reused.
    static func caCertificate(in folder: URL) -> (certificate: Data, identity: SecIdentity)? {
        let file = folder.appendingPathComponent("ca.cer")
        if let data = try? Data(contentsOf: file),
           let certificate = SecCertificateCreateWithData(nil, data as CFData),
           let identity = identity(for: certificate, tag: caTag) {
            return (data, identity)
        }
        guard let key = key(tag: caTag, create: true) else { return nil }
        let name = "IPA Server Local CA"
        guard let der = make(subject: name, issuer: name, subjectKey: key, issuerKey: key,
                             isCA: true, dns: [], ips: [], days: 3650, serial: 1) else { return nil }
        guard let certificate = SecCertificateCreateWithData(nil, der as CFData) else { return nil }
        _ = store(certificate: certificate, label: name)
        guard let identity = identity(for: certificate, tag: caTag) else { return nil }
        try? der.write(to: file, options: .atomic)
        return (der, identity)
    }

    /// A leaf for one name or address, signed by the local CA.
    static func leaf(for host: String, in folder: URL) -> (identity: SecIdentity, certificate: Data)? {
        guard let ca = caCertificate(in: folder) else { return nil }
        let safe = host.replacingOccurrences(of: ".", with: "_").replacingOccurrences(of: ":", with: "_")
        let file = folder.appendingPathComponent("leaf-\(safe).cer")
        if let data = try? Data(contentsOf: file),
           let certificate = SecCertificateCreateWithData(nil, data as CFData),
           let identity = identity(for: certificate, tag: leafTag) {
            return (identity, data)
        }
        guard let key = key(tag: leafTag, create: true) else { return nil }
        let isIP = host.first(where: { $0.isNumber || $0 == "." }) != nil && !host.contains(".local")
        guard let der = make(subject: host, issuer: "IPA Server Local CA",
                             subjectKey: key, issuerKey: nil, issuerCertificate: ca.certificate,
                             isCA: false,
                             dns: isIP ? [] : [host],
                             ips: isIP ? [host] : [],
                             days: 397, serial: Int(Date().timeIntervalSince1970)) else { return nil }
        guard let certificate = SecCertificateCreateWithData(nil, der as CFData) else { return nil }
        _ = store(certificate: certificate, label: host)
        guard let identity = identity(for: certificate, tag: leafTag) else { return nil }
        try? der.write(to: file, options: .atomic)
        return (identity, der)
    }

    /// The CA as a configuration profile, for a target to install in one tap.
    static func caProfile(caDER: Data, host: String) -> Data {
        let base64 = caDER.base64EncodedString(options: [.lineLength64Characters, .endLineWithCarriageReturn])
        let uuid = UUID().uuidString
        let profile = """
        <?xml version="1.0" encoding="UTF-8"?>
        <!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
        <plist version="1.0">
        <dict>
        \t<key>PayloadContent</key>
        \t<array>
        \t\t<dict>
        \t\t\t<key>PayloadCertificateFileName</key><string>ca.cer</string>
        \t\t\t<key>PayloadContent</key><data>\(base64)</data>
        \t\t\t<key>PayloadDescription</key><string>CA מקומי של שרת IPA</string>
        \t\t\t<key>PayloadDisplayName</key><string>IPA Server Local CA</string>
        \t\t\t<key>PayloadIdentifier</key><string>net.kfilter.ipa-server.ca</string>
        \t\t\t<key>PayloadType</key><string>com.apple.security.root</string>
        \t\t\t<key>PayloadUUID</key><string>\(uuid)</string>
        \t\t\t<key>PayloadVersion</key><integer>1</integer>
        \t\t</dict>
        \t</array>
        \t<key>PayloadDescription</key><string>מאפשר למכשיר הזה להתקין קבצים משרת IPA ב-\\(host)</string>
        \t<key>PayloadDisplayName</key><string>אמון בשרת IPA</string>
        \t<key>PayloadIdentifier</key><string>net.kfilter.ipa-server</string>
        \t<key>PayloadOrganization</key><string>IPA Server</string>
        \t<key>PayloadRemovalDisallowed</key><false/>
        \t<key>PayloadType</key><string>Configuration</string>
        \t<key>PayloadUUID</key><string>\(UUID().uuidString)</string>
        \t<key>PayloadVersion</key><integer>1</integer>
        </dict>
        </plist>
        """
        return Data(profile.utf8)
    }

    // MARK: - the certificate itself

    static func make(subject: String, issuer: String, subjectKey: SecKey, issuerKey: SecKey?,
                     issuerCertificate: Data? = nil, isCA: Bool, dns: [String], ips: [String],
                     days: Int, serial: Int) -> Data? {
        guard let publicKeyData = SecKeyCopyExternalRepresentation(subjectKey, nil) else { return nil }
        let publicKey = publicKeyData as Data
        let algorithm = DER.sequence([DER.oid("1.2.840.10045.4.3.2")])
        let spki = DER.sequence([
            DER.sequence([DER.oid("1.2.840.10045.2.1"), DER.oid("1.2.840.10045.3.1.7")]),
            DER.bitString(publicKey),
        ])
        let name = DER.sequence([DER.set([DER.sequence([DER.oid("2.5.4.3"), DER.utf8(subject)])])])
        let issuerName = DER.sequence([DER.set([DER.sequence([DER.oid("2.5.4.3"), DER.utf8(issuer)])])])
        let now = Date()
        let validity = DER.sequence([DER.utcTime(now.addingTimeInterval(-3600)),
                                     DER.utcTime(now.addingTimeInterval(Double(days) * 86400))])

        var extensions: [Data] = []
        extensions.append(DER.sequence([
            DER.oid("2.5.29.19"),
            DER.boolean(true),
            DER.octets(DER.sequence(isCA ? [DER.boolean(true)] : [])),
        ]))
        let usage: UInt8 = isCA ? 0x06 : 0x80
        extensions.append(DER.sequence([
            DER.oid("2.5.29.15"),
            DER.boolean(true),
            DER.octets(DER.bitString(Data([usage]))),
        ]))
        if !isCA {
            extensions.append(DER.sequence([
                DER.oid("2.5.29.37"),
                DER.octets(DER.sequence([DER.oid("1.3.6.1.5.5.7.3.1")])),
            ]))
        }
        if !dns.isEmpty || !ips.isEmpty {
            var names: [Data] = []
            for name in dns { names.append(DER.tlv(0x82, Data(name.utf8))) }
            for address in ips {
                let parts = address.split(separator: ".").compactMap { UInt8($0) }
                if parts.count == 4 { names.append(DER.tlv(0x87, Data(parts))) }
            }
            extensions.append(DER.sequence([DER.oid("2.5.29.17"), DER.octets(DER.sequence(names))]))
        }
        let extensionBlock = DER.explicit(3, DER.sequence(extensions))

        let tbs = DER.sequence([
            DER.explicit(0, DER.integer(2)),
            DER.integer(serial),
            algorithm,
            issuerName,
            validity,
            name,
            spki,
            extensionBlock,
        ])

        let signingKey: SecKey = issuerKey ?? subjectKey
        guard let signatureData = SecKeyCreateSignature(signingKey, .ecdsaSignatureMessageX962SHA256,
                                                        tbs as CFData, nil) else { return nil }
        let signature = signatureData as Data
        return DER.sequence([tbs, algorithm, DER.bitString(signature)])
    }

    // MARK: - keys and identities

    static func key(tag: Data, create: Bool) -> SecKey? {
        let query: [String: Any] = [
            kSecClass as String: kSecClassKey,
            kSecAttrApplicationTag as String: tag,
            kSecAttrKeyType as String: kSecAttrKeyTypeECSECPrimeRandom,
            kSecReturnRef as String: true,
        ]
        var item: CFTypeRef?
        if SecItemCopyMatching(query as CFDictionary, &item) == errSecSuccess, let key = item {
            return (key as! SecKey)
        }
        guard create else { return nil }
        let attributes: [String: Any] = [
            kSecAttrKeyType as String: kSecAttrKeyTypeECSECPrimeRandom,
            kSecAttrKeySizeInBits as String: 256,
            kSecPrivateKeyAttrs as String: [
                kSecAttrIsPermanent as String: true,
                kSecAttrApplicationTag as String: tag,
            ],
        ]
        var error: Unmanaged<CFError>?
        return SecKeyCreateRandomKey(attributes as CFDictionary, &error)
    }

    static func store(certificate: SecCertificate, label: String) -> Bool {
        let add: [String: Any] = [
            kSecClass as String: kSecClassCertificate,
            kSecValueRef as String: certificate,
            kSecAttrLabel as String: label,
        ]
        let status = SecItemAdd(add as CFDictionary, nil)
        return status == errSecSuccess || status == errSecDuplicateItem
    }

    static func identity(for certificate: SecCertificate, tag: Data) -> SecIdentity? {
        var identity: SecIdentity?
        if SecIdentityCreateWithCertificate(nil as CFTypeRef?, certificate, &identity) == errSecSuccess,
           let identity = identity {
            return identity
        }
        // Fall back to the keychain's own pairing of certificate and key.
        let query: [String: Any] = [
            kSecClass as String: kSecClassIdentity,
            kSecReturnRef as String: true,
            kSecMatchLimit as String: kSecMatchLimitAll,
        ]
        var item: CFTypeRef?
        guard SecItemCopyMatching(query as CFDictionary, &item) == errSecSuccess,
              let list = item as? [SecIdentity] else { return nil }
        return list.first
    }
}
