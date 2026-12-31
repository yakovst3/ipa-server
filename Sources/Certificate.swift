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

/// What one attempt did, step by step, so the app can say why there is no
/// certificate instead of only that there is none.
struct CertTrace {
    private(set) var steps: [String] = []
    mutating func add(_ step: String) { steps.append(step) }
    var text: String { steps.joined(separator: "\n") }
}

/// Self-signed identities for a name that no CA will ever issue for: the
/// phone's own `<name>.local`, or its LAN address. A local CA is created once
/// and kept; a leaf is made for the current name and cached beside it.
enum Certificate {
    static let caTag = "local.ipaserver.ca".data(using: .utf8)!
    static let leafTag = "local.ipaserver.leaf".data(using: .utf8)!

    /// A local CA certificate (DER), created once and reused.
    static func caCertificate(in folder: URL, trace: inout CertTrace) -> (certificate: Data, identity: SecIdentity?)? {
        let file = folder.appendingPathComponent("ca.cer")
        if let data = try? Data(contentsOf: file) {
            trace.add("ca.cer בדיסק (\(data.count) בייט)")
            if let certificate = SecCertificateCreateWithData(nil, data as CFData) {
                // Only the CA's certificate is ever used: for the profile and
                // for signing leaves. Its own identity is not required.
                let identity = identity(for: certificate, tag: caTag, trace: &trace)
                return (data, identity)
            }
            trace.add("ca.cer שמור אינו שמיש - בונה מחדש")
        } else {
            trace.add("אין ca.cer בדיסק")
        }
        guard let key = key(tag: caTag, create: true, trace: &trace) else { return nil }
        let name = "IPA Server Local CA"
        guard let der = make(subject: name, issuer: name, subjectKey: key, issuerKey: key,
                             isCA: true, dns: [], ips: [], days: 3650, serial: 1) else {
            trace.add("בניית DER ל-CA נכשלה")
            return nil
        }
        trace.add("DER ל-CA נבנה (\(der.count) בייט)")
        guard let certificate = SecCertificateCreateWithData(nil, der as CFData) else {
            trace.add("iOS דחה את ה-DER של ה-CA")
            return nil
        }
        _ = store(certificate: certificate, label: name, trace: &trace)
        let identity = identity(for: certificate, tag: caTag, trace: &trace)
        try? der.write(to: file, options: .atomic)
        trace.add("ה-CA מוכן")
        return (der, identity)
    }

    /// An identity supplied from outside, in Documents/.ipa-server:
    /// `identity.p12` (leaf certificate + its private key, password `ipa`) and
    /// `ca.cer` (the CA certificate, DER, for the profile the page hands out).
    /// Loaded with SecPKCS12Import, so nothing here depends on the keychain
    /// generating or pairing anything.
    static func fileIdentity(in folder: URL, trace: inout CertTrace) -> (identity: SecIdentity, ca: Data?)? {
        let p12 = folder.appendingPathComponent("identity.p12")
        guard let data = try? Data(contentsOf: p12) else { return nil }
        trace.add("נמצא identity.p12 (\(data.count) בייט)")
        var items: CFArray?
        let options = [kSecImportExportPassphrase as String: "ipa"] as CFDictionary
        let status = SecPKCS12Import(data as CFData, options, &items)
        guard status == errSecSuccess,
              let list = items as? [[String: Any]],
              let first = list.first,
              let identity = first[kSecImportItemIdentity as String] else {
            trace.add("טעינת identity.p12 נכשלה (סטטוס \(status))")
            return nil
        }
        let ca = try? Data(contentsOf: folder.appendingPathComponent("ca.cer"))
        if ca == nil {
            trace.add("ca.cer חסר - הדף לא יציע את הפרופיל")
        }
        trace.add("זהות נטענה מהקבצים")
        return (identity as! SecIdentity, ca)
    }

    /// A leaf for one name or address, signed by the local CA.
    static func leaf(for host: String, in folder: URL, trace: inout CertTrace) -> (identity: SecIdentity, certificate: Data)? {
        guard let ca = caCertificate(in: folder, trace: &trace) else { return nil }
        let safe = host.replacingOccurrences(of: ".", with: "_").replacingOccurrences(of: ":", with: "_")
        let file = folder.appendingPathComponent("leaf-\(safe).cer")
        if let data = try? Data(contentsOf: file),
           let certificate = SecCertificateCreateWithData(nil, data as CFData),
           let identity = identity(for: certificate, tag: leafTag, trace: &trace) {
            trace.add("עלה שמור בדיסק ל-\(host)")
            return (identity, data)
        }
        guard let key = key(tag: leafTag, create: true, trace: &trace) else { return nil }
        let isIP = host.first(where: { $0.isNumber || $0 == "." }) != nil && !host.contains(".local")
        guard let der = make(subject: host, issuer: "IPA Server Local CA",
                             subjectKey: key, issuerKey: nil, issuerCertificate: ca.certificate,
                             isCA: false,
                             dns: isIP ? [] : [host],
                             ips: isIP ? [host] : [],
                             days: 397, serial: Int(Date().timeIntervalSince1970)) else {
            trace.add("בניית DER לעלה נכשלה (\(host))")
            return nil
        }
        trace.add("DER לעלה נבנה ל-\(host) (\(der.count) בייט)")
        guard let certificate = SecCertificateCreateWithData(nil, der as CFData) else {
            trace.add("iOS דחה את ה-DER של העלה")
            return nil
        }
        _ = store(certificate: certificate, label: host, trace: &trace)
        guard let identity = identity(for: certificate, tag: leafTag, trace: &trace) else { return nil }
        try? der.write(to: file, options: .atomic)
        trace.add("העלה מוכן ל-\(host)")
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
        \t\t\t<key>PayloadIdentifier</key><string>local.ipaserver.ca</string>
        \t\t\t<key>PayloadType</key><string>com.apple.security.root</string>
        \t\t\t<key>PayloadUUID</key><string>\(uuid)</string>
        \t\t\t<key>PayloadVersion</key><integer>1</integer>
        \t\t</dict>
        \t</array>
        \t<key>PayloadDescription</key><string>מאפשר למכשיר הזה להתקין קבצים משרת IPA ב-\\(host)</string>
        \t<key>PayloadDisplayName</key><string>אמון בשרת IPA</string>
        \t<key>PayloadIdentifier</key><string>local.ipaserver</string>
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

    static func key(tag: Data, create: Bool, trace: inout CertTrace) -> SecKey? {
        let query: [String: Any] = [
            kSecClass as String: kSecClassKey,
            kSecAttrApplicationTag as String: tag,
            kSecAttrKeyType as String: kSecAttrKeyTypeECSECPrimeRandom,
            kSecReturnRef as String: true,
        ]
        var item: CFTypeRef?
        let found = SecItemCopyMatching(query as CFDictionary, &item)
        if found == errSecSuccess, let key = item {
            trace.add("מפתח \(tagString(tag)) נמצא")
            return (key as! SecKey)
        }
        guard create else {
            trace.add("מפתח \(tagString(tag)) חסר (סטטוס \(found))")
            return nil
        }
        let attributes: [String: Any] = [
            kSecAttrKeyType as String: kSecAttrKeyTypeECSECPrimeRandom,
            kSecAttrKeySizeInBits as String: 256,
            kSecPrivateKeyAttrs as String: [
                kSecAttrIsPermanent as String: true,
                kSecAttrApplicationTag as String: tag,
                kSecAttrAccessible as String: kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly,
            ],
        ]
        var error: Unmanaged<CFError>?
        let created = SecKeyCreateRandomKey(attributes as CFDictionary, &error)
        if let created = created {
            trace.add("מפתח \(tagString(tag)) נוצר")
            return created
        }
        let reason = error?.takeRetainedValue().localizedDescription ?? "no CFError"
        trace.add("יצירת מפתח \(tagString(tag)) נכשלה: \(reason)")
        return nil
    }

    static func tagString(_ tag: Data) -> String {
        String(decoding: tag, as: UTF8.self)
    }

    static func store(certificate: SecCertificate, label: String, trace: inout CertTrace) -> Bool {
        let add: [String: Any] = [
            kSecClass as String: kSecClassCertificate,
            kSecValueRef as String: certificate,
            kSecAttrLabel as String: label,
        ]
        let status = SecItemAdd(add as CFDictionary, nil)
        if status == errSecSuccess || status == errSecDuplicateItem {
            trace.add("תעודה \(label) נשמרה (סטטוס \(status))")
            return true
        }
        trace.add("שמירת תעודה \(label) נכשלה, סטטוס \(status)")
        return false
    }

    /// The keychain's pairing of that exact certificate with its private key.
    /// iOS pairs by public key, and the pairing can lag a moment behind the
    /// add, so this waits briefly and then compares certificate bytes.
    static func identity(for certificate: SecCertificate, tag: Data, trace: inout CertTrace) -> SecIdentity? {
        let wanted = SecCertificateCopyData(certificate) as Data
        let query: [String: Any] = [
            kSecClass as String: kSecClassIdentity,
            kSecReturnRef as String: true,
            kSecMatchLimit as String: kSecMatchLimitAll,
        ]
        var lastStatus: OSStatus = errSecItemNotFound
        for attempt in 0..<12 {
            var item: CFTypeRef?
            lastStatus = SecItemCopyMatching(query as CFDictionary, &item)
            if lastStatus == errSecSuccess, let list = item as? [SecIdentity] {
                for candidate in list {
                    var paired: SecCertificate?
                    guard SecIdentityCopyCertificate(candidate, &paired) == errSecSuccess,
                          let paired = paired else { continue }
                    if (SecCertificateCopyData(paired) as Data) == wanted {
                        trace.add("זהות ל-\(tagString(tag)) נוצרה בניסיון \(attempt + 1)")
                        return candidate
                    }
                }
                trace.add("שאילתת זהויות עבדה: \(list.count) זהויות, אף אחת לא מתאימה ל-\(tagString(tag))")
                return nil
            }
            if lastStatus != errSecItemNotFound {
                trace.add("שאילתת זהויות החזירה סטטוס \(lastStatus)")
                return nil
            }
            Thread.sleep(forTimeInterval: 0.1)
        }
        trace.add("זהות ל-\(tagString(tag)) לא הופיעה (סטטוס \(lastStatus))")
        return nil
    }
}
