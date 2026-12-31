import Foundation
import Network
import Security

/// A very small HTTP/1.1 server: one request per connection, `Connection: close`.
/// It serves the page, the files in Documents, the install manifests and takes
/// uploads. Nothing else.
final class LocalServer {
    private let documents: URL
    private let signing: ServerIdentity?
    private var listener: NWListener?
    /// In secure mode a second, plain listener serves only the CA profile, so
    /// the first visit from a device that does not trust the certificate yet
    /// works without a certificate warning.
    private var plainListener: NWListener?
    private let queue = DispatchQueue(label: "ipa-server.listener")
    private(set) var port: UInt16 = 8080
    private(set) var address: String = ""
    private(set) var caAddress: String = ""
    private(set) var secure = false
    /// Called on the listener queue when the OS refuses the port or the TLS
    /// handshake setup, so the screen can say what happened.
    var onFailure: ((String) -> Void)?

    init(documents: URL, signing: ServerIdentity? = nil) throws {
        self.documents = documents
        self.signing = signing
    }

    func start() throws {
        let secure = signing != nil
        let port = NWEndpoint.Port(rawValue: secure ? 8443 : 8080)!
        let parameters: NWParameters
        if secure, let signing = signing {
            let tls = NWProtocolTLS.Options()
            if let secIdentity = sec_identity_create(signing.identity) {
                sec_protocol_options_set_local_identity(tls.securityProtocolOptions, secIdentity)
            }
            parameters = NWParameters(tls: tls, tcp: NWProtocolTCP.Options())
        } else {
            parameters = NWParameters(tls: nil, tcp: NWProtocolTCP.Options())
        }
        let listener = try NWListener(using: parameters, on: port)
        listener.newConnectionHandler = { [weak self] connection in
            self?.accept(connection, plain: false)
        }
        listener.stateUpdateHandler = { [weak self] state in
            if case .failed(let error) = state {
                NSLog("listener failed: %@", "\(error)")
                self?.onFailure?("האזנה על פורט \(port.rawValue) נכשלה: \(error)")
            }
        }
        listener.start(queue: queue)
        self.listener = listener
        self.secure = secure
        self.port = port.rawValue
        if secure, let signing = signing {
            self.address = "https://\(signing.hostname):\(port.rawValue)/"
            self.startPlainCompanion()
        } else {
            let ip = Self.wifiAddress() ?? "127.0.0.1"
            self.address = "http://\(ip):\(port.rawValue)/"
        }
    }

    /// Plain HTTP on 8080, with exactly one job: hand over the CA profile.
    private func startPlainCompanion() {
        let plainPort = NWEndpoint.Port(rawValue: 8080)!
        guard let listener = try? NWListener(using: .tcp, on: plainPort) else { return }
        listener.newConnectionHandler = { [weak self] connection in
            self?.accept(connection, plain: true)
        }
        listener.stateUpdateHandler = { [weak self] state in
            if case .failed(let error) = state {
                NSLog("plain listener failed: %@", "\(error)")
                self?.onFailure?("האזנה על פורט 8080 נכשלה: \(error)")
            }
        }
        listener.start(queue: queue)
        plainListener = listener
        let ip = Self.wifiAddress() ?? "127.0.0.1"
        caAddress = "http://\(ip):8080/"
    }

    func stop() {
        listener?.cancel()
        listener = nil
        plainListener?.cancel()
        plainListener = nil
        caAddress = ""
    }

    // MARK: - connections

    private func accept(_ connection: NWConnection, plain: Bool) {
        connection.start(queue: queue)
        receive(connection, buffer: Data(), plain: plain)
    }

    private func receive(_ connection: NWConnection, buffer: Data, plain: Bool) {
        connection.receive(minimumIncompleteLength: 1, maximumLength: 1 << 20) { [weak self] chunk, _, isComplete, error in
            guard let self = self else { return }
            var buffer = buffer
            if let chunk = chunk { buffer.append(chunk) }
            if let error = error {
                NSLog("receive: %@", "\(error)")
                connection.cancel()
                return
            }
            if let request = HTTPRequest.parse(buffer) {
                if request.needsBody, buffer.count < request.totalLength {
                    self.receive(connection, buffer: buffer, plain: plain)
                    return
                }
                self.handle(request, on: connection, plain: plain)
                return
            }
            if isComplete {
                connection.cancel()
                return
            }
            self.receive(connection, buffer: buffer, plain: plain)
        }
    }

    private func handle(_ request: HTTPRequest, on connection: NWConnection, plain: Bool) {
        let response: HTTPResponse
        do {
            response = try route(request, plain: plain)
        } catch {
            response = HTTPResponse.text(500, "שגיאה: \(error.localizedDescription)")
        }
        connection.send(content: response.data, completion: .contentProcessed { _ in
            connection.cancel()
        })
    }

    // MARK: - routes

    private func route(_ request: HTTPRequest, plain: Bool) throws -> HTTPResponse {
        let path = request.path
        if plain {
            if request.method == "GET" && path == "/ca.mobileconfig" {
                guard let profile = signing?.caProfile else {
                    return HTTPResponse.text(404, "אין תעודה מקומית להתקין")
                }
                return HTTPResponse(status: 200, headers: [
                    "Content-Type": "application/x-apple-aspen-config",
                    "Content-Disposition": "attachment; filename=\"ipa-server-ca.mobileconfig\"",
                ], body: profile)
            }
            if request.method == "GET" && (path == "/" || path == "/index.html") {
                return HTTPResponse.html(Pages.caOnly(secureAddress: address, detail: signing?.detail ?? ""))
            }
            return HTTPResponse(status: 302, headers: ["Location": address], body: Data())
        }
        if request.method == "GET" && (path == "/" || path == "/index.html") {
            return HTTPResponse.html(Pages.index(files: ipaFiles(), address: address, installs: secure,
                                                 caAvailable: signing?.caProfile != nil, caAddress: caAddress,
                                                 detail: signing?.detail ?? ""))
        }
        if request.method == "POST" && path == "/upload" {
            guard let name = request.query["name"], !name.isEmpty else {
                return HTTPResponse.json(400, ["error": "no name"])
            }
            let safe = (name as NSString).lastPathComponent
            guard safe.lowercased().hasSuffix(".ipa") else {
                return HTTPResponse.json(400, ["error": "not an ipa"])
            }
            let target = documents.appendingPathComponent(safe)
            try request.body.write(to: target, options: .atomic)
            return HTTPResponse.json(200, ["saved": safe, "bytes": "\(request.body.count)"])
        }
        if request.method == "GET" && path == "/ca.mobileconfig" {
            guard let profile = signing?.caProfile else {
                return HTTPResponse.text(404, "אין תעודה מקומית להתקין")
            }
            return HTTPResponse(status: 200, headers: [
                "Content-Type": "application/x-apple-aspen-config",
                "Content-Disposition": "attachment; filename=\"ipa-server-ca.mobileconfig\"",
            ], body: profile)
        }
        if request.method == "GET" && path.hasPrefix("/files/") {
            let name = (String(path.dropFirst("/files/".count)).removingPercentEncoding ?? "")
            let safe = (name as NSString).lastPathComponent
            let file = documents.appendingPathComponent(safe)
            guard FileManager.default.fileExists(atPath: file.path) else {
                return HTTPResponse.text(404, "לא נמצא")
            }
            let data = try Data(contentsOf: file)
            return HTTPResponse(status: 200, headers: [
                "Content-Type": "application/octet-stream",
                "Content-Disposition": "attachment; filename=\"\(safe)\"",
            ], body: data)
        }
        if request.method == "GET" && path.hasPrefix("/install/") {
            let name = (String(path.dropFirst("/install/".count)).removingPercentEncoding ?? "")
            let safe = (name as NSString).lastPathComponent
            let file = documents.appendingPathComponent(safe)
            guard FileManager.default.fileExists(atPath: file.path) else {
                return HTTPResponse.text(404, "לא נמצא")
            }
            let manifest = try Manifest.make(ipa: file, base: address)
            return HTTPResponse(status: 200, headers: ["Content-Type": "text/xml; charset=utf-8"], body: manifest)
        }
        return HTTPResponse.text(404, "לא נמצא")
    }

    private func ipaFiles() -> [(name: String, size: Int64, modified: Date)] {
        let manager = FileManager.default
        let items = (try? manager.contentsOfDirectory(at: documents, includingPropertiesForKeys: [.fileSizeKey, .contentModificationDateKey])) ?? []
        return items.filter { $0.pathExtension.lowercased() == "ipa" }
            .compactMap { url in
                let values = try? url.resourceValues(forKeys: [.fileSizeKey, .contentModificationDateKey])
                return (url.lastPathComponent, Int64(values?.fileSize ?? 0), values?.contentModificationDate ?? Date())
            }
            .sorted { $0.0.localizedStandardCompare($1.0) == .orderedAscending }
    }

    // MARK: - the Wi-Fi address

    static func wifiAddress() -> String? {
        var address: String?
        var pointer: UnsafeMutablePointer<ifaddrs>?
        guard getifaddrs(&pointer) == 0, let first = pointer else { return nil }
        defer { freeifaddrs(pointer) }
        var cursor = first
        while true {
            let interface = cursor.pointee
            if interface.ifa_addr.pointee.sa_family == UInt8(AF_INET) {
                let name = String(cString: interface.ifa_name)
                if name == "en0" {
                    var host = [CChar](repeating: 0, count: Int(NI_MAXHOST))
                    if getnameinfo(interface.ifa_addr, socklen_t(interface.ifa_addr.pointee.sa_len),
                                   &host, socklen_t(host.count), nil, 0, NI_NUMERICHOST) == 0 {
                        address = String(cString: host)
                    }
                }
            }
            guard let next = interface.ifa_next else { break }
            cursor = next
        }
        return address
    }
}

// MARK: - HTTP

struct HTTPRequest {
    let method: String
    let path: String
    let query: [String: String]
    let headers: [String: String]
    let body: Data
    let totalLength: Int
    let needsBody: Bool

    /// A request once its head is in `buffer`; nil while it is not yet.
    static func parse(_ buffer: Data) -> HTTPRequest? {
        guard let headRange = buffer.range(of: Data("\r\n\r\n".utf8)) else { return nil }
        let head = String(decoding: buffer[buffer.startIndex..<headRange.lowerBound], as: UTF8.self)
        var lines = head.components(separatedBy: "\r\n")
        guard let first = lines.first else { return nil }
        let parts = first.components(separatedBy: " ")
        guard parts.count >= 2 else { return nil }
        let method = parts[0]
        let target = parts[1]
        var path = target
        var query: [String: String] = [:]
        if let mark = target.firstIndex(of: "?") {
            path = String(target[target.startIndex..<mark])
            let rest = String(target[target.index(after: mark)...])
            for pair in rest.components(separatedBy: "&") where !pair.isEmpty {
                let bits = pair.components(separatedBy: "=")
                let key = bits[0].removingPercentEncoding ?? bits[0]
                let value = bits.count > 1 ? (bits[1].removingPercentEncoding ?? bits[1]) : ""
                query[key] = value
            }
        }
        var headers: [String: String] = [:]
        lines.removeFirst()
        for line in lines where !line.isEmpty {
            guard let colon = line.firstIndex(of: ":") else { continue }
            let key = String(line[line.startIndex..<colon]).lowercased()
            var value = String(line[line.index(after: colon)...])
            if value.hasPrefix(" ") { value.removeFirst() }
            headers[key] = value
        }
        let length = Int(headers["content-length"] ?? "0") ?? 0
        let start = headRange.upperBound
        let bodyStart = buffer.distance(from: buffer.startIndex, to: start)
        let total = bodyStart + length
        let body = buffer.count >= total ? buffer[start..<buffer.index(start, offsetBy: length)] : Data()
        return HTTPRequest(method: method, path: path, query: query, headers: headers,
                           body: Data(body), totalLength: total, needsBody: length > 0)
    }
}

struct HTTPResponse {
    let status: Int
    let headers: [String: String]
    let body: Data

    var data: Data {
        var head = "HTTP/1.1 \(status) \(HTTPResponse.reason(status))\r\n"
        var all = headers
        all["Content-Length"] = "\(body.count)"
        all["Connection"] = "close"
        all["Cache-Control"] = "no-store"
        for (key, value) in all { head += "\(key): \(value)\r\n" }
        head += "\r\n"
        var out = Data(head.utf8)
        out.append(body)
        return out
    }

    static func reason(_ status: Int) -> String {
        switch status {
        case 200: return "OK"
        case 302: return "Found"
        case 400: return "Bad Request"
        case 404: return "Not Found"
        case 500: return "Internal Server Error"
        default: return "OK"
        }
    }

    static func html(_ text: String) -> HTTPResponse {
        HTTPResponse(status: 200, headers: ["Content-Type": "text/html; charset=utf-8"], body: Data(text.utf8))
    }

    static func text(_ status: Int, _ text: String) -> HTTPResponse {
        HTTPResponse(status: status, headers: ["Content-Type": "text/plain; charset=utf-8"], body: Data(text.utf8))
    }

    static func json(_ status: Int, _ object: [String: String]) -> HTTPResponse {
        let data = (try? JSONSerialization.data(withJSONObject: object)) ?? Data()
        return HTTPResponse(status: status, headers: ["Content-Type": "application/json"], body: data)
    }
}
