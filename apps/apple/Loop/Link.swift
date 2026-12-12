import Foundation

enum LinkError: Error { case invalid, unavailable, expired, questionNotSent }

enum RestrictedRole: String {
    case display, review, companion, questions

    static func from(_ snapshot: Payload, displayOnly: Bool) -> RestrictedRole? {
        guard let mode = snapshot["mode"] as? String, let role = Self(rawValue: mode) else { return nil }
        if role == .display { return role }
        guard !displayOnly, let peer = snapshot["peer"] as? String, peer.utf8.count == 64,
              peer.utf8.allSatisfy({ (48...57).contains($0) || (97...102).contains($0) })
        else { return nil }
        if role != .questions && (snapshot["target"] as? String ?? "").isEmpty { return nil }
        return role
    }

    // The console adds this label before passing the question to the inbox.
    var inputLimit: Int {
        self == .questions ? 4096 - "[Guest using a private link]\n".utf8.count : 4096
    }

    enum Action { case submit, check, cancel }

    func request(_ action: Action, id: String, text: String = "", offer: String? = nil) -> (String, Payload)? {
        guard self == .questions || self == .companion, !id.isEmpty else { return nil }
        switch action {
        case .check: return (self == .questions ? "person-status" : "status", ["id": id])
        case .cancel: return (self == .questions ? "cancel-person" : "cancel", ["id": id])
        case .submit:
            guard text.utf8.count <= inputLimit else { return nil }
            if self == .questions {
                guard !text.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty,
                      !text.unicodeScalars.contains(where: {
                          $0.properties.generalCategory == .control && ![9, 10, 13].contains($0.value)
                      }) else { return nil }
                return ("ask-person", ["id": id, "text": text])
            }
            guard let offer, !offer.isEmpty else { return nil }
            return ("ask", ["id": id, "input": text, "offer": offer])
        }
    }
}

final class NoRedirects: NSObject, URLSessionTaskDelegate {
    func urlSession(_ session: URLSession, task: URLSessionTask,
                    willPerformHTTPRedirection response: HTTPURLResponse,
                    newRequest request: URLRequest,
                    completionHandler: @escaping (URLRequest?) -> Void) {
        completionHandler(nil)
    }
}

typealias Payload = [String: Any]

final class Link {
    private let url: URL
    private let credential: String
    let origin: String
    private let client: URLSession

    init(_ text: String) throws {
        guard let link = URLComponents(string: text), link.scheme == "https",
              link.path == "/", link.user == nil, link.password == nil, link.query == nil,
              let host = link.host, let port = link.port, (1...65535).contains(port),
              let secret = link.fragment,
              secret.range(of: #"^[A-Za-z0-9_-]{43}$"#, options: .regularExpression) != nil
        else { throw LinkError.invalid }
        let octets = host.split(separator: ".").compactMap { UInt8($0) }
        guard octets.count == 4, octets.map(String.init).joined(separator: ".") == host,
              octets[0] == 10 || (octets[0] == 172 && (16...31).contains(octets[1])) ||
              (octets[0] == 192 && octets[1] == 168) else { throw LinkError.invalid }
        let base = "https://\(host):\(port)"
        guard let api = URL(string: base + "/api"), text == base + "/#" + secret else { throw LinkError.invalid }
        origin = base
        url = api
        credential = secret
        let config = URLSessionConfiguration.ephemeral
        config.urlCache = nil
        config.httpCookieStorage = nil
        config.urlCredentialStorage = nil
        config.timeoutIntervalForResource = 75
        client = URLSession(configuration: config, delegate: NoRedirects(), delegateQueue: nil)
    }

    func close() { client.invalidateAndCancel() }
    deinit { close() }

    static func deadline(_ response: HTTPURLResponse) throws -> ContinuousClock.Instant? {
        if [401, 403, 410].contains(response.statusCode) { throw LinkError.expired }
        guard let ttl = response.value(forHTTPHeaderField: "X-Loop-Remaining-Ms") else { return nil }
        guard let ms = Int(ttl), (1...7_200_000).contains(ms) else { throw LinkError.expired }
        return ContinuousClock.now.advanced(by: .milliseconds(ms))
    }

    func call(_ op: String, _ fields: Payload = [:]) async throws -> (Payload, ContinuousClock.Instant?) {
        var body = fields
        body["op"] = op
        var req = URLRequest(url: url)
        req.httpMethod = "POST"
        req.setValue("Bearer " + credential, forHTTPHeaderField: "Authorization")
        req.setValue(origin, forHTTPHeaderField: "Origin")
        req.setValue("application/json", forHTTPHeaderField: "Content-Type")
        req.httpBody = try JSONSerialization.data(withJSONObject: body)
        let (stream, response) = try await client.bytes(for: req)
        guard let http = response as? HTTPURLResponse else { throw LinkError.unavailable }
        let deadline = try Self.deadline(http)
        guard http.statusCode == 200 || http.statusCode == 400 else { throw LinkError.unavailable }
        var data = Data()
        for try await byte in stream {
            guard data.count < 1048576 else { throw LinkError.unavailable }
            data.append(byte)
        }
        guard let reply = try JSONSerialization.jsonObject(with: data) as? Payload else { throw LinkError.unavailable }
        if http.statusCode == 400 {
            if op == "ask-person", reply["code"] as? String == "question_not_sent" {
                throw LinkError.questionNotSent
            }
            throw LinkError.unavailable
        }
        return (reply, deadline)
    }
}
