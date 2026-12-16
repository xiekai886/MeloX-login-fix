import Foundation

@MainActor
final class NeteaseLoginSession {
    static let origin = URL(string: "https://music.163.com")!
    // The public web login endpoints are subject to stricter risk control. The
    // interface host with the official client's plaintext API headers is the
    // combination that NetEase currently accepts for QR sign-in.
    private static let apiOrigin = URL(string: "https://interface.music.163.com")!
    private static let clientUserAgent = "NeteaseMusic 9.0.90/5038 (iPhone; iOS 16.2; zh_CN)"
    private static let deviceIDDefaultsKey = "moye.MeloX.netease.login.deviceId"
    private let session: URLSession
    private let cookies: HTTPCookieStorage
    private let deviceID: String

    init(configuration: URLSessionConfiguration = .ephemeral) {
        configuration.httpCookieAcceptPolicy = .always
        configuration.urlCache = nil
        configuration.urlCredentialStorage = nil
        configuration.timeoutIntervalForRequest = 15
        cookies = configuration.httpCookieStorage!
        session = URLSession(configuration: configuration)
        if let saved = UserDefaults.standard.string(forKey: Self.deviceIDDefaultsKey),
           saved.count == 52, saved.allSatisfy({ $0.isHexDigit && (!$0.isLetter || $0.isUppercase) }) {
            deviceID = saved
        } else {
            let generated = Self.randomHex(length: 52)
            UserDefaults.standard.set(generated, forKey: Self.deviceIDDefaultsKey)
            deviceID = generated
        }
    }

    struct QR {
        let key: String
        let url: URL
    }

    enum Status {
        case waiting, scanned, expired, signedIn(String)
    }

    func makeQR() async throws -> QR {
        let reply = try await request("login/qrcode/unikey", form: ["type": "3"])
        guard reply.code == 200, let key = reply.unikey ?? reply.data?.unikey, !key.isEmpty else {
            throw reply.error
        }
        let url = Self.origin.appending(path: "login")
            .appending(queryItems: [.init(name: "codekey", value: key)])
        return QR(key: key, url: url)
    }

    func poll(_ qr: QR) async throws -> Status {
        let reply = try await request("login/qrcode/client/login", form: ["key": qr.key, "type": "3"])
        switch reply.code {
        case 800: return .expired
        case 801: return .waiting
        case 802: return .scanned
        case 803:
            let cookie = Self.cookieHeader(from: cookies.cookies ?? [])
            return .signedIn(try await verifiedCookie(cookie))
        default: throw reply.error
        }
    }

    /// Verify a candidate in this login transaction before replacing the current MeloX account.
    func verifiedCookie(_ candidate: String?) async throws -> String {
        guard let candidate else { throw LoginError.noSession }
        let response = try await request("w/nuser/account/get", headers: ["Cookie": candidate])
        guard response.code == 200, let id = response.account?.id, id > 0 else { throw LoginError.noSession }
        return candidate
    }

    static func cookieHeader(from cookies: [HTTPCookie]) -> String? {
        let now = Date.now
        let live = cookies.filter { cookie in
            !cookie.name.isEmpty && !cookie.name.hasPrefix("$") && !cookie.value.isEmpty
                && (cookie.expiresDate.map { $0 > now } ?? true)
        }
        // The successful response comes from interface.music.163.com. Depending
        // on the server rollout MUSIC_U can be host-only rather than scoped to
        // .music.163.com, so do not discard it by looking it up with the web
        // origin URL. These cookies came from this ephemeral NetEase jar only.
        guard live.contains(where: { $0.name == "MUSIC_U" }) else { return nil }
        var seen = Set<String>()
        return live.compactMap { cookie -> String? in
            guard seen.insert(cookie.name).inserted else { return nil }
            return "\(cookie.name)=\(cookie.value)"
        }.joined(separator: "; ")
    }

    private static func randomHex(length: Int) -> String {
        let characters = Array("0123456789ABCDEF")
        var generator = SystemRandomNumberGenerator()
        return String((0..<length).compactMap { _ in characters.randomElement(using: &generator) })
    }

    /// Plaintext API requests shaped like the official iPhone client. This is
    /// the request form that passes QR confirmation instead of being refused
    /// with risk-control code 8821 ("请切换其他登录方式或升级新版本再试").
    private func clientCookieHeader(for url: URL) -> String {
        let now = Date.now
        let jar = (cookies.cookies(for: url) ?? []).filter { cookie in
            !cookie.name.isEmpty && !cookie.name.hasPrefix("$") && !cookie.value.isEmpty
                && (cookie.expiresDate.map { $0 > now } ?? true)
        }
        let csrf = jar.first(where: { $0.name == "__csrf" })?.value ?? ""
        let milliseconds = Int64(now.timeIntervalSince1970 * 1_000)
        let seconds = Int64(now.timeIntervalSince1970)
        let requestID = "\(milliseconds)_\(String(format: "%04u", UInt16.random(in: 0..<10_000)))"
        var fields = [
            "osver=Microsoft-Windows-10-Professional-build-19045-64bit",
            "deviceId=\(deviceID)",
            "os=pc",
            "appver=3.1.17.204416",
            "versioncode=140",
            "mobilename=",
            "buildver=\(seconds)",
            "resolution=1920x1080",
            "__csrf=\(csrf)",
            "channel=netease",
            "requestId=\(requestID)",
        ]
        var seen = Set<String>()
        for cookie in jar {
            guard seen.insert(cookie.name).inserted else { continue }
            fields.append("\(cookie.name)=\(cookie.value)")
        }
        return fields.joined(separator: "; ")
    }

    private func request(_ route: String, form: [String: String] = [:],
                         headers: [String: String] = [:]) async throws -> Reply {
        let url = Self.apiOrigin.appending(path: "api/" + route)
        var request = URLRequest(url: url)
        request.httpMethod = form.isEmpty ? "GET" : "POST"
        request.setValue(Self.clientUserAgent, forHTTPHeaderField: "User-Agent")
        request.setValue("application/x-www-form-urlencoded;charset=utf-8", forHTTPHeaderField: "Content-Type")
        request.httpShouldHandleCookies = false
        request.setValue(clientCookieHeader(for: url), forHTTPHeaderField: "Cookie")
        for (name, value) in headers { request.setValue(value, forHTTPHeaderField: name) }
        if !form.isEmpty {
            var body = URLComponents()
            body.queryItems = form.map { URLQueryItem(name: $0.key, value: $0.value) }
            request.httpBody = Data((body.percentEncodedQuery ?? "").replacingOccurrences(of: "+", with: "%2B").utf8)
        }
        let (data, response) = try await session.data(for: request)
        guard let http = response as? HTTPURLResponse, (200..<300).contains(http.statusCode),
              let host = response.url?.host,
              host == Self.apiOrigin.host || host == Self.origin.host else { throw URLError(.badServerResponse) }
        if let fields = http.allHeaderFields as? [String: String] {
            let received = HTTPCookie.cookies(withResponseHeaderFields: fields, for: url)
            cookies.setCookies(received, for: url, mainDocumentURL: Self.origin)
        }
        return try JSONDecoder().decode(Reply.self, from: data)
    }

    private struct Reply: Decodable {
        struct QRData: Decodable { let unikey: String? }
        let data: QRData?
        struct Account: Decodable { let id: Int64 }
        let code: Int
        let unikey: String?
        let account: Account?
        let message: String?
        var error: LoginError { .service(message) }
    }

    enum LoginError: LocalizedError {
        case noSession
        case service(String?)

        var errorDescription: String? {
            switch self {
            case .noSession: L10n.string("ui.netease.login.no_session")
            case .service(let message): message ?? L10n.string("ui.netease.login.use_web")
            }
        }
    }
}
