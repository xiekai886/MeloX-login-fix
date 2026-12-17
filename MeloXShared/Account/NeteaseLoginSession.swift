import CommonCrypto
import CryptoKit
import Foundation

@MainActor
final class NeteaseLoginSession {
    static let origin = URL(string: "https://music.163.com")!
    // NetEase's QR confirmation now rejects the old public/plaintext login
    // endpoints with risk-control code 8821. Current clients use the EAPI
    // transport on interface.music.163.com, including the signed request body.
    private static let apiOrigin = URL(string: "https://interface.music.163.com")!
    private static let clientUserAgent = "NeteaseMusic 9.0.90/5038 (iPhone; iOS 16.2; zh_CN)"
    private static let deviceIDDefaultsKey = "moye.MeloX.netease.login.deviceId"
    private static let eapiKey = "e82ckenh8dichen8"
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

    private func cookieValues(for url: URL, overriding: String?) -> [String: String] {
        let now = Date.now
        var values: [String: String] = [:]
        for cookie in cookies.cookies(for: url) ?? [] where
            !cookie.name.isEmpty && !cookie.name.hasPrefix("$")
                && !cookie.value.isEmpty
                && (cookie.expiresDate.map { $0 > now } ?? true) {
            values[cookie.name] = cookie.value
        }
        if let overriding {
            for item in overriding.split(separator: ";") {
                let parts = item.split(separator: "=", maxSplits: 1).map(String.init)
                guard parts.count == 2 else { continue }
                let name = parts[0].trimmingCharacters(in: .whitespacesAndNewlines)
                let value = parts[1].trimmingCharacters(in: .whitespacesAndNewlines)
                if !name.isEmpty, !value.isEmpty { values[name] = value }
            }
        }
        return values
    }

    /// Header for both EAPI's encrypted `header` object and its Cookie header.
    private func eapiHeader(cookieValues: [String: String]) -> [String: String] {
        let now = Date.now
        let milliseconds = Int64(now.timeIntervalSince1970 * 1_000)
        let seconds = Int64(now.timeIntervalSince1970)
        let requestID = "\(milliseconds)_\(String(format: "%04d", Int.random(in: 0..<10_000)))"
        var header: [String: String] = [
            "osver": "Microsoft-Windows-10-Professional-build-19045-64bit",
            "deviceId": deviceID,
            "os": "pc",
            "appver": "3.1.17.204416",
            "versioncode": "140",
            "mobilename": "",
            "buildver": String(seconds),
            "resolution": "1920x1080",
            "__csrf": cookieValues["__csrf"] ?? "",
            "channel": "netease",
            "requestId": requestID,
        ]
        for name in ["MUSIC_U", "MUSIC_A"] {
            if let value = cookieValues[name], !value.isEmpty { header[name] = value }
        }
        return header
    }

    private static func serializedCookie(_ values: [String: String]) -> String {
        var allowed = CharacterSet.alphanumerics
        allowed.insert(charactersIn: "-_.!~*'()")
        return values.keys.sorted().map { key in
            let encodedKey = key.addingPercentEncoding(withAllowedCharacters: allowed) ?? key
            let rawValue = values[key] ?? ""
            let encodedValue = rawValue.addingPercentEncoding(withAllowedCharacters: allowed) ?? rawValue
            return "\(encodedKey)=\(encodedValue)"
        }.joined(separator: "; ")
    }

    private static func jsonString(_ object: [String: Any]) throws -> String {
        let data = try JSONSerialization.data(withJSONObject: object, options: [.sortedKeys])
        guard let string = String(data: data, encoding: .utf8) else { throw URLError(.badServerResponse) }
        return string
    }

    private static func aesECB(_ data: Data, key: String) throws -> Data {
        var output = Data(count: data.count + kCCBlockSizeAES128)
        let outputCapacity = output.count
        var outputLength = 0
        let status = output.withUnsafeMutableBytes { outputBytes in
            data.withUnsafeBytes { dataBytes in
                key.withCString { keyBytes in
                    CCCrypt(
                        CCOperation(kCCEncrypt),
                        CCAlgorithm(kCCAlgorithmAES),
                        CCOptions(kCCOptionPKCS7Padding) | CCOptions(kCCOptionECBMode),
                        keyBytes,
                        kCCKeySizeAES128,
                        nil,
                        dataBytes.baseAddress,
                        data.count,
                        outputBytes.baseAddress,
                        outputCapacity,
                        &outputLength
                    )
                }
            }
        }
        guard status == kCCSuccess else { throw URLError(.badServerResponse) }
        output.removeSubrange(outputLength..<output.count)
        return output
    }

    private func request(_ route: String, form: [String: String] = [:],
                         headers: [String: String] = [:]) async throws -> Reply {
        let uri = "/api/" + route
        guard let url = URL(string: "/eapi/" + route, relativeTo: Self.apiOrigin)?.absoluteURL else {
            throw URLError(.badURL)
        }
        let values = cookieValues(for: Self.apiOrigin, overriding: headers["Cookie"])
        let clientHeader = eapiHeader(cookieValues: values)
        var payload: [String: Any] = form
        payload["header"] = clientHeader
        payload["e_r"] = false
        let json = try Self.jsonString(payload)
        let digest = Insecure.MD5.hash(data: Data("nobody\(uri)use\(json)md5forencrypt".utf8))
            .map { String(format: "%02x", $0) }.joined()
        let signed = "\(uri)-36cd479b6b5-\(json)-36cd479b6b5-\(digest)"
        let encrypted = try Self.aesECB(Data(signed.utf8), key: Self.eapiKey)
        let params = encrypted.map { String(format: "%02X", $0) }.joined()
        var request = URLRequest(url: url)
        request.httpMethod = "POST"
        request.setValue(Self.clientUserAgent, forHTTPHeaderField: "User-Agent")
        request.setValue("application/x-www-form-urlencoded", forHTTPHeaderField: "Content-Type")
        request.httpShouldHandleCookies = false
        request.setValue(Self.serializedCookie(clientHeader), forHTTPHeaderField: "Cookie")
        for (name, value) in headers where name.lowercased() != "cookie" {
            request.setValue(value, forHTTPHeaderField: name)
        }
        request.httpBody = Data("params=\(params)".utf8)
        let (data, response) = try await session.data(for: request)
        guard let http = response as? HTTPURLResponse, (200..<300).contains(http.statusCode),
              let host = response.url?.host,
              host == Self.apiOrigin.host || host == Self.origin.host else { throw URLError(.badServerResponse) }
        for (key, value) in http.allHeaderFields {
            guard let name = key as? String, name.lowercased() == "set-cookie",
                  let setCookie = value as? String else { continue }
            let received = HTTPCookie.cookies(withResponseHeaderFields: ["Set-Cookie": setCookie], for: url)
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
