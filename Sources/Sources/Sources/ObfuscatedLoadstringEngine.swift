import CryptoKit
import Foundation

enum LoadstringKind: String, Sendable {
    case httpGetStandard = "Roblox HttpGet chuẩn"
    case keyProtectedLoader = "Loader mã hóa có Script Key"
    case inlineEncoded = "Loadstring mã hóa chuỗi (Byte / string.char)"
    case privateGitHub = "Loadstring trỏ tới nguồn Private / GitHub"
    case invalid = "Không đúng định dạng Roblox Loadstring"
}

struct RobloxParseResult: Sendable {
    let isValid: Bool
    let kind: LoadstringKind
    let summary: String
    let extractedURLs: [String]
    let decodedInlineCode: String?
    let detectedScriptKey: String?
}

struct PrivateFetchConfig: Sendable {
    let githubToken: String
    let userAgent: String
    let customHeaderName: String
    let customHeaderValue: String
}

struct ObfuscationReport: Sendable {
    let obfuscatorName: String
    let isVMObfuscated: Bool
    let entropy: Double
    let sha256Short: String
    let isMobileFriendly: Bool
    let mobileAssessment: String
    let hiddenURLs: [String]
    let warnings: [String]
}

struct LocalExtractionResult: Identifiable, Sendable {
    let id = UUID()
    let rawLocalCode: String
    let formattedLocalCode: String
    let layersUnwrapped: Int
    let stepLog: [String]
    let localDeclarations: [String]
    let report: ObfuscationReport
    let suggestedFilename: String
}

struct SavedPrivateScript: Identifiable, Codable, Equatable {
    var id = UUID()
    var name: String
    var gameName: String
    var loadstringCode: String
    var isPrivateRepo: Bool
    var lastHash: String?
    var localExtractedCode: String?
}

enum ObfuscatedLoadstringEngine {
    static func parse(_ rawInput: String) -> RobloxParseResult {
        let input = rawInput.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !input.isEmpty else {
            return RobloxParseResult(
                isValid: false,
                kind: .invalid,
                summary: "Chưa có script. Hãy dán đoạn loadstring Roblox vào ô trên.",
                extractedURLs: [],
                decodedInlineCode: nil,
                detectedScriptKey: nil
            )
        }

        let decodedWrapper = unwrapStrictInlineLoadstring(from: input) ?? ""
        let searchCorpus = decodedWrapper.isEmpty ? input : (input + "\n" + decodedWrapper)

        let scriptKey = firstCapture(
            pattern: #"script_key\s*=\s*["']([^"']+)["']"#,
            in: searchCorpus
        )

        let hasLoadstringCall = searchCorpus.range(
            of: #"\bloadstring\s*\("#,
            options: [.regularExpression, .caseInsensitive]
        ) != nil

        let urls = uniqueMatches(
            pattern: #"https?://[^\s"'<>)\]]+"#,
            in: searchCorpus
        )

        guard hasLoadstringCall else {
            return RobloxParseResult(
                isValid: false,
                kind: .invalid,
                summary: "Từ chối: Không tìm thấy cấu trúc loadstring(...) của Roblox.",
                extractedURLs: [],
                decodedInlineCode: decodedWrapper.isEmpty ? nil : decodedWrapper,
                detectedScriptKey: scriptKey
            )
        }

        let isEncoded = !decodedWrapper.isEmpty
        let hasGitHub = urls.contains {
            $0.contains("raw.githubusercontent.com")
                || $0.contains("api.github.com")
                || $0.contains("gist.githubusercontent.com")
        }

        let kind: LoadstringKind
        let summary: String
        if isEncoded {
            kind = .inlineEncoded
            summary = "Phát hiện vỏ loadstring mã hóa chuỗi (có thể gỡ ra bản local)."
        } else if scriptKey != nil {
            kind = .keyProtectedLoader
            summary = "Phát hiện loader riêng tư có Script Key."
        } else if hasGitHub {
            kind = .privateGitHub
            summary = "Nguồn GitHub (tự gắn Private Token khi lấy bản local)."
        } else if !urls.isEmpty {
            kind = .httpGetStandard
            summary = "Hợp lệ chuẩn Roblox Loadstring (\(urls.count) nguồn)."
        } else {
            kind = .inlineEncoded
            summary = "Loadstring nội bộ — sẵn sàng tách ra dạng local."
        }

        return RobloxParseResult(
            isValid: true,
            kind: kind,
            summary: summary,
            extractedURLs: urls,
            decodedInlineCode: decodedWrapper.isEmpty ? nil : decodedWrapper,
            detectedScriptKey: scriptKey
        )
    }

    /// Gỡ vỏ loadstring (HttpGet / Private Repo / vỏ bọc chuỗi) ra mã nguồn Luau local nguyên vẹn, không làm hỏng hay mất code
    static func extractToLocal(
        from rawInput: String,
        config: PrivateFetchConfig,
        maxDepth: Int = 5
    ) async throws -> LocalExtractionResult {
        var current = rawInput.trimmingCharacters(in: .whitespacesAndNewlines)
        var layers = 0
        var steps: [String] = []
        var lastFetchedURL: String?

        while layers < maxDepth {
            // 1. Chỉ bóc lớp khi TOÀN BỘ chuỗi hiện tại là 1 vỏ bọc loadstring("...")() / string.char / [[...]]
            if let unwrapped = unwrapStrictInlineLoadstring(from: current),
               unwrapped != current,
               !unwrapped.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty {
                layers += 1
                steps.append("Lớp \(layers): Gỡ vỏ bọc loadstring mã hóa chuỗi.")
                current = unwrapped.trimmingCharacters(in: .whitespacesAndNewlines)
                continue
            }

            // 2. Chỉ tải URL khi lớp hiện tại thực sự là 1 loader ngắn gọi game:HttpGet (<= 1.500 ký tự)
            // Tránh việc tải nhầm link thư viện UI nằm giữa script chính dài hàng chục KB
            let isShortLoaderShell = current.count <= 1500
                && current.range(
                    of: #"loadstring\s*\([\s\S]*?HttpGet"#,
                    options: [.regularExpression, .caseInsensitive]
                ) != nil

            let urls = uniqueMatches(pattern: #"https?://[^\s"'<>)\]]+"#, in: current)
            if isShortLoaderShell, let firstURL = urls.first {
                let fetched = try await fetchSource(from: firstURL, config: config)
                layers += 1
                lastFetchedURL = firstURL
                steps.append("Lớp \(layers): Tải toàn bộ mã nguồn từ \(URL(string: firstURL)?.host ?? "URL") (\(fetched.count) ký tự).")
                current = fetched.trimmingCharacters(in: .whitespacesAndNewlines)
                continue
            }

            break
        }

        if steps.isEmpty {
            steps.append("Giữ nguyên mã nguồn hiện tại làm bản local.")
        }

        let report = analyzePayload(current)
        let header = """
        -- Extracted to Local Luau (.lua)
        -- Layers unwrapped: \(layers) | Size: \(current.count) chars | SHA-256: \(report.sha256Short)
        -- Detector: \(report.obfuscatorName)
        """

        // Bản thô: GIỮ NGUYÊN 100% mã nguồn tải về để đảm bảo chạy được trên Executor
        let rawWithHeader = header + "\n\n" + current

        // Bản dễ đọc: giải mã chuỗi \số an toàn NGAY TẠI CHỖ (giữ nguyên toàn bộ code xung quanh)
        let readableBody: String
        if report.isVMObfuscated {
            let inPlaceDecoded = decodeSafeEscapedLiteralsInPlace(current)
            readableBody = inPlaceDecoded
            if inPlaceDecoded != current {
                steps.append("Đã giải mã các chuỗi byte ASCII ngay tại chỗ để dễ đọc (bản thô vẫn giữ nguyên 100%).")
            }
        } else if current.count <= 80_000 {
            readableBody = beautifyLuau(decodeSafeEscapedLiteralsInPlace(current))
        } else {
            readableBody = current
        }

        let formattedWithHeader = header + "\n\n" + readableBody
        let locals = extractLocalDeclarations(in: readableBody)
        let filename = makeSuggestedFilename(from: lastFetchedURL)

        return LocalExtractionResult(
            rawLocalCode: rawWithHeader,
            formattedLocalCode: formattedWithHeader,
            layersUnwrapped: layers,
            stepLog: steps,
            localDeclarations: locals,
            report: report,
            suggestedFilename: filename
        )
    }

    static func fetchSource(from urlString: String, config: PrivateFetchConfig) async throws -> String {
        guard let url = URL(string: urlString) else {
            throw URLError(.badURL)
        }

        var request = URLRequest(url: url)
        request.timeoutInterval = 18
        request.setValue(config.userAgent.isEmpty ? "Roblox/WinInet" : config.userAgent, forHTTPHeaderField: "User-Agent")

        let host = url.host?.lowercased() ?? ""
        let token = config.githubToken.trimmingCharacters(in: .whitespacesAndNewlines)
        if !token.isEmpty && (host.contains("githubusercontent.com") || host.contains("github.com")) {
            request.setValue("Bearer \(token)", forHTTPHeaderField: "Authorization")
            if host.contains("api.github.com") {
                request.setValue("application/vnd.github.raw+json", forHTTPHeaderField: "Accept")
            }
        }

        let headerKey = config.customHeaderName.trimmingCharacters(in: .whitespacesAndNewlines)
        let headerVal = config.customHeaderValue.trimmingCharacters(in: .whitespacesAndNewlines)
        if !headerKey.isEmpty && !headerVal.isEmpty {
            request.setValue(headerVal, forHTTPHeaderField: headerKey)
        }

        let (data, response) = try await URLSession.shared.data(for: request)
        if let http = response as? HTTPURLResponse {
            if http.statusCode == 401 || http.statusCode == 403 {
                throw NSError(
                    domain: "PrivateFetch",
                    code: http.statusCode,
                    userInfo: [NSLocalizedDescriptionKey: "Lỗi \(http.statusCode): Nguồn để riêng tư. Hãy nhập GitHub Token hoặc Custom Header ở tab Private Auth."]
                )
            }
            if http.statusCode == 404 {
                throw NSError(
                    domain: "PrivateFetch",
                    code: 404,
                    userInfo: [NSLocalizedDescriptionKey: "Lỗi 404: Không tìm thấy file (nếu là Repo Private, hãy kiểm tra GitHub Token)."]
                )
            }
            if !(200...299).contains(http.statusCode) {
                throw NSError(
                    domain: "PrivateFetch",
                    code: http.statusCode,
                    userInfo: [NSLocalizedDescriptionKey: "Máy chủ trả về mã lỗi HTTP \(http.statusCode)."]
                )
            }
        }

        return String(data: data, encoding: .utf8)
            ?? String(data: data, encoding: .ascii)
            ?? "Nội dung trả về là dữ liệu nhị phân (Luau bytecode)."
    }

    static func analyzePayload(_ rawCode: String) -> ObfuscationReport {
        var warnings: [String] = []

        let entropy = shannonEntropy(rawCode)
        let digest = SHA256.hash(data: Data(rawCode.utf8))
        let sha256Short = digest.prefix(8).map { String(format: "%02x", $0) }.joined()

        let vmSignatures: [(String, String)] = [
            ("Luarmor Loader / VM", #"luarmor\.net|LRM_"#),
            ("Luraph Obfuscator", #"LPH_|luraph|This file was protected using Luraph"#),
            ("MoonSec V3", #"MoonSec|moonsec"#),
            ("Prometheus Obfuscator", #"Prometheus"#),
            ("IronBrew / PSU VM", #"IronBrew|PSU_MAX"#)
        ]

        var detectedName = "Luau thuần (dạng local đọc được)"
        var isVM = false
        for (name, regex) in vmSignatures {
            if rawCode.range(of: regex, options: [.regularExpression, .caseInsensitive]) != nil {
                detectedName = name
                isVM = true
                break
            }
        }

        // Nhận diện kiểu mã hóa chuỗi byte + VM tùy chỉnh (thường gặp ở RedzHub / WeAreDevs / Custom VM)
        if !isVM {
            let escapedCount = countMatches(pattern: #"\\\d{2,3}"#, in: String(rawCode.prefix(20000)))
            let lines = rawCode.components(separatedBy: .newlines)
            let maxLineLength = lines.map(\.count).max() ?? 0

            if escapedCount >= 25 {
                detectedName = "Obfuscated VM / Mã hóa chuỗi byte (Custom)"
                isVM = true
            } else if entropy > 5.3 && rawCode.count > 500 {
                detectedName = "Mã hóa VM / Nén mật độ cao"
                isVM = true
            } else if maxLineLength > 4000 && rawCode.count > 4000 {
                detectedName = "Minified / Obfuscated 1 dòng"
                isVM = true
            }
        }

        if isVM {
            warnings.append("Script đã tải về đủ bản local (\(rawCode.count) ký tự) nhưng bị mã hóa (\(detectedName)). Tắt mục 'Tách dòng' nếu bạn muốn copy nguyên bản chạy trên Executor.")
        }

        let inPlacePreview = decodeSafeEscapedLiteralsInPlace(String(rawCode.prefix(50000)))
        let hiddenURLs = uniqueMatches(
            pattern: #"https?://[^\s"'<>)\]]+"#,
            in: inPlacePreview
        )

        if inPlacePreview.range(of: #"discord(app)?\.com/api/webhooks"#, options: [.regularExpression, .caseInsensitive]) != nil {
            warnings.append("Phát hiện Discord Webhook bên trong mã nguồn.")
        }

        let usesPCOnly = inPlacePreview.range(
            of: #"\b(mouse1click|mouse1press|mouse2click|keypress|keyrelease|rconsoleprint)\b"#,
            options: .regularExpression
        ) != nil
        if usesPCOnly {
            warnings.append("Có hàm chuột/phím PC (mouse1click/keypress) — có thể lỗi trên iOS.")
        }

        let isFriendly = !usesPCOnly
        let assessment: String
        if usesPCOnly {
            assessment = "Cảnh báo: Có hàm chỉ dành cho PC"
        } else if isVM {
            assessment = "Đã tải đủ bản Local (bị mã hóa VM) — chạy được trên Executor iOS"
        } else {
            assessment = "Đã tách ra Luau local sạch, sẵn sàng dùng trên Mobile"
        }

        return ObfuscationReport(
            obfuscatorName: detectedName,
            isVMObfuscated: isVM,
            entropy: entropy,
            sha256Short: sha256Short,
            isMobileFriendly: isFriendly,
            mobileAssessment: assessment,
            hiddenURLs: hiddenURLs,
            warnings: warnings
        )
    }

    static func maskSensitive(_ text: String) -> String {
        var masked = text
        let patterns = [
            #"(script_key\s*=\s*["'])([^"']+)(["'])"#,
            #"(ghp_[A-Za-z0-9_]+|github_pat_[A-Za-z0-9_]+)"#,
            #"(https?://[^/\s]+/)([^\s"'<>)\]]+)"#
        ]
        if let regex = try? NSRegularExpression(pattern: patterns[0], options: .caseInsensitive) {
            let range = NSRange(masked.startIndex..., in: masked)
            masked = regex.stringByReplacingMatches(in: masked, range: range, withTemplate: "$1••••••••$3")
        }
        if let regex = try? NSRegularExpression(pattern: patterns[1], options: []) {
            let range = NSRange(masked.startIndex..., in: masked)
            masked = regex.stringByReplacingMatches(in: masked, range: range, withTemplate: "ghp_••••••••")
        }
        if let regex = try? NSRegularExpression(pattern: patterns[2], options: .caseInsensitive) {
            let range = NSRange(masked.startIndex..., in: masked)
            masked = regex.stringByReplacingMatches(in: masked, range: range, withTemplate: "$1••••••")
        }
        return masked
    }

    // MARK: - Strict Wrapper Unwrappers (An toàn, không cắt mất code)

    /// Chỉ gỡ khi TOÀN BỘ đoạn văn bản là 1 vỏ bọc loadstring(...)() duy nhất
    static func unwrapStrictInlineLoadstring(from text: String) -> String? {
        let trimmed = text.trimmingCharacters(in: .whitespacesAndNewlines)

        // 1. loadstring("\104\116...")() hoặc loadstring('\x68\x74...')()
        if let inner = firstCapture(
            pattern: #"^\s*(?:return\s+)?loadstring\s*\(\s*"([^"\r\n]+)"\s*\)\s*\(\s*\)\s*;?\s*$"#,
            in: trimmed
        ) ?? firstCapture(
            pattern: #"^\s*(?:return\s+)?loadstring\s*\(\s*'([^'\r\n]+)'\s*\)\s*\(\s*\)\s*;?\s*$"#,
            in: trimmed
        ) {
            if let decoded = decodeSingleEscapeString(inner), !decoded.isEmpty {
                return decoded
            }
            return inner
        }

        // 2. loadstring(string.char(104, 116, ...))()
        if let numsText = firstCapture(
            pattern: #"^\s*(?:return\s+)?loadstring\s*\(\s*string\s*\.\s*char\s*\(\s*([0-9,\s]+)\s*\)\s*\)\s*\(\s*\)\s*;?\s*$"#,
            in: trimmed
        ) {
            let nums = numsText
                .split(separator: ",")
                .compactMap { UInt8($0.trimmingCharacters(in: .whitespacesAndNewlines)) }
            if nums.count >= 4, let decoded = String(bytes: nums, encoding: .utf8) {
                return decoded
            }
        }

        // 3. loadstring([[ ... ]])()
        if let longBracket = firstCapture(
            pattern: #"^\s*(?:return\s+)?loadstring\s*\(\s*\[\[([\s\S]+?)\]\]\s*\)\s*\(\s*\)\s*;?\s*$"#,
            in: trimmed
        ) {
            return longBracket.trimmingCharacters(in: .whitespacesAndNewlines)
        }

        // 4. loadstring(table.concat({"a", "b", ...}))()
        if let block = firstCapture(
            pattern: #"^\s*(?:return\s+)?loadstring\s*\(\s*table\s*\.\s*concat\s*\(\s*\{([\s\S]+?)\}\s*\)\s*\)\s*\(\s*\)\s*;?\s*$"#,
            in: trimmed
        ) {
            if let itemRegex = try? NSRegularExpression(pattern: #"["']([^"']*)["']"#, options: []) {
                let range = NSRange(block.startIndex..., in: block)
                let parts = itemRegex.matches(in: block, range: range).compactMap { m -> String? in
                    guard let r = Range(m.range(at: 1), in: block) else { return nil }
                    return String(block[r])
                }
                let joined = parts.joined()
                if joined.count >= 6 {
                    return joined
                }
            }
        }

        return nil
    }

    /// Giải mã các chuỗi dạng "\116\111\110..." NGAY TẠI CHỖ trong code mà giữ nguyên 100% cấu trúc Lua xung quanh
    static func decodeSafeEscapedLiteralsInPlace(_ code: String) -> String {
        guard code.count <= 250_000 else { return code }
        guard let regex = try? NSRegularExpression(
            pattern: ##"(["'])((?:\\(?:\d{1,3}|x[0-9a-fA-F]{2}))+)\1"##,
            options: []
        ) else {
            return code
        }

        let nsText = NSMutableString(string: code)
        let matches = regex.matches(in: code, range: NSRange(location: 0, length: nsText.length))

        for match in matches.reversed() {
            let quote = nsText.substring(with: match.range(at: 1))
            let escapedContent = nsText.substring(with: match.range(at: 2))

            guard let bytes = parseEscapedBytes(escapedContent), !bytes.isEmpty else { continue }
            // Chỉ thay thế khi toàn bộ byte là ký tự ASCII in được, không chứa dấu nháy hay backslash
            let isSafePrintable = bytes.allSatisfy { b in
                b >= 32 && b <= 126 && b != 34 && b != 39 && b != 92
            }
            if isSafePrintable, let plain = String(bytes: bytes, encoding: .ascii) {
                nsText.replaceCharacters(in: match.range, with: "\(quote)\(plain)\(quote)")
            }
        }

        return nsText as String
    }

    private static func decodeSingleEscapeString(_ text: String) -> String? {
        guard let bytes = parseEscapedBytes(text), !bytes.isEmpty else { return nil }
        return String(bytes: bytes, encoding: .utf8)
    }

    private static func parseEscapedBytes(_ text: String) -> [UInt8]? {
        guard let regex = try? NSRegularExpression(
            pattern: #"\\(?:x([0-9a-fA-F]{2})|(\d{1,3}))"#,
            options: []
        ) else { return nil }

        let ns = text as NSString
        let matches = regex.matches(in: text, range: NSRange(location: 0, length: ns.length))
        guard !matches.isEmpty else { return nil }

        var bytes: [UInt8] = []
        bytes.reserveCapacity(matches.count)
        for m in matches {
            if m.range(at: 1).location != NSNotFound {
                let hex = ns.substring(with: m.range(at: 1))
                if let val = UInt8(hex, radix: 16) {
                    bytes.append(val)
                } else {
                    return nil
                }
            } else if m.range(at: 2).location != NSNotFound {
                let dec = ns.substring(with: m.range(at: 2))
                if let val = UInt8(dec) {
                    bytes.append(val)
                } else {
                    return nil
                }
            }
        }
        return bytes
    }

    /// Tách dòng nhẹ cho script Luau thường bị viết dồn 1 dòng
    static func beautifyLuau(_ code: String) -> String {
        let normalized = code.replacingOccurrences(of: "\r\n", with: "\n")
        var result = ""
        result.reserveCapacity(normalized.count + 256)

        var inSingleQuote = false
        var inDoubleQuote = false
        var inLineComment = false
        var prevChar: Character = "\0"

        let chars = Array(normalized)
        var i = 0
        while i < chars.count {
            let c = chars[i]

            if inLineComment {
                result.append(c)
                if c == "\n" { inLineComment = false }
                prevChar = c
                i += 1
                continue
            }

            if !inSingleQuote && !inDoubleQuote && c == "-" && i + 1 < chars.count && chars[i + 1] == "-" {
                inLineComment = true
                result.append("--")
                prevChar = "-"
                i += 2
                continue
            }

            if c == "\"" && !inSingleQuote && prevChar != "\\" {
                inDoubleQuote.toggle()
                result.append(c)
            } else if c == "'" && !inDoubleQuote && prevChar != "\\" {
                inSingleQuote.toggle()
                result.append(c)
            } else if !inSingleQuote && !inDoubleQuote && c == ";" {
                result.append("\n")
            } else {
                result.append(c)
            }

            prevChar = c
            i += 1
        }

        let lines = result.components(separatedBy: .newlines)
        var indent = 0
        var formattedLines: [String] = []
        formattedLines.reserveCapacity(lines.count)

        for rawLine in lines {
            let line = rawLine.trimmingCharacters(in: .whitespaces)
            if line.isEmpty { continue }

            let startsWithDedenter = line.hasPrefix("end")
                || line.hasPrefix("elseif")
                || line.hasPrefix("else")
                || line.hasPrefix("until")
                || line.hasPrefix("}")
            if startsWithDedenter {
                indent = max(0, indent - 1)
            }

            formattedLines.append(String(repeating: "    ", count: indent) + line)

            let opensBlock = (line.range(of: #"\b(function|then|do|repeat)\b"#, options: .regularExpression) != nil
                && line.range(of: #"\bend\b"#, options: .regularExpression) == nil)
                || line.hasSuffix("{")
            if opensBlock {
                indent += 1
            }
        }

        return formattedLines.joined(separator: "\n")
    }

    private static func extractLocalDeclarations(in code: String) -> [String] {
        guard let regex = try? NSRegularExpression(
            pattern: #"(?m)^\s*local\s+(?:function\s+)?([A-Za-z_][A-Za-z0-9_]*)"#,
            options: []
        ) else { return [] }

        let range = NSRange(code.startIndex..., in: code)
        let names = regex.matches(in: code, range: range).prefix(30).compactMap { m -> String? in
            guard let r = Range(m.range(at: 1), in: code) else { return nil }
            return "local \(code[r])"
        }
        return Array(NSOrderedSet(array: names)) as? [String] ?? names
    }

    private static func makeSuggestedFilename(from urlString: String?) -> String {
        if let urlString,
           let url = URL(string: urlString),
           !url.lastPathComponent.isEmpty,
           url.lastPathComponent != "/" {
            let base = url.deletingPathExtension().lastPathComponent
            let clean = base.replacingOccurrences(of: #"[^A-Za-z0-9_-]"#, with: "_", options: .regularExpression)
            if !clean.isEmpty {
                return "\(clean)_local.lua"
            }
        }
        return "roblox_script_local.lua"
    }

    private static func shannonEntropy(_ text: String) -> Double {
        let data = Array(text.utf8.prefix(12000))
        guard !data.isEmpty else { return 0 }
        var counts: [UInt8: Int] = [:]
        for b in data { counts[b, default: 0] += 1 }
        let total = Double(data.count)
        return counts.values.reduce(0.0) { acc, count in
            let p = Double(count) / total
            return acc - p * log2(p)
        }
    }

    private static func countMatches(pattern: String, in text: String) -> Int {
        guard let regex = try? NSRegularExpression(pattern: pattern, options: []) else {
            return 0
        }
        return regex.numberOfMatches(in: text, range: NSRange(text.startIndex..., in: text))
    }

    private static func firstCapture(pattern: String, in text: String) -> String? {
        guard let regex = try? NSRegularExpression(pattern: pattern, options: [.caseInsensitive]) else {
            return nil
        }
        let range = NSRange(text.startIndex..., in: text)
        guard let match = regex.firstMatch(in: text, range: range),
              match.numberOfRanges > 1,
              let captureRange = Range(match.range(at: 1), in: text) else {
            return nil
        }
        return String(text[captureRange])
    }

    private static func uniqueMatches(pattern: String, in text: String) -> [String] {
        guard let regex = try? NSRegularExpression(pattern: pattern, options: [.caseInsensitive]) else {
            return []
        }
        let range = NSRange(text.startIndex..., in: text)
        let matches = regex.matches(in: text, range: range).compactMap { m in
            Range(m.range, in: text).map { String(text[$0]) }
        }
        return Array(NSOrderedSet(array: matches)) as? [String] ?? matches
    }
}
