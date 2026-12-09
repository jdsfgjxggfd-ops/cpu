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

        let decodedCombined = decodeInlineLayer(from: input) ?? ""
        let searchCorpus = decodedCombined.isEmpty ? input : (input + "\n" + decodedCombined)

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
                decodedInlineCode: decodedCombined.isEmpty ? nil : decodedCombined,
                detectedScriptKey: scriptKey
            )
        }

        let isEncoded = !decodedCombined.isEmpty
        let hasGitHub = urls.contains {
            $0.contains("raw.githubusercontent.com")
                || $0.contains("api.github.com")
                || $0.contains("gist.githubusercontent.com")
        }

        let kind: LoadstringKind
        let summary: String
        if isEncoded {
            kind = .inlineEncoded
            summary = "Phát hiện loadstring mã hóa chuỗi (có thể gỡ thẳng ra dạng local)."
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
            decodedInlineCode: decodedCombined.isEmpty ? nil : decodedCombined,
            detectedScriptKey: scriptKey
        )
    }

    /// Tự động gỡ nhiều lớp loadstring (HttpGet / Private Repo / Byte / string.char / [[...]]) ra mã nguồn Luau dạng local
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
            // 1. Ưu tiên giải mã lớp chuỗi mã hóa nội bộ (byte escape, hex, string.char, [[...]])
            if let decoded = decodeInlineLayer(from: current),
               decoded != current,
               !decoded.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty {
                layers += 1
                steps.append("Lớp \(layers): Giải mã chuỗi nội bộ trong loadstring.")
                current = decoded
                continue
            }

            // 2. Nếu lớp hiện tại vẫn là loader gọi game:HttpGet("..."), tải nội dung về để bóc tiếp
            let isLoaderShell = current.range(
                of: #"loadstring\s*\([\s\S]*?HttpGet"#,
                options: [.regularExpression, .caseInsensitive]
            ) != nil

            let urls = uniqueMatches(pattern: #"https?://[^\s"'<>)\]]+"#, in: current)
            if isLoaderShell, let firstURL = urls.first {
                let fetched = try await fetchSource(from: firstURL, config: config)
                layers += 1
                lastFetchedURL = firstURL
                steps.append("Lớp \(layers): Tải nguồn từ \(URL(string: firstURL)?.host ?? "URL") về cục bộ.")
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
        -- Layers unwrapped: \(layers) | SHA-256: \(report.sha256Short)
        -- Detector: \(report.obfuscatorName)
        """

        let rawWithHeader = header + "\n\n" + current
        let formattedBody = (!report.isVMObfuscated && current.count <= 60_000)
            ? beautifyLuau(current)
            : current
        let formattedWithHeader = header + "\n\n" + formattedBody
        let locals = extractLocalDeclarations(in: formattedBody)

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

        if !isVM && entropy > 5.3 && rawCode.count > 500 {
            detectedName = "Mã hóa VM / Nén mật độ cao"
            isVM = true
        }

        if isVM {
            warnings.append("File đã tải về dạng local nhưng bên trong vẫn bị mã hóa VM (\(detectedName)) — không thể dịch ngược tĩnh ra biến local gốc.")
        }

        let decodedInside = decodeInlineLayer(from: rawCode) ?? ""
        let hiddenURLs = uniqueMatches(
            pattern: #"https?://[^\s"'<>)\]]+"#,
            in: rawCode + "\n" + decodedInside
        )

        if rawCode.range(of: #"discord(app)?\.com/api/webhooks"#, options: [.regularExpression, .caseInsensitive]) != nil {
            warnings.append("Phát hiện Discord Webhook bên trong mã nguồn.")
        }

        let usesPCOnly = rawCode.range(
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
            assessment = "Đã lưu dạng Local VM — chạy được trên Executor iOS đủ UNC"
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

    // MARK: - Inline Decoders & Local Luau Beautifier

    static func decodeInlineLayer(from text: String) -> String? {
        if let esc = decodeLuaEscapes(in: text), !esc.isEmpty {
            return esc
        }
        if let chars = decodeStringChar(in: text), !chars.isEmpty {
            return chars
        }
        if let longBracket = firstCapture(
            pattern: #"loadstring\s*\(\s*\[\[([\s\S]+?)\]\]\s*\)\s*\(\s*\)"#,
            in: text
        ) {
            return longBracket.trimmingCharacters(in: .whitespacesAndNewlines)
        }
        if let concat = decodeTableConcat(in: text), !concat.isEmpty {
            return concat
        }
        return nil
    }

    static func decodeLuaEscapes(in text: String) -> String? {
        var bytes: [UInt8] = []

        if let decRegex = try? NSRegularExpression(pattern: #"\\(\d{1,3})"#, options: []) {
            let range = NSRange(text.startIndex..., in: text)
            let matches = decRegex.matches(in: text, range: range)
            if matches.count >= 4 {
                for m in matches {
                    if let r = Range(m.range(at: 1), in: text),
                       let val = UInt8(text[r]) {
                        bytes.append(val)
                    }
                }
            }
        }

        if bytes.isEmpty,
           let hexRegex = try? NSRegularExpression(pattern: #"\\x([0-9a-fA-F]{2})"#, options: []) {
            let range = NSRange(text.startIndex..., in: text)
            let matches = hexRegex.matches(in: text, range: range)
            if matches.count >= 4 {
                for m in matches {
                    if let r = Range(m.range(at: 1), in: text),
                       let val = UInt8(text[r], radix: 16) {
                        bytes.append(val)
                    }
                }
            }
        }

        guard !bytes.isEmpty, let decoded = String(bytes: bytes, encoding: .utf8) else {
            return nil
        }
        return decoded
    }

    static func decodeStringChar(in text: String) -> String? {
        guard let regex = try? NSRegularExpression(
            pattern: #"string\s*\.\s*char\s*\(\s*([0-9,\s]+)\s*\)"#,
            options: [.caseInsensitive]
        ) else { return nil }

        let range = NSRange(text.startIndex..., in: text)
        var outputs: [String] = []
        for match in regex.matches(in: text, range: range) {
            guard let listRange = Range(match.range(at: 1), in: text) else { continue }
            let nums = text[listRange]
                .split(separator: ",")
                .compactMap { UInt8($0.trimmingCharacters(in: .whitespacesAndNewlines)) }
            if nums.count >= 4, let decoded = String(bytes: nums, encoding: .utf8) {
                outputs.append(decoded)
            }
        }
        return outputs.isEmpty ? nil : outputs.joined(separator: "\n")
    }

    private static func decodeTableConcat(in text: String) -> String? {
        guard let block = firstCapture(
            pattern: #"table\s*\.\s*concat\s*\(\s*\{([\s\S]+?)\}\s*\)"#,
            in: text
        ) else { return nil }

        guard let itemRegex = try? NSRegularExpression(pattern: #"["']([^"']*)["']"#, options: []) else {
            return nil
        }
        let range = NSRange(block.startIndex..., in: block)
        let parts = itemRegex.matches(in: block, range: range).compactMap { m -> String? in
            guard let r = Range(m.range(at: 1), in: block) else { return nil }
            return String(block[r])
        }
        let joined = parts.joined()
        return joined.count >= 6 ? joined : nil
    }

    /// Tách dòng nhẹ cho script Luau bị viết dồn 1 dòng (giữ nguyên chuỗi ký tự và comment)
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

        // Thụt lề cơ bản cho các khối local function / if / for / while / end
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
