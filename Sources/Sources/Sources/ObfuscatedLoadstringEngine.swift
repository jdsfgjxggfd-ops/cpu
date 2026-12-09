import CryptoKit
import Foundation

enum ExtractionMode: String, CaseIterable, Identifiable, Sendable {
    case fast = "Nhanh"
    case thorough = "Kĩ lưỡng"
    case deep = "Chuyên sâu"

    var id: String { rawValue }

    var subtitle: String {
        switch self {
        case .fast:
            return "Gỡ link, gộp chuỗi \"..\" & tách dòng tức thì (không chạy Sandbox)"
        case .thorough:
            return "Gộp chuỗi, chuyển cú pháp Luau, chạy Sandbox 4s & lọc URL/local"
        case .deep:
            return "Sandbox 10s, bóc tối đa 6 tầng ẩn, giải mã UTF-8 & làm sạch sâu"
        }
    }
}

enum LoadstringKind: String, Sendable {
    case httpGetStandard = "Roblox HttpGet / Link trực tiếp"
    case keyProtectedLoader = "Loader mã hóa có Script Key"
    case inlineEncoded = "Loadstring / Mã nguồn nội bộ"
    case privateGitHub = "Nguồn GitHub / Git (Tự đổi Raw & Auth)"
    case invalid = "Chưa có dữ liệu hợp lệ"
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

private struct MoonSecBinding: Sendable {
    let alias: String
    let luauExpression: String
    let cleanLocalName: String
}

enum ObfuscatedLoadstringEngine {
    // MARK: - Universal Link & Script Parser

    static func parse(_ rawInput: String) -> RobloxParseResult {
        let input = rawInput.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !input.isEmpty else {
            return RobloxParseResult(
                isValid: false,
                kind: .invalid,
                summary: "Chưa có dữ liệu. Dán link bất kỳ (GitHub, Pastebin, Raw...) hoặc đoạn loadstring Roblox.",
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

        let rawURLs = uniqueMatches(pattern: #"https?://[^\s"'<>)\]]+"#, in: searchCorpus)
        let normalizedURLs = uniqueOrdered(rawURLs.map { normalizeToRawURL($0) })

        let hasLoaderOrCode = searchCorpus.range(
            of: #"\b(loadstring|load|HttpGet|HttpGetAsync|http_request|request|local|function|return)\b"#,
            options: [.regularExpression, .caseInsensitive]
        ) != nil

        guard !normalizedURLs.isEmpty || hasLoaderOrCode else {
            return RobloxParseResult(
                isValid: false,
                kind: .invalid,
                summary: "Không nhận diện được link URL hay mã Lua/Roblox hợp lệ.",
                extractedURLs: [],
                decodedInlineCode: nil,
                detectedScriptKey: scriptKey
            )
        }

        let hasGitHost = normalizedURLs.contains {
            let lower = $0.lowercased()
            return lower.contains("githubusercontent.com")
                || lower.contains("github.com")
                || lower.contains("gitlab.com")
                || lower.contains("codeberg.org")
                || lower.contains("bitbucket.org")
        }

        let kind: LoadstringKind
        let summary: String
        if !decodedWrapper.isEmpty {
            kind = .inlineEncoded
            summary = "Vỏ bọc mã hóa chuỗi — sẵn sàng bóc sạch ra local."
        } else if scriptKey != nil {
            kind = .keyProtectedLoader
            summary = "Loader có Script Key (\(normalizedURLs.count) nguồn)."
        } else if hasGitHost {
            kind = .privateGitHub
            summary = "Link Git/GitHub (đã tự chuyển chuẩn Raw, hỗ trợ Private Token)."
        } else if !normalizedURLs.isEmpty {
            kind = .httpGetStandard
            summary = "Hợp lệ (\(normalizedURLs.count) link — tự đổi Raw & lọc HTML)."
        } else {
            kind = .inlineEncoded
            summary = "Mã nguồn Lua trực tiếp — sẵn sàng tách & làm sạch local."
        }

        return RobloxParseResult(
            isValid: true,
            kind: kind,
            summary: summary,
            extractedURLs: normalizedURLs,
            decodedInlineCode: decodedWrapper.isEmpty ? nil : decodedWrapper,
            detectedScriptKey: scriptKey
        )
    }

    static func normalizeToRawURL(_ raw: String) -> String {
        var urlStr = raw.trimmingCharacters(in: CharacterSet(charactersIn: " \t\r\n\"'`,;)>]}"))
        if urlStr.hasPrefix("http://raw.githubusercontent.com") {
            urlStr = urlStr.replacingOccurrences(of: "http://", with: "https://")
        }
        guard let url = URL(string: urlStr), let host = url.host?.lowercased() else {
            return urlStr
        }
        let path = url.path

        if host == "github.com" || host == "www.github.com" {
            let parts = path.split(separator: "/").map(String.init)
            if parts.count >= 5 && (parts[2] == "blob" || parts[2] == "raw") {
                return "https://raw.githubusercontent.com/\(parts[0])/\(parts[1])/\(parts[3...].joined(separator: "/"))"
            }
        }
        if host == "gist.github.com" {
            let parts = path.split(separator: "/").map(String.init)
            if parts.count >= 2 && !path.hasSuffix("/raw") {
                return "https://gist.githubusercontent.com/\(parts[0])/\(parts[1])/raw"
            }
        }
        if host == "pastebin.com" || host == "www.pastebin.com" {
            let parts = path.split(separator: "/").map(String.init)
            if parts.count == 1 && parts[0].lowercased() != "raw" {
                return "https://pastebin.com/raw/\(parts[0])"
            }
        }
        if host == "pastefy.app" || host == "www.pastefy.app" {
            let parts = path.split(separator: "/").map(String.init)
            if parts.count == 1 { return "https://pastefy.app/\(parts[0])/raw" }
        }
        if host == "rentry.co" || host == "rentry.org" {
            let parts = path.split(separator: "/").map(String.init)
            if parts.count == 1 { return "https://\(host)/\(parts[0])/raw" }
        }
        if host == "hastebin.com" || host == "www.hastebin.com" {
            let parts = path.split(separator: "/").map(String.init)
            if parts.count == 1 && parts[0].lowercased() != "raw" {
                return "https://hastebin.com/raw/\(parts[0])"
            }
        }
        if host == "dpaste.org" {
            let parts = path.split(separator: "/").map(String.init)
            if parts.count == 1 { return "https://dpaste.org/\(parts[0])/raw" }
        }
        if host.contains("gitlab.com") && path.contains("/-/blob/") {
            return urlStr.replacingOccurrences(of: "/-/blob/", with: "/-/raw/")
        }
        if host == "codeberg.org" && path.contains("/src/branch/") {
            return urlStr.replacingOccurrences(of: "/src/branch/", with: "/raw/branch/")
        }
        if host == "bitbucket.org" && path.contains("/src/") {
            return urlStr.replacingOccurrences(of: "/src/", with: "/raw/")
        }
        return urlStr
    }

    // MARK: - 3-Mode Local Extractor

    static func extractToLocal(
        from rawInput: String,
        config: PrivateFetchConfig,
        maxDepth: Int = 6,
        mode: ExtractionMode = .thorough
    ) async throws -> LocalExtractionResult {
        var current = rawInput.trimmingCharacters(in: .whitespacesAndNewlines)
        var layers = 0
        var steps: [String] = ["Chế độ tách: \(mode.rawValue) — \(mode.subtitle)."]
        var lastFetchedURL: String?
        var fetchedURLSet: Set<String> = []
        var cachedSandboxOutput: String?

        let effectiveDepth = mode == .fast ? min(maxDepth, 3) : maxDepth
        let sandboxInstructions: Int32 = mode == .deep ? 150_000_000 : 45_000_000
        let sandboxTimeMs: Int32 = mode == .deep ? 10_000 : 4_000

        while layers < effectiveDepth {
            if let unwrapped = unwrapStrictInlineLoadstring(from: current),
               unwrapped != current,
               !unwrapped.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty {
                layers += 1
                steps.append("Lớp \(layers): Gỡ vỏ bọc loadstring mã hóa chuỗi.")
                current = unwrapped.trimmingCharacters(in: .whitespacesAndNewlines)
                cachedSandboxOutput = nil
                continue
            }

            let isBareURL = current.range(of: #"^https?://\S+$"#, options: .regularExpression) != nil
            let isLoaderShell = current.count <= 6000
                && current.range(
                    of: #"(loadstring|load)\s*\([\s\S]*?(HttpGet|HttpGetAsync|request|http_request)|game\s*:\s*HttpGet"#,
                    options: [.regularExpression, .caseInsensitive]
                ) != nil

            let urls = uniqueMatches(pattern: #"https?://[^\s"'<>)\]]+"#, in: current)
                .map { normalizeToRawURL($0) }

            if (isBareURL || isLoaderShell),
               let nextURL = urls.first(where: { !fetchedURLSet.contains($0) }) {
                fetchedURLSet.insert(nextURL)
                let fetched = try await fetchSource(from: nextURL, config: config)
                layers += 1
                lastFetchedURL = nextURL
                let hostName = URL(string: nextURL)?.host ?? "URL"
                steps.append("Lớp \(layers): Tải nguồn từ \(hostName) (\(fetched.count) ký tự).")
                current = fetched.trimmingCharacters(in: .whitespacesAndNewlines)
                cachedSandboxOutput = nil
                continue
            }

            // Chỉ dùng Sandbox để bóc tiếp tầng động ở chế độ Kĩ lưỡng & Chuyên sâu
            if mode != .fast {
                let quickReport = analyzePayload(current)
                if quickReport.isVMObfuscated {
                    let sbOut = await Task.detached(priority: .userInitiated) {
                        runSandboxWithLuauFallback(
                            current,
                            maxInstructions: sandboxInstructions,
                            maxTimeMs: sandboxTimeMs
                        )
                    }.value
                    cachedSandboxOutput = sbOut

                    if let unpacked = extractBetweenMarkers(
                        in: sbOut,
                        start: "-- <<<RBX_UNPACKED_START>>>\n",
                        end: "\n-- <<<RBX_UNPACKED_END>>>"
                    ) {
                        let trimmedUnpacked = unpacked.trimmingCharacters(in: .whitespacesAndNewlines)
                        let isMockDummy = trimmedUnpacked.contains("return setmetatable({}, { __index = function()")
                        if !trimmedUnpacked.isEmpty && !isMockDummy && trimmedUnpacked != current && trimmedUnpacked.count >= 12 {
                            layers += 1
                            steps.append("Lớp \(layers): Lua Sandbox bóc trực tiếp tầng loadstring động (\(trimmedUnpacked.count) ký tự).")
                            current = trimmedUnpacked
                            cachedSandboxOutput = nil
                            continue
                        }
                    }

                    let hiddenRuntimeURLs = extractMarkedURLs(in: sbOut).map { normalizeToRawURL($0) }
                    if mode == .deep,
                       current.count <= 180_000,
                       let hiddenURL = hiddenRuntimeURLs.first(where: { !fetchedURLSet.contains($0) }) {
                        fetchedURLSet.insert(hiddenURL)
                        if let fetched = try? await fetchSource(from: hiddenURL, config: config),
                           fetched.count >= 16 {
                            layers += 1
                            lastFetchedURL = hiddenURL
                            let hostName = URL(string: hiddenURL)?.host ?? "URL ẩn"
                            steps.append("Lớp \(layers): Tự tải URL tầng 2 từ Sandbox (\(hostName), \(fetched.count) ký tự).")
                            current = fetched.trimmingCharacters(in: .whitespacesAndNewlines)
                            cachedSandboxOutput = nil
                            continue
                        }
                    }
                }
            }

            break
        }

        if layers == 0 {
            steps.append("Giữ nguyên mã nguồn hiện tại làm bản local.")
        }

        var report = analyzePayload(current)
        let header = """
        -- Extracted to Local Luau (.lua)
        -- Engine: RBX Local v3.1 | Mode: \(mode.rawValue)
        -- Layers unwrapped: \(layers) | Size: \(current.count) chars | SHA-256: \(report.sha256Short)
        -- Detector: \(report.obfuscatorName)
        """

        let rawWithHeader = header + "\n\n" + current
        let precomputedSandbox = cachedSandboxOutput

        let deepOutput: (formatted: String, extraSteps: [String], locals: [String], runtimeURLs: [String]) =
            await Task.detached(priority: .userInitiated) {
                // Luau thuần (không bị đóng gói VM)
                if !report.isVMObfuscated {
                    let cleaned = staticCleanLuau(current, decodeCharCalls: mode != .fast)
                    let beautified = cleaned.count <= 200_000 ? beautifyLuau(cleaned) : cleaned
                    let locals = extractLocalDeclarations(in: beautified)
                    return (header + "\n\n" + beautified, ["Đã gộp chuỗi & tách dòng chuẩn Luau local."], locals, [])
                }

                // CHẾ ĐỘ 1: NHANH (làm sạch tĩnh + tách dòng chuẩn ngay lập tức, không chạy Sandbox)
                if mode == .fast {
                    let sample = String(current.prefix(45_000))
                    let cleaned = staticCleanLuau(sample, decodeCharCalls: true)
                    let foundURLs = uniqueMatches(pattern: #"https?://[^\s"'<>)\]]+"#, in: cleaned)
                    var out = header + "\n\n"
                    if !foundURLs.isEmpty {
                        out += "-- URL phát hiện sau khi gộp chuỗi:\nlocal DETECTED_URLS = {\n"
                        for u in foundURLs { out += "    \"\(escapeForLuaDoubleQuote(u))\",\n" }
                        out += "}\n\n"
                    }
                    out += "-- ==========================================================\n"
                    out += "-- MÃ NGUỒN ĐÃ GỘP CHUỖI & TÁCH DÒNG (CHẾ ĐỘ NHANH)\n"
                    out += "-- ==========================================================\n"
                    out += beautifyLuau(cleaned)
                    if current.count > 45_000 {
                        out += "\n\n-- ... (Còn \(current.count - 45_000) ký tự phía sau — chuyển sang Kĩ lưỡng/Chuyên sâu để phân tích toàn file) ..."
                    }
                    let locals = extractLocalDeclarations(in: out)
                    return (out, ["Chế độ Nhanh: Gộp chuỗi \"..\", giải mã ASCII & tách dòng hoàn tất."], locals, foundURLs)
                }

                // CHẾ ĐỘ 2 (KĨ LƯỠNG) & CHẾ ĐỘ 3 (CHUYÊN SÂU)
                var extraNotes: [String] = []
                let sandboxText = precomputedSandbox
                    ?? runSandboxWithLuauFallback(
                        current,
                        maxInstructions: sandboxInstructions,
                        maxTimeMs: sandboxTimeMs
                    )
                let cleanedSandbox = stripInternalMarkers(from: sandboxText)
                let sandboxWorked = sandboxText.hasPrefix("-- [SANDBOX_OK]")
                let isLuauOnlySyntax = sandboxText.hasPrefix("-- [SANDBOX_SYNTAX_FALLBACK]")

                var combined = header + "\n\n"

                // Tiền xử lý tĩnh phần đầu để gộp chuỗi "a".."b", giải mã string.char(...) & lộ URL ẩn
                let staticLimit = mode == .deep ? 95_000 : 45_000
                let staticSample = staticCleanLuau(String(current.prefix(staticLimit)), decodeCharCalls: true)
                let staticURLs = uniqueMatches(pattern: #"https?://[^\s"'<>)\]]+"#, in: staticSample)

                if !staticURLs.isEmpty {
                    combined += "-- ==========================================================\n"
                    combined += "-- [0] URL / ENDPOINT LỘ RA SAU KHI GỘP CHUỖI (\(staticURLs.count))\n"
                    combined += "-- ==========================================================\n"
                    combined += "local STATIC_DECODED_URLS = {\n"
                    for u in staticURLs {
                        combined += "    \"\(escapeForLuaDoubleQuote(u))\",\n"
                    }
                    combined += "}\n\n"
                    extraNotes.append("Gộp chuỗi \"..\": Phát hiện \(staticURLs.count) URL ẩn trong phần vỏ loader.")
                }

                if sandboxWorked {
                    extraNotes.append("Lua 5.1 Sandbox (\(mode.rawValue)): Chạy giả lập và trích xuất luồng local thành công.")
                    combined += cleanedSandbox + "\n"
                } else if isLuauOnlySyntax {
                    extraNotes.append("File dùng cú pháp Luau sâu (như buffer/type annotation) — đã gộp chuỗi & tách dòng tĩnh.")
                    combined += cleanedSandbox + "\n"
                } else {
                    extraNotes.append("Lua 5.1 Sandbox dừng ở ngưỡng \(sandboxTimeMs / 1000)s — đã giữ lại dữ liệu bắt được.")
                    combined += cleanedSandbox + "\n"
                }

                if report.obfuscatorName.contains("MoonSec") {
                    let bindings = extractMoonSecEnvBindings(current)
                    if !bindings.isEmpty {
                        extraNotes.append("MoonSec V3: Khôi phục \(bindings.count) khai báo local môi trường.")
                        combined += "\n-- ==========================================================\n"
                        combined += "-- [5] KHAI BÁO LOCAL MÔI TRƯỜNG (MOONSEC V3)\n"
                        combined += "-- ==========================================================\n"
                        for b in bindings {
                            combined += "local \(b.cleanLocalName) = \(b.luauExpression) -- alias: _.\(b.alias)\n"
                        }
                    }

                    let payloadResult = decodeFullMoonSecUTF8Constants(
                        current,
                        maxStrings: mode == .deep ? 1200 : 400
                    )
                    let uniqueExtra = payloadResult.constants.filter {
                        !cleanedSandbox.contains("\"\(escapeForLuaDoubleQuote($0))\"")
                    }
                    if !uniqueExtra.isEmpty {
                        extraNotes.append("MoonSec V3 UTF-8: Giải mã khối payload (h mod 256 = \(payloadResult.key)), tách \(uniqueExtra.count) chuỗi.")
                        combined += formatCategorizedLocalConstants(uniqueExtra)
                    }
                } else {
                    // Với các VM khác (VxezeStudio / Luau Buffer VM / Custom): hiển thị bản đã gộp chuỗi + tách dòng sạch
                    combined += "\n-- ==========================================================\n"
                    combined += "-- MÃ NGUỒN ĐÃ GỘP CHUỖI \"..\", GIẢI MÃ ASCII & TÁCH DÒNG\n"
                    combined += "-- ==========================================================\n"
                    combined += beautifyLuau(staticSample)
                    if current.count > staticLimit {
                        combined += "\n\n-- ... (Còn \(current.count - staticLimit) ký tự phía sau — tắt Tách dòng để lấy bản thô 100%) ..."
                    }
                    extraNotes.append("Đã làm sạch: gộp chuỗi \"..\", giải mã string.char & tách dòng thông minh theo từ khóa.")
                }

                let allRuntimeURLs = uniqueMatches(pattern: #"https?://[^\s"'<>)\]]+"#, in: combined)
                let locals = extractLocalDeclarations(in: String(combined.prefix(120_000)))
                return (combined, extraNotes, locals, allRuntimeURLs)
            }.value

        steps.append(contentsOf: deepOutput.extraSteps)

        if !deepOutput.runtimeURLs.isEmpty {
            let mergedURLs = uniqueOrdered(report.hiddenURLs + deepOutput.runtimeURLs)
            var mergedWarnings = report.warnings
            if mergedURLs.contains(where: { $0.contains("vxezestudio") || $0.contains("/signal") || $0.contains("webhook") })
                && !mergedWarnings.contains(where: { $0.contains("tín hiệu") }) {
                mergedWarnings.append("Phát hiện đường dẫn gửi tín hiệu/telemetry ẩn bên trong script (\(mergedURLs.first ?? "")).")
            }
            report = ObfuscationReport(
                obfuscatorName: report.obfuscatorName,
                isVMObfuscated: report.isVMObfuscated,
                entropy: report.entropy,
                sha256Short: report.sha256Short,
                isMobileFriendly: report.isMobileFriendly,
                mobileAssessment: report.mobileAssessment,
                hiddenURLs: mergedURLs,
                warnings: mergedWarnings
            )
        }

        let filename = makeSuggestedFilename(from: lastFetchedURL)

        return LocalExtractionResult(
            rawLocalCode: rawWithHeader,
            formattedLocalCode: deepOutput.formatted,
            layersUnwrapped: layers,
            stepLog: steps,
            localDeclarations: deepOutput.locals,
            report: report,
            suggestedFilename: filename
        )
    }

    // MARK: - Static Cleaner (String Folding + string.char + Escape Decode)

    static func staticCleanLuau(_ code: String, decodeCharCalls: Bool) -> String {
        var cleaned = decodeSafeEscapedLiteralsInPlace(code)
        cleaned = foldStringConcatenations(cleaned)
        if decodeCharCalls {
            cleaned = decodeStringCharLiterals(cleaned)
            cleaned = foldStringConcatenations(cleaned)
        }
        return cleaned
    }

    /// Gộp các chuỗi bị băm nhỏ bằng toán tử nối "a".."b".."c" -> "abc"
    static func foldStringConcatenations(_ code: String) -> String {
        guard code.count <= 300_000 else { return code }
        var s = code
        guard let dqRegex = try? NSRegularExpression(
            pattern: ##""([^"\\\r\n]*)"\s*\.\.\s*"([^"\\\r\n]*)""##,
            options: []
        ), let sqRegex = try? NSRegularExpression(
            pattern: ##"'([^'\\\r\n]*)'\s*\.\.\s*'([^'\\\r\n]*)'"##,
            options: []
        ) else {
            return s
        }

        for _ in 0..<12 {
            let before = s
            s = dqRegex.stringByReplacingMatches(in: s, range: NSRange(s.startIndex..., in: s), withTemplate: "\"$1$2\"")
            s = sqRegex.stringByReplacingMatches(in: s, range: NSRange(s.startIndex..., in: s), withTemplate: "'$1$2'")
            if s == before { break }
        }
        return s
    }

    /// Giải mã các lời gọi hằng string.char(116,97,98,108,101) -> "table"
    static func decodeStringCharLiterals(_ code: String) -> String {
        guard code.count <= 300_000 else { return code }
        guard let regex = try? NSRegularExpression(
            pattern: #"\bstring\s*\.\s*char\s*\(\s*(\d+(?:\s*,\s*\d+){2,})\s*\)"#,
            options: []
        ) else {
            return code
        }

        let nsText = NSMutableString(string: code)
        let matches = regex.matches(in: code, range: NSRange(location: 0, length: nsText.length))
        for m in matches.reversed() {
            let numsStr = nsText.substring(with: m.range(at: 1))
            let bytes = numsStr.split(separator: ",").compactMap {
                UInt8($0.trimmingCharacters(in: .whitespacesAndNewlines))
            }
            guard bytes.count >= 3,
                  bytes.allSatisfy({ $0 >= 32 && $0 <= 126 && $0 != 34 && $0 != 92 }),
                  let plain = String(bytes: bytes, encoding: .ascii) else {
                continue
            }
            nsText.replaceCharacters(in: m.range, with: "\"\(plain)\"")
        }
        return nsText as String
    }

    // MARK: - Universal Smart Fetcher

    static func fetchSource(from urlString: String, config: PrivateFetchConfig) async throws -> String {
        let normalizedString = normalizeToRawURL(urlString)
        guard let url = URL(string: normalizedString) else { throw URLError(.badURL) }

        let primaryUA = config.userAgent.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty
            ? "Roblox/WinInet"
            : config.userAgent.trimmingCharacters(in: .whitespacesAndNewlines)

        let fallbackUAs = uniqueOrdered([
            primaryUA,
            "Mozilla/5.0 (iPhone; CPU iPhone OS 18_0 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/18.0 Mobile/15E148 Safari/604.1",
            "curl/8.7.1"
        ])

        var lastStatusCode = 0
        var lastText = ""

        for (attempt, ua) in fallbackUAs.enumerated() {
            let (text, statusCode) = try await performHTTPGet(url: url, userAgent: ua, config: config)
            lastStatusCode = statusCode
            lastText = text

            let isBlockedOrChallenge = statusCode == 403 || statusCode == 406 || statusCode == 429
                || looksLikeCloudflareChallenge(text)

            if (200...299).contains(statusCode) && !looksLikeCloudflareChallenge(text) {
                if looksLikeHTMLDocument(text) {
                    if let extractedFromHTML = extractScriptFromHTML(text) { return extractedFromHTML }
                    if attempt < fallbackUAs.count - 1 { continue }
                    throw NSError(
                        domain: "UniversalFetch",
                        code: 415,
                        userInfo: [NSLocalizedDescriptionKey: "Link trả về trang HTML và không thấy loadstring bên trong. Hãy lấy link Raw hoặc dán trực tiếp mã script."]
                    )
                }
                return text
            }
            if !isBlockedOrChallenge { break }
        }

        if looksLikeCloudflareChallenge(lastText) {
            throw NSError(
                domain: "UniversalFetch",
                code: 403,
                userInfo: [NSLocalizedDescriptionKey: "Máy chủ bật tường lửa Cloudflare / Key System, chặn tải trực tiếp. Hãy mở link bằng Safari để copy script rồi dán vào app."]
            )
        }
        if lastStatusCode == 401 || lastStatusCode == 403 {
            throw NSError(
                domain: "UniversalFetch",
                code: lastStatusCode,
                userInfo: [NSLocalizedDescriptionKey: "Lỗi \(lastStatusCode): Nguồn bị khóa quyền truy cập. Nếu là GitHub Private, nhập Token ở tab Private Auth."]
            )
        }
        if lastStatusCode == 404 {
            throw NSError(
                domain: "UniversalFetch",
                code: 404,
                userInfo: [NSLocalizedDescriptionKey: "Lỗi 404: Link đã chết hoặc file bị xóa."]
            )
        }
        throw NSError(
            domain: "UniversalFetch",
            code: lastStatusCode,
            userInfo: [NSLocalizedDescriptionKey: "Máy chủ trả về mã lỗi HTTP \(lastStatusCode)."]
        )
    }

    private static func performHTTPGet(
        url: URL,
        userAgent: String,
        config: PrivateFetchConfig
    ) async throws -> (text: String, statusCode: Int) {
        var request = URLRequest(url: url)
        request.timeoutInterval = 20
        request.setValue(userAgent, forHTTPHeaderField: "User-Agent")
        request.setValue("*/*", forHTTPHeaderField: "Accept")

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
        let status = (response as? HTTPURLResponse)?.statusCode ?? 200
        let text = String(data: data, encoding: .utf8) ?? String(data: data, encoding: .isoLatin1) ?? ""
        return (text, status)
    }

    private static func looksLikeHTMLDocument(_ text: String) -> Bool {
        let head = text.prefix(600).trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
        return head.hasPrefix("<!doctype html") || head.hasPrefix("<html") || head.contains("<head>") || head.contains("<body")
    }

    private static func looksLikeCloudflareChallenge(_ text: String) -> Bool {
        let head = text.prefix(2500).lowercased()
        return head.contains("just a moment...")
            || head.contains("cf-browser-verification")
            || head.contains("attention required! | cloudflare")
            || head.contains("challenge-platform")
    }

    private static func extractScriptFromHTML(_ html: String) -> String? {
        let decoded = unescapeHTMLEntities(html)
        if let ls = firstFullMatch(
            pattern: #"loadstring\s*\(\s*game\s*:\s*HttpGet(?:Async)?\s*\(\s*["']https?://[^"']+["'][^)]*\)\s*\)\s*\(\s*\)"#,
            in: decoded
        ) {
            return ls
        }
        let tagPatterns = [
            #"<textarea[^>]*>([\s\S]+?)</textarea>"#,
            #"<pre[^>]*><code[^>]*>([\s\S]+?)</code></pre>"#,
            #"<pre[^>]*>([\s\S]+?)</pre>"#
        ]
        for pat in tagPatterns {
            if let regex = try? NSRegularExpression(pattern: pat, options: [.caseInsensitive]) {
                let ns = decoded as NSString
                for m in regex.matches(in: decoded, range: NSRange(location: 0, length: ns.length)) where m.numberOfRanges > 1 {
                    let candidate = stripHTMLTags(ns.substring(with: m.range(at: 1)))
                        .trimmingCharacters(in: .whitespacesAndNewlines)
                    if candidate.count >= 16,
                       candidate.range(of: #"\b(loadstring|HttpGet|local\s+\w+|function\s*\(|game:GetService)\b"#, options: .regularExpression) != nil {
                        return candidate
                    }
                }
            }
        }
        return nil
    }

    private static func unescapeHTMLEntities(_ s: String) -> String {
        s.replacingOccurrences(of: "&quot;", with: "\"")
            .replacingOccurrences(of: "&#34;", with: "\"")
            .replacingOccurrences(of: "&#39;", with: "'")
            .replacingOccurrences(of: "&#x27;", with: "'")
            .replacingOccurrences(of: "&apos;", with: "'")
            .replacingOccurrences(of: "&lt;", with: "<")
            .replacingOccurrences(of: "&gt;", with: ">")
            .replacingOccurrences(of: "&amp;", with: "&")
    }

    private static func stripHTMLTags(_ s: String) -> String {
        s.replacingOccurrences(of: #"<[^>]+>"#, with: "", options: .regularExpression)
    }

    // MARK: - Sandbox Runner + Luau-to-Lua5.1 Preprocessor

    private static func runSandboxWithLuauFallback(_ code: String, maxInstructions: Int32, maxTimeMs: Int32) -> String {
        var result = runLuaSandbox(code, maxInstructions: maxInstructions, maxTimeMs: maxTimeMs)
        if result.hasPrefix("-- [SANDBOX_SYNTAX_FALLBACK]") {
            let transpiled = transpileBasicLuauToLua51(code)
            if transpiled != code {
                let retry = runLuaSandbox(transpiled, maxInstructions: maxInstructions, maxTimeMs: maxTimeMs)
                if !retry.hasPrefix("-- [SANDBOX_SYNTAX_FALLBACK]") {
                    result = retry
                }
            }
        }
        return result
    }

    private static func runLuaSandbox(_ code: String, maxInstructions: Int32, maxTimeMs: Int32) -> String {
        code.withCString { cStr in
            guard let ptr = run_lua_sandbox_deobfuscator(cStr, maxInstructions, maxTimeMs) else {
                return "-- [SANDBOX_ERROR] Không khởi tạo được bộ nhớ Lua 5.1."
            }
            defer { free_lua_sandbox_result(ptr) }
            return String(cString: ptr)
        }
    }

    /// Chuyển cú pháp Luau (1_000, 0b1010, +=, -=, và biểu thức "= if ... then ... else ...") sang Lua 5.1
    private static func transpileBasicLuauToLua51(_ code: String) -> String {
        guard code.count <= 1_500_000 else { return code }
        var s = code

        if let numRegex = try? NSRegularExpression(pattern: #"\b(\d+)_(\d+)\b"#, options: []) {
            for _ in 0..<4 {
                let next = numRegex.stringByReplacingMatches(in: s, range: NSRange(s.startIndex..., in: s), withTemplate: "$1$2")
                if next == s { break }
                s = next
            }
        }

        if let binRegex = try? NSRegularExpression(pattern: #"\b0[bB]([01]+)\b"#, options: []) {
            let ns = NSMutableString(string: s)
            for m in binRegex.matches(in: s, range: NSRange(location: 0, length: ns.length)).reversed() {
                if let val = UInt64(ns.substring(with: m.range(at: 1)), radix: 2) {
                    ns.replaceCharacters(in: m.range, with: String(val))
                }
            }
            s = ns as String
        }

        // Chuyển biểu thức nội tuyến Luau: "= if A then B else C" -> "= (function() if A then return B else return C end end)()"
        if let ifExprRegex = try? NSRegularExpression(
            pattern: #"(=\s*)if\s+([^\r\n;]+?)\s+then\s+([^\r\n;]+?)\s+else\s+([^\r\n;]+?)(?=\s+(?:local|if|for|while|return|end|elseif|else|function)\b|[;\r\n]|$)"#,
            options: []
        ) {
            s = ifExprRegex.stringByReplacingMatches(
                in: s,
                range: NSRange(s.startIndex..., in: s),
                withTemplate: "$1(function() if $2 then return $3 else return $4 end end)()"
            )
        }

        let replacements: [(String, String)] = [
            (#"\b([A-Za-z_][A-Za-z0-9_]*(?:\[[^\]]+\])?)\s*\+=\s*"#, "$1 = $1 + "),
            (#"\b([A-Za-z_][A-Za-z0-9_]*(?:\[[^\]]+\])?)\s*-=\s*"#, "$1 = $1 - "),
            (#"\b([A-Za-z_][A-Za-z0-9_]*(?:\[[^\]]+\])?)\s*\*=\s*"#, "$1 = $1 * "),
            (#"\b([A-Za-z_][A-Za-z0-9_]*(?:\[[^\]]+\])?)\s*/=\s*"#, "$1 = $1 / "),
            (#"\b([A-Za-z_][A-Za-z0-9_]*(?:\[[^\]]+\])?)\s*\.\.=\s*"#, "$1 = $1 .. ")
        ]
        for (pattern, template) in replacements {
            if let regex = try? NSRegularExpression(pattern: pattern, options: []) {
                s = regex.stringByReplacingMatches(in: s, range: NSRange(s.startIndex..., in: s), withTemplate: template)
            }
        }
        return s
    }

    private static func extractBetweenMarkers(in text: String, start: String, end: String) -> String? {
        guard let sRange = text.range(of: start),
              let eRange = text.range(of: end, range: sRange.upperBound..<text.endIndex) else {
            return nil
        }
        return String(text[sRange.upperBound..<eRange.lowerBound])
    }

    private static func extractMarkedURLs(in text: String) -> [String] {
        var urls: [String] = []
        for line in text.components(separatedBy: .newlines) where line.hasPrefix("-- <<<RBX_URL>>>") {
            let u = String(line.dropFirst("-- <<<RBX_URL>>>".count)).trimmingCharacters(in: .whitespacesAndNewlines)
            if !u.isEmpty { urls.append(u) }
        }
        return uniqueOrdered(urls)
    }

    private static func stripInternalMarkers(from text: String) -> String {
        var cleaned = text
        if let sRange = cleaned.range(of: "-- <<<RBX_UNPACKED_START>>>"),
           let eRange = cleaned.range(of: "-- <<<RBX_UNPACKED_END>>>", range: sRange.upperBound..<cleaned.endIndex) {
            cleaned.removeSubrange(sRange.lowerBound..<eRange.upperBound)
        }
        return cleaned.components(separatedBy: .newlines)
            .filter { !$0.hasPrefix("-- <<<RBX_URL>>>") }
            .joined(separator: "\n")
    }

    // MARK: - Payload Analyzer

    static func analyzePayload(_ rawCode: String) -> ObfuscationReport {
        var warnings: [String] = []

        let entropy = shannonEntropy(rawCode)
        let digest = SHA256.hash(data: Data(rawCode.utf8))
        let sha256Short = digest.prefix(8).map { String(format: "%02x", $0) }.joined()

        let foldedPreview = foldStringConcatenations(decodeSafeEscapedLiteralsInPlace(String(rawCode.prefix(40_000))))

        let vmSignatures: [(String, String)] = [
            ("MoonSec V3", #"MoonSec|moonsec"#),
            ("Luarmor Loader / VM", #"luarmor\.net|LRM_|superflow_bytecode"#),
            ("Luraph Obfuscator", #"LPH_|LPH\?|luraph|This file was protected using Luraph"#),
            ("VxezeStudio / Luau Buffer VM", #"vxezestudio|offline-obf|_VKs\s*=\s*getfenv"#),
            ("Prometheus Obfuscator", #"Prometheus"#),
            ("IronBrew / PSU VM", #"IronBrew|PSU_MAX"#)
        ]

        var detectedName = "Luau thuần (dạng local đọc được)"
        var isVM = false
        for (name, regex) in vmSignatures {
            if foldedPreview.range(of: regex, options: [.regularExpression, .caseInsensitive]) != nil {
                detectedName = name
                isVM = true
                break
            }
        }

        if !isVM {
            let escapedCount = countMatches(pattern: #"\\\d{2,3}"#, in: String(rawCode.prefix(20_000)))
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
            warnings.append("Phát hiện \(detectedName). Chọn chế độ Kĩ lưỡng/Chuyên sâu để gộp chuỗi, tách dòng & soi URL ẩn.")
        }

        let hiddenURLs = uniqueMatches(pattern: #"https?://[^\s"'<>)\]]+"#, in: foldedPreview)

        if foldedPreview.range(of: #"discord(app)?\.com/api/webhooks"#, options: [.regularExpression, .caseInsensitive]) != nil {
            warnings.append("Phát hiện Discord Webhook bên trong mã nguồn.")
        }
        if foldedPreview.range(of: #"offline-obf/signal|vxezestudio"#, options: [.regularExpression, .caseInsensitive]) != nil {
            warnings.append("Script có cơ chế chống hook (Anti-Tamper) và gửi tín hiệu ra ngoài khi kiểm tra môi trường.")
        }

        let usesPCOnly = foldedPreview.range(
            of: #"\b(mouse1click|mouse1press|mouse2click|keypress|keyrelease|rconsoleprint)\b"#,
            options: .regularExpression
        ) != nil
        if usesPCOnly {
            warnings.append("Có hàm chuột/phím PC (mouse1click/keypress) — có thể lỗi trên iOS.")
        }

        let assessment = usesPCOnly
            ? "Cảnh báo: Có hàm chỉ dành cho PC"
            : (isVM ? "Đã lọc & tách cấu trúc (\(detectedName))" : "Luau local sạch, sẵn sàng dùng trên Mobile")

        return ObfuscationReport(
            obfuscatorName: detectedName,
            isVMObfuscated: isVM,
            entropy: entropy,
            sha256Short: sha256Short,
            isMobileFriendly: !usesPCOnly,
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
            masked = regex.stringByReplacingMatches(in: masked, range: NSRange(masked.startIndex..., in: masked), withTemplate: "$1••••••••$3")
        }
        if let regex = try? NSRegularExpression(pattern: patterns[1], options: []) {
            masked = regex.stringByReplacingMatches(in: masked, range: NSRange(masked.startIndex..., in: masked), withTemplate: "ghp_••••••••")
        }
        if let regex = try? NSRegularExpression(pattern: patterns[2], options: .caseInsensitive) {
            masked = regex.stringByReplacingMatches(in: masked, range: NSRange(masked.startIndex..., in: masked), withTemplate: "$1••••••")
        }
        return masked
    }

    // MARK: - MoonSec V3 Full UTF-8 Decoder

    private static func decodeFullMoonSecUTF8Constants(_ code: String, maxStrings: Int) -> (key: Int, constants: [String]) {
        guard let bigPayload = findLargestMoonSecCipherString(in: code) else { return (0, []) }
        let encodedSample = unescapeLuaStringToBytes(String(bigPayload.prefix(16_000)))
        guard encodedSample.count >= 64 else { return (0, []) }

        var topScore = -1
        var winningKey = 0
        for candidateKey in 0..<256 {
            if let trial = decodeMoonSecCipher(key: candidateKey, encodedBytes: encodedSample) {
                let score = scoreDecodedLuaBuffer(trial)
                if score > topScore {
                    topScore = score
                    winningKey = candidateKey
                }
            }
        }

        let encodedFull = unescapeLuaStringToBytes(bigPayload)
        guard let decodedFull = decodeMoonSecCipher(key: winningKey, encodedBytes: encodedFull) else {
            return (winningKey, [])
        }
        return (winningKey, extractUTF8Constants(from: decodedFull, limit: maxStrings))
    }

    private static func formatCategorizedLocalConstants(_ constants: [String]) -> String {
        var urls: [String] = []
        var servicesAndAPIs: [String] = []
        var features: [String] = []

        let apiHints = [
            "Service", "Player", "Workspace", "workspace", "ReplicatedStorage",
            "Remote", "Humanoid", "CFrame", "Vector", "UDim", "ScreenGui",
            "ImageButton", "TextButton", "UICorner", "Tween", "InputBegan",
            "loadstring", "HttpGet", "CoreGui", "Lighting", "VirtualUser",
            "Teleport", "Equip", "ESP", "Quest", "Skill", "Position"
        ]

        for c in constants {
            if c.hasPrefix("http://") || c.hasPrefix("https://") {
                urls.append(c)
            } else if apiHints.contains(where: { c.contains($0) }) && !c.contains(" ") {
                servicesAndAPIs.append(c)
            } else {
                features.append(c)
            }
        }

        var out = "\n-- ==========================================================\n"
        out += "-- [6] CHUỖI UTF-8 TIẾNG VIỆT & TÍNH NĂNG BỔ SUNG (\(constants.count))\n"
        out += "-- ==========================================================\n"

        if !urls.isEmpty {
            out += "local DECODED_URLS = {\n"
            for u in urls { out += "    \"\(escapeForLuaDoubleQuote(u))\",\n" }
            out += "}\n\n"
        }
        if !servicesAndAPIs.isEmpty {
            out += "local DECODED_ROBLOX_APIS = {\n"
            for a in servicesAndAPIs { out += "    \"\(escapeForLuaDoubleQuote(a))\",\n" }
            out += "}\n\n"
        }
        out += "local DECODED_FEATURES_AND_UI = {\n"
        for f in features { out += "    \"\(escapeForLuaDoubleQuote(f))\",\n" }
        out += "}\n"
        return out
    }

    private static func findLargestMoonSecCipherString(in code: String) -> String? {
        guard let regex = try? NSRegularExpression(
            pattern: #"=\s*[A-Za-z_]\w*\s*\(\s*[A-Za-z_]\w*\s*,\s*""#,
            options: []
        ) else { return nil }

        let prefixStr = String(code.prefix(min(code.count, 100_000)))
        let nsPrefix = prefixStr as NSString
        let matches = regex.matches(in: prefixStr, range: NSRange(location: 0, length: nsPrefix.length))

        var bestString: String?
        let utf8 = Array(code.utf8)

        for match in matches {
            let startOffset = match.range.location + match.range.length
            guard startOffset < utf8.count else { continue }
            var i = startOffset
            var escaped = false
            while i < utf8.count {
                let b = utf8[i]
                if escaped { escaped = false }
                else if b == 92 { escaped = true }
                else if b == 34 { break }
                i += 1
            }
            let length = i - startOffset
            if length > (bestString?.utf8.count ?? 64) {
                let slice = Array(utf8[startOffset..<min(i, startOffset + 1_400_000)])
                if let str = String(bytes: slice, encoding: .utf8) ?? String(bytes: slice, encoding: .isoLatin1) {
                    bestString = str
                }
            }
        }
        return bestString
    }

    private static func extractUTF8Constants(from bytes: [UInt8], limit: Int) -> [String] {
        var results: [String] = []
        var seen: Set<String> = []
        var current: [UInt8] = []
        var i = 0

        func flush() {
            defer { current.removeAll(keepingCapacity: true) }
            guard current.count >= 4, current.count <= 240 else { return }
            guard let str = String(bytes: current, encoding: .utf8)?
                .trimmingCharacters(in: .whitespacesAndNewlines),
                  str.count >= 4 else { return }

            let letterCount = str.unicodeScalars.filter { CharacterSet.letters.contains($0) }.count
            guard letterCount >= 3, Double(letterCount) / Double(str.count) >= 0.48 else { return }

            if !seen.contains(str) {
                seen.insert(str)
                results.append(str)
            }
        }

        while i < bytes.count && results.count < limit {
            let b = bytes[i]
            if b >= 32 && b <= 126 {
                current.append(b); i += 1
            } else if (b & 0xE0) == 0xC0 && b >= 0xC2 && i + 1 < bytes.count && (bytes[i + 1] & 0xC0) == 0x80 {
                current.append(b); current.append(bytes[i + 1]); i += 2
            } else if (b & 0xF0) == 0xE0 && i + 2 < bytes.count
                        && (bytes[i + 1] & 0xC0) == 0x80 && (bytes[i + 2] & 0xC0) == 0x80
                        && !(b == 0xE0 && bytes[i + 1] < 0xA0) {
                current.append(b); current.append(bytes[i + 1]); current.append(bytes[i + 2]); i += 3
            } else {
                flush(); i += 1
            }
        }
        flush()
        return results
    }

    private static func scoreDecodedLuaBuffer(_ bytes: [UInt8]) -> Int {
        var score = 0
        var runLength = 0
        var currentRun: [UInt8] = []
        let keywords = [
            "game", "Players", "Workspace", "LocalPlayer", "GetService",
            "HttpGet", "ReplicatedStorage", "Humanoid", "CoreGui", "Instance",
            "CFrame", "Vector3", "Tween", "http", "Script", "Auto", "Island"
        ]

        func flushRun() {
            if runLength >= 4 {
                score += runLength
                if let s = String(bytes: currentRun, encoding: .ascii) {
                    for kw in keywords where s.contains(kw) { score += 80 }
                }
            }
            runLength = 0
            currentRun.removeAll(keepingCapacity: true)
        }

        for b in bytes {
            if (b >= 48 && b <= 57) || (b >= 65 && b <= 90) || (b >= 97 && b <= 122)
                || b == 32 || b == 46 || b == 47 || b == 58 || b == 95 || b == 45 {
                runLength += 1
                currentRun.append(b)
            } else {
                flushRun()
            }
        }
        flushRun()
        return score
    }

    private static func extractMoonSecEnvBindings(_ code: String) -> [MoonSecBinding] {
        var result: [MoonSecBinding] = []
        var seenAliases: Set<String> = []
        var usedNames: Set<String> = []

        func register(_ list: [MoonSecBinding]) {
            for item in list {
                guard !seenAliases.contains(item.alias) else { continue }
                seenAliases.insert(item.alias)
                var name = item.cleanLocalName
                var idx = 2
                while usedNames.contains(name) {
                    name = "\(item.cleanLocalName)_\(idx)"
                    idx += 1
                }
                usedNames.insert(name)
                result.append(MoonSecBinding(alias: item.alias, luauExpression: item.luauExpression, cleanLocalName: name))
            }
        }

        let headerChunk = String(code.prefix(60_000))
        if let dLiteral = firstCapture(
            pattern: #"\b[A-Za-z_]\w*\s*=\s*"((?:\\(?:\d{1,3}|x[0-9a-fA-F]{2})){4,}[^"]*)""#,
            in: headerChunk
        ) {
            register(parseMoonSecEnvBytes(unescapeLuaStringToBytes(dLiteral)))
        }

        if let callRegex = try? NSRegularExpression(
            pattern: #"\b[A-Za-z_]\w*\s*\(\s*[A-Za-z_]\w*\s*\(\s*(-?\d+)\s*,\s*"((?:[^"\\]|\\.)+)"\s*\)\s*\)"#,
            options: []
        ) {
            let nsHeader = headerChunk as NSString
            for m in callRegex.matches(in: headerChunk, range: NSRange(location: 0, length: nsHeader.length)) {
                guard m.numberOfRanges >= 3,
                      let key = Int(nsHeader.substring(with: m.range(at: 1))) else { continue }
                let strLit = nsHeader.substring(with: m.range(at: 2))
                if let decoded = decodeMoonSecCipher(key: key, encodedBytes: unescapeLuaStringToBytes(strLit)) {
                    register(parseMoonSecEnvBytes(decoded))
                }
            }
        }
        return result
    }

    private static func decodeMoonSecCipher(key: Int, encodedBytes: [UInt8]) -> [UInt8]? {
        guard encodedBytes.count >= 18 else { return nil }
        var map = [Int](repeating: 0, count: 256)
        for idx in 0..<16 { map[Int(encodedBytes[idx])] = idx }

        var out: [UInt8] = []
        out.reserveCapacity((encodedBytes.count - 16) / 2)
        var rolling = ((key % 256) + 256) % 256
        let step = rolling
        var i = 16
        while i + 1 < encodedBytes.count {
            let val = (map[Int(encodedBytes[i])] * 16 + map[Int(encodedBytes[i + 1])] + rolling) & 0xFF
            out.append(UInt8(val))
            rolling = (rolling + step) & 0xFF
            i += 2
        }
        return out
    }

    private static func parseMoonSecEnvBytes(_ bytes: [UInt8]) -> [MoonSecBinding] {
        var bindings: [MoonSecBinding] = []
        var pos = 0

        while pos < bytes.count {
            let tag = bytes[pos]; pos += 1
            if tag == 5 { break }

            guard pos < bytes.count else { break }
            let nameLen = Int(bytes[pos]); pos += 1
            guard nameLen >= 0, pos + nameLen <= bytes.count else { break }
            let nameSlice = Array(bytes[pos..<(pos + nameLen)])
            pos += nameLen
            let nameStr = String(bytes: nameSlice, encoding: .utf8) ?? ""

            let expr: String
            let cleanName: String
            switch tag {
            case 2:
                expr = nameStr.isEmpty ? "0" : nameStr
                cleanName = "_num_\(bindings.count + 1)"
            case 3:
                expr = (nameSlice.count == 1 && nameSlice[0] == 0) ? "false" : "true"
                cleanName = "_flag_\(bindings.count + 1)"
            case 6:
                expr = "function(a, b) return _vm_call(8, nil, _vm_call, b, a) end"
                cleanName = sanitizeLuaIdent("_\(nameStr)", fallback: "_fn_\(bindings.count + 1)")
            case 4:
                expr = nameStr.isEmpty ? "_ENV" : nameStr
                cleanName = sanitizeLuaIdent("_\(nameStr)", fallback: "_global_\(bindings.count + 1)")
            case 0:
                guard pos < bytes.count else { return bindings }
                let propLen = Int(bytes[pos]); pos += 1
                guard propLen >= 0, pos + propLen <= bytes.count else { return bindings }
                let propSlice = Array(bytes[pos..<(pos + propLen)])
                pos += propLen
                let propStr = String(bytes: propSlice, encoding: .utf8) ?? ""
                expr = propStr.isEmpty ? nameStr : "\(nameStr).\(propStr)"
                cleanName = sanitizeLuaIdent("_\(nameStr)_\(propStr)", fallback: "_api_\(bindings.count + 1)")
            default:
                expr = "\"\(escapeForLuaDoubleQuote(nameStr))\""
                cleanName = "_const_\(bindings.count + 1)"
            }

            guard pos + 8 <= bytes.count else { break }
            let aliasSlice = Array(bytes[pos..<(pos + 8)])
            pos += 8
            if let alias = String(bytes: aliasSlice, encoding: .ascii),
               alias.range(of: #"^[A-Za-z_][A-Za-z0-9_]{7}$"#, options: .regularExpression) != nil {
                bindings.append(MoonSecBinding(alias: alias, luauExpression: expr, cleanLocalName: cleanName))
            }
        }
        return bindings
    }

    private static func unescapeLuaStringToBytes(_ raw: String) -> [UInt8] {
        let utf8 = Array(raw.utf8)
        var out: [UInt8] = []
        out.reserveCapacity(utf8.count)
        var i = 0
        while i < utf8.count {
            let b = utf8[i]
            if b == 92 && i + 1 < utf8.count {
                let next = utf8[i + 1]
                if next >= 48 && next <= 57 {
                    var val = 0, digits = 0, j = i + 1
                    while j < utf8.count && digits < 3 && utf8[j] >= 48 && utf8[j] <= 57 {
                        val = val * 10 + Int(utf8[j] - 48)
                        j += 1; digits += 1
                    }
                    out.append(UInt8(val & 0xFF))
                    i = j; continue
                } else if next == 120 && i + 3 < utf8.count {
                    if let hexStr = String(bytes: [utf8[i + 2], utf8[i + 3]], encoding: .ascii),
                       let val = UInt8(hexStr, radix: 16) {
                        out.append(val); i += 4; continue
                    }
                } else {
                    switch next {
                    case 110: out.append(10)
                    case 114: out.append(13)
                    case 116: out.append(9)
                    case 92: out.append(92)
                    case 34: out.append(34)
                    case 39: out.append(39)
                    default: out.append(next)
                    }
                    i += 2; continue
                }
            }
            out.append(b); i += 1
        }
        return out
    }

    private static func sanitizeLuaIdent(_ raw: String, fallback: String) -> String {
        let cleaned = raw.replacingOccurrences(of: #"[^A-Za-z0-9_]"#, with: "_", options: .regularExpression)
        guard !cleaned.isEmpty else { return fallback }
        if let first = cleaned.first, first.isNumber { return "_" + cleaned }
        return cleaned
    }

    private static func escapeForLuaDoubleQuote(_ s: String) -> String {
        s.replacingOccurrences(of: "\\", with: "\\\\")
            .replacingOccurrences(of: "\"", with: "\\\"")
            .replacingOccurrences(of: "\n", with: "\\n")
            .replacingOccurrences(of: "\r", with: "\\r")
    }

    // MARK: - Strict Wrapper Unwrappers & Smart Keyword-Aware Beautifier

    static func unwrapStrictInlineLoadstring(from text: String) -> String? {
        let trimmed = text.trimmingCharacters(in: .whitespacesAndNewlines)

        if let inner = firstCapture(
            pattern: #"^\s*(?:return\s+)?(?:loadstring|load)\s*\(\s*"([^"\r\n]+)"\s*\)\s*\(\s*\)\s*;?\s*$"#,
            in: trimmed
        ) ?? firstCapture(
            pattern: #"^\s*(?:return\s+)?(?:loadstring|load)\s*\(\s*'([^'\r\n]+)'\s*\)\s*\(\s*\)\s*;?\s*$"#,
            in: trimmed
        ) {
            if let decoded = decodeSingleEscapeString(inner), !decoded.isEmpty { return decoded }
            return inner
        }

        if let numsText = firstCapture(
            pattern: #"^\s*(?:return\s+)?(?:loadstring|load)\s*\(\s*string\s*\.\s*char\s*\(\s*([0-9,\s]+)\s*\)\s*\)\s*\(\s*\)\s*;?\s*$"#,
            in: trimmed
        ) {
            let nums = numsText.split(separator: ",").compactMap { UInt8($0.trimmingCharacters(in: .whitespacesAndNewlines)) }
            if nums.count >= 4, let decoded = String(bytes: nums, encoding: .utf8) { return decoded }
        }

        if let longBracket = firstCapture(
            pattern: #"^\s*(?:return\s+)?(?:loadstring|load)\s*\(\s*\[\[([\s\S]+?)\]\]\s*\)\s*\(\s*\)\s*;?\s*$"#,
            in: trimmed
        ) {
            return longBracket.trimmingCharacters(in: .whitespacesAndNewlines)
        }

        if let block = firstCapture(
            pattern: #"^\s*(?:return\s+)?(?:loadstring|load)\s*\(\s*table\s*\.\s*concat\s*\(\s*\{([\s\S]+?)\}\s*\)\s*\)\s*\(\s*\)\s*;?\s*$"#,
            in: trimmed
        ) {
            if let itemRegex = try? NSRegularExpression(pattern: #"["']([^"']*)["']"#, options: []) {
                let range = NSRange(block.startIndex..., in: block)
                let parts = itemRegex.matches(in: block, range: range).compactMap { m -> String? in
                    guard let r = Range(m.range(at: 1), in: block) else { return nil }
                    return String(block[r])
                }
                let joined = parts.joined()
                if joined.count >= 6 { return joined }
            }
        }
        return nil
    }

    static func decodeSafeEscapedLiteralsInPlace(_ code: String) -> String {
        guard code.count <= 250_000 else { return code }
        guard let regex = try? NSRegularExpression(
            pattern: ##"(["'])((?:\\(?:\d{1,3}|x[0-9a-fA-F]{2}))+)\1"##,
            options: []
        ) else { return code }

        let nsText = NSMutableString(string: code)
        for match in regex.matches(in: code, range: NSRange(location: 0, length: nsText.length)).reversed() {
            let quote = nsText.substring(with: match.range(at: 1))
            let escapedContent = nsText.substring(with: match.range(at: 2))
            guard let bytes = parseEscapedBytes(escapedContent), !bytes.isEmpty else { continue }
            let isSafe = bytes.allSatisfy { $0 >= 32 && $0 <= 126 && $0 != 34 && $0 != 39 && $0 != 92 }
            if isSafe, let plain = String(bytes: bytes, encoding: .ascii) {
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
        guard let regex = try? NSRegularExpression(pattern: #"\\(?:x([0-9a-fA-F]{2})|(\d{1,3}))"#, options: []) else {
            return nil
        }
        let ns = text as NSString
        let matches = regex.matches(in: text, range: NSRange(location: 0, length: ns.length))
        guard !matches.isEmpty else { return nil }
        var bytes: [UInt8] = []
        bytes.reserveCapacity(matches.count)
        for m in matches {
            if m.range(at: 1).location != NSNotFound {
                guard let val = UInt8(ns.substring(with: m.range(at: 1)), radix: 16) else { return nil }
                bytes.append(val)
            } else if m.range(at: 2).location != NSNotFound {
                guard let val = UInt8(ns.substring(with: m.range(at: 2))) else { return nil }
                bytes.append(val)
            }
        }
        return bytes
    }

    /// Định dạng & tách dòng thông minh theo từ khóa Lua (xử lý tốt cả file dùng Tab không có dấu `;`)
    static func beautifyLuau(_ code: String) -> String {
        let normalized = code.replacingOccurrences(of: "\r\n", with: "\n")
        let chars = Array(normalized)
        var out = ""
        out.reserveCapacity(chars.count + 1024)

        var inSingle = false
        var inDouble = false
        var inLineComment = false
        var inBlockString = false
        var escaped = false
        var lastSignificantChar: Character = "\n"

        func isIdentChar(_ c: Character) -> Bool {
            c.isLetter || c.isNumber || c == "_"
        }

        let breakBefore: Set<String> = ["local", "for", "while", "repeat", "elseif", "else", "end", "until", "return"]
        let breakAfter: Set<String> = ["then", "do", "repeat"]

        var i = 0
        while i < chars.count {
            let c = chars[i]

            if inBlockString {
                out.append(c)
                if c == "]" && i + 1 < chars.count && chars[i + 1] == "]" {
                    out.append("]")
                    inBlockString = false
                    lastSignificantChar = "]"
                    i += 2
                    continue
                }
                i += 1
                continue
            }

            if inLineComment {
                out.append(c)
                if c == "\n" {
                    inLineComment = false
                    lastSignificantChar = "\n"
                }
                i += 1
                continue
            }

            if inDouble {
                out.append(c)
                if escaped { escaped = false }
                else if c == "\\" { escaped = true }
                else if c == "\"" { inDouble = false; lastSignificantChar = "\"" }
                i += 1
                continue
            }

            if inSingle {
                out.append(c)
                if escaped { escaped = false }
                else if c == "\\" { escaped = true }
                else if c == "'" { inSingle = false; lastSignificantChar = "'" }
                i += 1
                continue
            }

            if c == "-" && i + 1 < chars.count && chars[i + 1] == "-" {
                if i + 3 < chars.count && chars[i + 2] == "[" && chars[i + 3] == "[" {
                    out.append("--[[")
                    inBlockString = true
                    i += 4
                    continue
                }
                inLineComment = true
                out.append("--")
                i += 2
                continue
            }

            if c == "[" && i + 1 < chars.count && chars[i + 1] == "[" {
                out.append("[[")
                inBlockString = true
                i += 2
                continue
            }

            if c == "\"" {
                inDouble = true; escaped = false; out.append(c); i += 1; continue
            }
            if c == "'" {
                inSingle = true; escaped = false; out.append(c); i += 1; continue
            }

            // Đổi Tab thành khoảng trắng chuẩn và gộp khoảng trắng thừa
            if c == "\t" || c == " " {
                if let last = out.last, last != " " && last != "\n" {
                    out.append(" ")
                }
                i += 1
                continue
            }

            if c == ";" {
                out.append("\n")
                lastSignificantChar = "\n"
                i += 1
                continue
            }

            // Nhận diện từ khóa Lua để tách dòng khi file không có dấu `;`
            if c.isLetter || c == "_" {
                var j = i
                while j < chars.count && isIdentChar(chars[j]) { j += 1 }
                let word = String(chars[i..<j])

                // Tránh tách dòng nếu "if" đứng sau "=" (biểu thức Luau) hoặc "else" nằm trong biểu thức ngắn
                let shouldBreakBefore: Bool
                if word == "if" {
                    shouldBreakBefore = lastSignificantChar != "=" && lastSignificantChar != "\n" && lastSignificantChar != "("
                } else {
                    shouldBreakBefore = breakBefore.contains(word) && lastSignificantChar != "\n"
                }

                if shouldBreakBefore {
                    out.append("\n")
                }

                out.append(word)

                if breakAfter.contains(word) && lastSignificantChar != "=" {
                    out.append("\n")
                    lastSignificantChar = "\n"
                } else {
                    lastSignificantChar = word.last ?? c
                }

                i = j
                continue
            }

            out.append(c)
            if c == "\n" { lastSignificantChar = "\n" }
            else { lastSignificantChar = c }
            i += 1
        }

        // Thụt lề chuẩn theo khối lệnh
        let lines = out.components(separatedBy: .newlines)
        var indent = 0
        var formatted: [String] = []
        formatted.reserveCapacity(lines.count)

        for rawLine in lines {
            let line = rawLine.trimmingCharacters(in: .whitespaces)
            if line.isEmpty { continue }

            let isDedenter = line.hasPrefix("end")
                || line.hasPrefix("elseif")
                || line.hasPrefix("else")
                || line.hasPrefix("until")
                || line.hasPrefix("}")
            if isDedenter {
                indent = max(0, indent - 1)
            }

            formatted.append(String(repeating: "    ", count: indent) + line)

            if !line.hasPrefix("--") {
                let hasOpenKeyword = line.range(of: #"\b(function|then|do|repeat)\b"#, options: .regularExpression) != nil
                let hasInlineEnd = line.range(of: #"\bend\b"#, options: .regularExpression) != nil
                let isElseLine = line == "else" || line.hasPrefix("else ")
                if (hasOpenKeyword && !hasInlineEnd) || isElseLine || line.hasSuffix("{") {
                    indent += 1
                }
            }
        }

        return formatted.joined(separator: "\n")
    }

    private static func extractLocalDeclarations(in code: String) -> [String] {
        guard let regex = try? NSRegularExpression(pattern: #"(?m)^\s*local\s+(?:function\s+)?([A-Za-z_][A-Za-z0-9_]*)"#, options: []) else {
            return []
        }
        let range = NSRange(code.startIndex..., in: code)
        let names = regex.matches(in: code, range: range).prefix(60).compactMap { m -> String? in
            guard let r = Range(m.range(at: 1), in: code) else { return nil }
            return "local \(code[r])"
        }
        return uniqueOrdered(names)
    }

    private static func makeSuggestedFilename(from urlString: String?) -> String {
        if let urlString, let url = URL(string: urlString), !url.lastPathComponent.isEmpty, url.lastPathComponent != "/" {
            let base = url.deletingPathExtension().lastPathComponent
            let clean = base.replacingOccurrences(of: #"[^A-Za-z0-9_-]"#, with: "_", options: .regularExpression)
            if !clean.isEmpty && clean.lowercased() != "raw" { return "\(clean)_local.lua" }
        }
        return "roblox_script_local.lua"
    }

    private static func shannonEntropy(_ text: String) -> Double {
        let data = Array(text.utf8.prefix(12_000))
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
        guard let regex = try? NSRegularExpression(pattern: pattern, options: []) else { return 0 }
        return regex.numberOfMatches(in: text, range: NSRange(text.startIndex..., in: text))
    }

    private static func firstCapture(pattern: String, in text: String) -> String? {
        guard let regex = try? NSRegularExpression(pattern: pattern, options: [.caseInsensitive]) else { return nil }
        let range = NSRange(text.startIndex..., in: text)
        guard let match = regex.firstMatch(in: text, range: range),
              match.numberOfRanges > 1,
              let captureRange = Range(match.range(at: 1), in: text) else { return nil }
        return String(text[captureRange])
    }

    private static func firstFullMatch(pattern: String, in text: String) -> String? {
        guard let regex = try? NSRegularExpression(pattern: pattern, options: [.caseInsensitive]) else { return nil }
        let range = NSRange(text.startIndex..., in: text)
        guard let match = regex.firstMatch(in: text, range: range),
              let fullRange = Range(match.range, in: text) else { return nil }
        return String(text[fullRange])
    }

    private static func uniqueMatches(pattern: String, in text: String) -> [String] {
        guard let regex = try? NSRegularExpression(pattern: pattern, options: [.caseInsensitive]) else { return [] }
        let range = NSRange(text.startIndex..., in: text)
        let matches = regex.matches(in: text, range: range).compactMap { m in
            Range(m.range, in: text).map { String(text[$0]) }
        }
        return uniqueOrdered(matches)
    }

    private static func uniqueOrdered(_ items: [String]) -> [String] {
        var seen: Set<String> = []
        var out: [String] = []
        out.reserveCapacity(items.count)
        for item in items where !seen.contains(item) {
            seen.insert(item)
            out.append(item)
        }
        return out
    }
}
