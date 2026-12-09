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

private struct MoonSecBinding: Sendable {
    let alias: String
    let luauExpression: String
    let cleanLocalName: String
}

private struct MoonSecDecodeOutput: Sendable {
    let bindings: [MoonSecBinding]
    let bestPayloadKey: Int?
    let decodedConstants: [String]
    let cleanedHeaderPreview: String
    let summaryNotes: [String]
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
            summary = "Phát hiện vỏ loadstring mã hóa chuỗi (sẵn sàng gỡ & tái tạo local)."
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
            if let unwrapped = unwrapStrictInlineLoadstring(from: current),
               unwrapped != current,
               !unwrapped.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty {
                layers += 1
                steps.append("Lớp \(layers): Gỡ vỏ bọc loadstring mã hóa chuỗi.")
                current = unwrapped.trimmingCharacters(in: .whitespacesAndNewlines)
                continue
            }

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

        let rawWithHeader = header + "\n\n" + current

        // Chạy bộ giải mã sâu (tách luồng nền để không đứng giao diện iPhone với file > 1MB)
        let deepResult: (formatted: String, extraSteps: [String], locals: [String]) = await Task.detached(priority: .userInitiated) {
            if report.obfuscatorName.contains("MoonSec") {
                let moon = decodeMoonSecV3(current)
                let reconstructed = buildMoonSecLocalOutput(
                    header: header,
                    decoded: moon,
                    originalCode: current
                )
                let localNames = moon.bindings.map { "local \($0.cleanLocalName)" }
                    + (moon.decodedConstants.isEmpty ? [] : ["local DECODED_CONSTANTS"])
                return (reconstructed, moon.summaryNotes, localNames)
            }

            if report.isVMObfuscated {
                let reconstructed = buildGenericVMLocalOutput(
                    header: header,
                    report: report,
                    originalCode: current
                )
                let localNames = extractLocalDeclarations(in: String(reconstructed.prefix(40_000)))
                let notes = ["Đã bóc tách các chuỗi ASCII & URL ẩn tại chỗ, giữ nguyên phần VM bên dưới."]
                return (reconstructed, notes, localNames)
            }

            let decoded = decodeSafeEscapedLiteralsInPlace(current)
            let beautified = decoded.count <= 80_000 ? beautifyLuau(decoded) : decoded
            let localNames = extractLocalDeclarations(in: beautified)
            return (header + "\n\n" + beautified, [], localNames)
        }.value

        steps.append(contentsOf: deepResult.extraSteps)
        let filename = makeSuggestedFilename(from: lastFetchedURL)

        return LocalExtractionResult(
            rawLocalCode: rawWithHeader,
            formattedLocalCode: deepResult.formatted,
            layersUnwrapped: layers,
            stepLog: steps,
            localDeclarations: deepResult.locals,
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
            ("MoonSec V3", #"MoonSec|moonsec"#),
            ("Luarmor Loader / VM", #"luarmor\.net|LRM_|superflow_bytecode"#),
            ("Luraph Obfuscator", #"LPH_|LPH\?|luraph|This file was protected using Luraph"#),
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
            warnings.append("Phát hiện \(detectedName). Bản 'Tách dòng' đã tự giải mã bảng hàm local & hằng số đọc được; tắt 'Tách dòng' để lưu nguyên bản chạy trên Executor.")
        }

        let inPlacePreview = decodeSafeEscapedLiteralsInPlace(String(rawCode.prefix(50_000)))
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
            assessment = "Đã giải mã tầng local & hằng số (\(detectedName))"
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

    // MARK: - MoonSec V3 Static Unpacker & Localizer

    private static func decodeMoonSecV3(_ code: String) -> MoonSecDecodeOutput {
        var notes: [String] = []
        var allBindings: [MoonSecBinding] = []
        var usedLocalNames: Set<String> = []
        var seenAliases: Set<String> = []

        func registerBindings(_ parsed: [MoonSecBinding]) {
            for item in parsed {
                guard !item.alias.isEmpty, !seenAliases.contains(item.alias) else { continue }
                seenAliases.insert(item.alias)
                var uniqueName = item.cleanLocalName
                var suffix = 2
                while usedLocalNames.contains(uniqueName) {
                    uniqueName = "\(item.cleanLocalName)_\(suffix)"
                    suffix += 1
                }
                usedLocalNames.insert(uniqueName)
                allBindings.append(
                    MoonSecBinding(
                        alias: item.alias,
                        luauExpression: item.luauExpression,
                        cleanLocalName: uniqueName
                    )
                )
            }
        }

        // Chỉ quét 60.000 ký tự đầu để tìm header d="..." và các lệnh e(n(key, "...")) cho cực nhanh
        let headerChunk = String(code.prefix(60_000))

        // 1. Giải mã chuỗi byte d="\4\8\116\111..."
        if let dLiteral = firstCapture(
            pattern: #"\b[A-Za-z_]\w*\s*=\s*"((?:\\(?:\d{1,3}|x[0-9a-fA-F]{2})){4,}[^"]*)""#,
            in: headerChunk
        ) {
            let rawBytes = unescapeLuaStringToBytes(dLiteral)
            let parsed = parseMoonSecEnvBytes(rawBytes)
            registerBindings(parsed)
            if !parsed.isEmpty {
                notes.append("MoonSec Bước 1: Giải mã thành công \(parsed.count) hàm gốc từ bảng byte đầu.")
            }
        }

        // 2. Giải mã tất cả các lệnh e(n(NUM, "...")) trong phần header
        if let callRegex = try? NSRegularExpression(
            pattern: #"\b[A-Za-z_]\w*\s*\(\s*[A-Za-z_]\w*\s*\(\s*(-?\d+)\s*,\s*"((?:[^"\\]|\\.)+)"\s*\)\s*\)"#,
            options: []
        ) {
            let nsHeader = headerChunk as NSString
            let matches = callRegex.matches(in: headerChunk, range: NSRange(location: 0, length: nsHeader.length))
            var extraDecodedCount = 0
            for m in matches {
                guard m.numberOfRanges >= 3 else { continue }
                let keyStr = nsHeader.substring(with: m.range(at: 1))
                let strLit = nsHeader.substring(with: m.range(at: 2))
                guard let key = Int(keyStr) else { continue }
                let encodedBytes = unescapeLuaStringToBytes(strLit)
                if let decodedBytes = decodeMoonSecCipher(key: key, encodedBytes: encodedBytes) {
                    let parsed = parseMoonSecEnvBytes(decodedBytes)
                    extraDecodedCount += parsed.count
                    registerBindings(parsed)
                }
            }
            if extraDecodedCount > 0 {
                notes.append("MoonSec Bước 2: Giải mã cipher n(key, str) thu được thêm \(extraDecodedCount) hàm/hằng số nội bộ.")
            }
        }

        // 3. Dò khóa 0..255 cho khối payload lớn nhất local l = n(h, "...")
        var bestKey: Int?
        var decodedConstants: [String] = []
        if let bigPayload = findLargestMoonSecCipherString(in: code) {
            let encodedSample = unescapeLuaStringToBytes(String(bigPayload.prefix(10_000)))
            if encodedSample.count >= 64 {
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
                bestKey = winningKey
                // Giải mã tối đa 240.000 ký tự đầu của payload để trích chuỗi/API nhanh, không lag máy
                let encodedFull = unescapeLuaStringToBytes(String(bigPayload.prefix(240_000)))
                if let decodedFull = decodeMoonSecCipher(key: winningKey, encodedBytes: encodedFull) {
                    decodedConstants = extractPrintableConstants(from: decodedFull, limit: 140)
                    notes.append("MoonSec Bước 3: Dò khóa trượt h mod 256 = \(winningKey), tách được \(decodedConstants.count) chuỗi/hằng số đọc được.")
                }
            }
        }

        // 4. Thay thế toàn bộ alias _.YheZacfl trong phần đầu bằng tên biến local sạch
        var cleanedHeader = String(code.prefix(12_000))
        cleanedHeader = decodeSafeEscapedLiteralsInPlace(cleanedHeader)
        for b in allBindings {
            cleanedHeader = cleanedHeader.replacingOccurrences(of: "_.\(b.alias)", with: b.cleanLocalName)
            cleanedHeader = cleanedHeader.replacingOccurrences(of: "_[\"\(b.alias)\"]", with: b.cleanLocalName)
        }
        cleanedHeader = beautifyLuau(cleanedHeader)

        return MoonSecDecodeOutput(
            bindings: allBindings,
            bestPayloadKey: bestKey,
            decodedConstants: decodedConstants,
            cleanedHeaderPreview: cleanedHeader,
            summaryNotes: notes
        )
    }

    private static func buildMoonSecLocalOutput(
        header: String,
        decoded: MoonSecDecodeOutput,
        originalCode: String
    ) -> String {
        var out = """
        \(header)
        -- Mode: Static Deobfuscation + Local Reconstruction (MoonSec V3)
        -- Khôi phục được: \(decoded.bindings.count) khai báo local | \(decoded.decodedConstants.count) chuỗi/hằng số

        """

        out += "\n-- ==========================================================\n"
        out += "-- [1] KHAI BÁO LOCAL ĐÃ KHÔI PHỤC TỪ BẢNG MÔI TRƯỜNG MOONSEC\n"
        out += "-- ==========================================================\n"
        if decoded.bindings.isEmpty {
            out += "-- (Không tìm thấy bảng ánh xạ chuẩn e(d) trong file này)\n"
        } else {
            for b in decoded.bindings {
                out += "local \(b.cleanLocalName) = \(b.luauExpression) -- alias gốc: _.\(b.alias)\n"
            }
        }

        out += "\n-- ==========================================================\n"
        out += "-- [2] CHUỖI & API ĐÃ GIẢI MÃ TỪ KHỐI PAYLOAD (h mod 256 = \(decoded.bestPayloadKey.map(String.init) ?? "N/A"))\n"
        out += "-- ==========================================================\n"
        out += "local DECODED_CONSTANTS = {\n"
        if decoded.decodedConstants.isEmpty {
            out += "    -- Payload VM được nén/mã hóa nhị phân sâu, cần chạy phần [3] trên Executor để dump hằng số lúc chạy.\n"
        } else {
            for c in decoded.decodedConstants {
                out += "    \"\(escapeForLuaDoubleQuote(c))\",\n"
            }
        }
        out += "}\n"

        out += "\n-- ==========================================================\n"
        out += "-- [3] MẪU LOCAL RUNTIME DUMPER (DÙNG TRÊN EXECUTOR MOBILE)\n"
        out += "-- Ghi lại mọi URL, chuỗi nối & hàm gọi của script ra bảng local\n"
        out += "-- ==========================================================\n"
        out += """
        --[[
        local _logs = {}
        local _oldConcat = table.concat
        local _oldHttpGet = game.HttpGet
        table.concat = function(t, sep, i, j)
            local res = _oldConcat(t, sep, i, j)
            if type(res) == "string" and #res >= 4 and #res <= 300 and res:match("^[%w%s%p]+$") then
                table.insert(_logs, res)
            end
            return res
        end
        -- Chạy xong gọi: writefile("dumped_locals.txt", _oldConcat(_logs, "\\n"))
        ]]

        """

        out += "\n-- ==========================================================\n"
        out += "-- [4] PHẦN ĐẦU LOADER ĐÃ THAY TÊN LOCAL & ĐỊNH DẠNG DỄ ĐỌC\n"
        out += "-- ==========================================================\n"
        out += decoded.cleanedHeaderPreview

        if originalCode.count > 12_000 {
            out += "\n\n-- ... (Còn \(originalCode.count - 12_000) ký tự VM bytecode phía sau — tắt mục 'Tách dòng & thụt lề' để lấy nguyên bản 100% chạy được) ..."
        }

        return out
    }

    private static func buildGenericVMLocalOutput(
        header: String,
        report: ObfuscationReport,
        originalCode: String
    ) -> String {
        let previewDecoded = decodeSafeEscapedLiteralsInPlace(String(originalCode.prefix(30_000)))
        let urls = report.hiddenURLs

        var out = """
        \(header)
        -- Mode: Local Extraction + Constant Inspection (\(report.obfuscatorName))

        local SCRIPT_META = {
            detector = "\(escapeForLuaDoubleQuote(report.obfuscatorName))",
            sha256 = "\(report.sha256Short)",
            size = \(originalCode.count)
        }

        local EXTRACTED_URLS = {
        """
        if urls.isEmpty {
            out += "\n    -- Không thấy URL dạng văn bản thuần\n"
        } else {
            out += "\n"
            for u in urls.prefix(40) {
                out += "    \"\(escapeForLuaDoubleQuote(u))\",\n"
            }
        }
        out += "}\n\n"
        out += "-- ==========================================================\n"
        out += "-- PHẦN ĐẦU MÃ NGUỒN (ĐÃ GIẢI MÃ CHUỖI ASCII TẠI CHỖ)\n"
        out += "-- Tắt 'Tách dòng & thụt lề' để copy/lưu nguyên bản 100% chạy được\n"
        out += "-- ==========================================================\n"
        out += previewDecoded

        if originalCode.count > 30_000 {
            out += "\n\n-- ... (Còn \(originalCode.count - 30_000) ký tự mã hóa VM phía sau) ..."
        }
        return out
    }

    private static func decodeMoonSecCipher(key: Int, encodedBytes: [UInt8]) -> [UInt8]? {
        guard encodedBytes.count >= 18 else { return nil }
        var map = [Int](repeating: 0, count: 256)
        for idx in 0..<16 {
            map[Int(encodedBytes[idx])] = idx
        }

        var out: [UInt8] = []
        out.reserveCapacity((encodedBytes.count - 16) / 2)
        var rolling = ((key % 256) + 256) % 256
        let step = rolling
        var i = 16
        while i + 1 < encodedBytes.count {
            let hi = map[Int(encodedBytes[i])]
            let lo = map[Int(encodedBytes[i + 1])]
            let val = (hi * 16 + lo + rolling) & 0xFF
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
            let tag = bytes[pos]
            pos += 1
            if tag == 5 { break }

            guard pos < bytes.count else { break }
            let nameLen = Int(bytes[pos])
            pos += 1
            guard nameLen >= 0, pos + nameLen <= bytes.count else { break }
            let nameSlice = Array(bytes[pos..<(pos + nameLen)])
            pos += nameLen
            let nameStr = String(bytes: nameSlice, encoding: .utf8)
                ?? String(bytes: nameSlice, encoding: .isoLatin1)
                ?? ""

            let expr: String
            let cleanName: String

            switch tag {
            case 2:
                expr = nameStr.isEmpty ? "0" : nameStr
                cleanName = "_num_\(bindings.count + 1)"
            case 3:
                let isTrue = !(nameSlice.count == 1 && nameSlice[0] == 0)
                expr = isTrue ? "true" : "false"
                cleanName = "_flag_\(bindings.count + 1)"
            case 6:
                expr = "function(a, b) return _vm_call(8, nil, _vm_call, b, a) end"
                cleanName = sanitizeLuaIdent("_\(nameStr)", fallback: "_fn_\(bindings.count + 1)")
            case 4:
                expr = nameStr.isEmpty ? "_ENV" : nameStr
                cleanName = sanitizeLuaIdent("_\(nameStr)", fallback: "_global_\(bindings.count + 1)")
            case 0:
                guard pos < bytes.count else { return bindings }
                let propLen = Int(bytes[pos])
                pos += 1
                guard propLen >= 0, pos + propLen <= bytes.count else { return bindings }
                let propSlice = Array(bytes[pos..<(pos + propLen)])
                pos += propLen
                let propStr = String(bytes: propSlice, encoding: .utf8)
                    ?? String(bytes: propSlice, encoding: .isoLatin1)
                    ?? ""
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
                bindings.append(
                    MoonSecBinding(
                        alias: alias,
                        luauExpression: expr,
                        cleanLocalName: cleanName
                    )
                )
            }
        }

        return bindings
    }

    private static func findLargestMoonSecCipherString(in code: String) -> String? {
        // Tìm lời gọi = n(h, "chuỗi_rất_dài") mà không cần regex backtrack nặng trên 1.25MB
        guard let regex = try? NSRegularExpression(
            pattern: #"=\s*[A-Za-z_]\w*\s*\(\s*[A-Za-z_]\w*\s*,\s*""#,
            options: []
        ) else { return nil }

        let scanLimit = min(code.count, 100_000)
        let prefixStr = String(code.prefix(scanLimit))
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
                if escaped {
                    escaped = false
                } else if b == 92 { // '\'
                    escaped = true
                } else if b == 34 { // '"'
                    break
                }
                i += 1
            }
            let length = i - startOffset
            if length > (bestString?.utf8.count ?? 64) {
                let slice = Array(utf8[startOffset..<min(i, startOffset + 250_000)])
                if let str = String(bytes: slice, encoding: .utf8) ?? String(bytes: slice, encoding: .isoLatin1) {
                    bestString = str
                }
            }
        }

        return bestString
    }

    private static func scoreDecodedLuaBuffer(_ bytes: [UInt8]) -> Int {
        var score = 0
        var runLength = 0
        var currentRun: [UInt8] = []
        let keywords = [
            "game", "Players", "Workspace", "LocalPlayer", "GetService",
            "HttpGet", "ReplicatedStorage", "Humanoid", "CoreGui", "Instance",
            "CFrame", "Vector3", "Tween", "http", "lua", "Script", "Character"
        ]

        func flushRun() {
            if runLength >= 4 {
                score += runLength
                if let s = String(bytes: currentRun, encoding: .ascii) {
                    for kw in keywords where s.contains(kw) {
                        score += 80
                    }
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

    private static func extractPrintableConstants(from bytes: [UInt8], limit: Int) -> [String] {
        var results: [String] = []
        var seen: Set<String> = []
        var current: [UInt8] = []

        func flush() {
            defer { current.removeAll(keepingCapacity: true) }
            guard current.count >= 4, current.count <= 160 else { return }
            guard let str = String(bytes: current, encoding: .ascii)?
                .trimmingCharacters(in: .whitespacesAndNewlines),
                  str.count >= 4 else { return }

            let alphaCount = str.unicodeScalars.filter { CharacterSet.letters.contains($0) }.count
            guard alphaCount >= 3, Double(alphaCount) / Double(str.count) >= 0.45 else { return }

            if !seen.contains(str) {
                seen.insert(str)
                results.append(str)
            }
        }

        for b in bytes {
            if results.count >= limit { break }
            if b >= 32 && b <= 126 {
                current.append(b)
            } else {
                flush()
            }
        }
        flush()
        return results
    }

    private static func unescapeLuaStringToBytes(_ raw: String) -> [UInt8] {
        let utf8 = Array(raw.utf8)
        var out: [UInt8] = []
        out.reserveCapacity(utf8.count)
        var i = 0

        while i < utf8.count {
            let b = utf8[i]
            if b == 92 && i + 1 < utf8.count { // '\'
                let next = utf8[i + 1]
                if next >= 48 && next <= 57 { // decimal \ddd
                    var val = 0
                    var digits = 0
                    var j = i + 1
                    while j < utf8.count && digits < 3 && utf8[j] >= 48 && utf8[j] <= 57 {
                        val = val * 10 + Int(utf8[j] - 48)
                        j += 1
                        digits += 1
                    }
                    out.append(UInt8(val & 0xFF))
                    i = j
                    continue
                } else if next == 120 && i + 3 < utf8.count { // \xHH
                    let hexBytes = [utf8[i + 2], utf8[i + 3]]
                    if let hexStr = String(bytes: hexBytes, encoding: .ascii),
                       let val = UInt8(hexStr, radix: 16) {
                        out.append(val)
                        i += 4
                        continue
                    }
                } else {
                    switch next {
                    case 110: out.append(10) // \n
                    case 114: out.append(13) // \r
                    case 116: out.append(9)  // \t
                    case 92: out.append(92)  // \\
                    case 34: out.append(34)  // \"
                    case 39: out.append(39)  // \'
                    default: out.append(next)
                    }
                    i += 2
                    continue
                }
            }
            out.append(b)
            i += 1
        }

        return out
    }

    private static func sanitizeLuaIdent(_ raw: String, fallback: String) -> String {
        let cleaned = raw.replacingOccurrences(of: #"[^A-Za-z0-9_]"#, with: "_", options: .regularExpression)
        guard !cleaned.isEmpty else { return fallback }
        if let first = cleaned.first, first.isNumber {
            return "_" + cleaned
        }
        return cleaned
    }

    private static func escapeForLuaDoubleQuote(_ s: String) -> String {
        s.replacingOccurrences(of: "\\", with: "\\\\")
            .replacingOccurrences(of: "\"", with: "\\\"")
            .replacingOccurrences(of: "\n", with: "\\n")
            .replacingOccurrences(of: "\r", with: "\\r")
    }

    // MARK: - Strict Wrapper Unwrappers

    static func unwrapStrictInlineLoadstring(from text: String) -> String? {
        let trimmed = text.trimmingCharacters(in: .whitespacesAndNewlines)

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

        if let longBracket = firstCapture(
            pattern: #"^\s*(?:return\s+)?loadstring\s*\(\s*\[\[([\s\S]+?)\]\]\s*\)\s*\(\s*\)\s*;?\s*$"#,
            in: trimmed
        ) {
            return longBracket.trimmingCharacters(in: .whitespacesAndNewlines)
        }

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
        let names = regex.matches(in: code, range: range).prefix(40).compactMap { m -> String? in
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
