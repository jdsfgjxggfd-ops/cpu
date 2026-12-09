import SwiftUI
import UIKit
import UniformTypeIdentifiers

struct LuaFileDocument: FileDocument {
    static var readableContentTypes: [UTType] { [.plainText] }
    var text: String

    init(text: String = "") {
        self.text = text
    }

    init(configuration: ReadConfiguration) throws {
        if let data = configuration.file.regularFileContents,
           let string = String(data: data, encoding: .utf8) {
            text = string
        } else {
            text = ""
        }
    }

    func fileWrapper(configuration: WriteConfiguration) throws -> FileWrapper {
        FileWrapper(regularFileWithContents: Data(text.utf8))
    }
}

@MainActor
final class PrivateAppState: ObservableObject {
    @Published var scripts: [SavedPrivateScript] = [] {
        didSet { saveScripts() }
    }
    @Published var githubToken: String {
        didSet { KeychainHelper.save(githubToken, account: "github_pat") }
    }
    @Published var userAgent: String {
        didSet { UserDefaults.standard.set(userAgent, forKey: "rbx_user_agent") }
    }
    @Published var customHeaderName: String {
        didSet { KeychainHelper.save(customHeaderName, account: "custom_header_name") }
    }
    @Published var customHeaderValue: String {
        didSet { KeychainHelper.save(customHeaderValue, account: "custom_header_val") }
    }
    @Published var hideSensitiveOnScreen = true

    private let scriptsKey = "rbx_private_vault_scripts_v1"

    init() {
        self.githubToken = KeychainHelper.read(account: "github_pat")
        self.customHeaderName = KeychainHelper.read(account: "custom_header_name")
        self.customHeaderValue = KeychainHelper.read(account: "custom_header_val")
        self.userAgent = UserDefaults.standard.string(forKey: "rbx_user_agent") ?? "Roblox/WinInet"
        loadScripts()
    }

    var fetchConfig: PrivateFetchConfig {
        PrivateFetchConfig(
            githubToken: githubToken,
            userAgent: userAgent,
            customHeaderName: customHeaderName,
            customHeaderValue: customHeaderValue
        )
    }

    func addScript(
        name: String,
        gameName: String,
        code: String,
        isPrivateRepo: Bool,
        localExtractedCode: String? = nil,
        hash: String? = nil
    ) {
        scripts.insert(
            SavedPrivateScript(
                name: name,
                gameName: gameName,
                loadstringCode: code,
                isPrivateRepo: isPrivateRepo,
                lastHash: hash,
                localExtractedCode: localExtractedCode
            ),
            at: 0
        )
    }

    func removeScripts(at offsets: IndexSet) {
        scripts.remove(atOffsets: offsets)
    }

    private func saveScripts() {
        if let encoded = try? JSONEncoder().encode(scripts) {
            UserDefaults.standard.set(encoded, forKey: scriptsKey)
        }
    }

    private func loadScripts() {
        guard let data = UserDefaults.standard.data(forKey: scriptsKey),
              let decoded = try? JSONDecoder().decode([SavedPrivateScript].self, from: data) else {
            return
        }
        scripts = decoded
    }
}

struct ContentView: View {
    @StateObject private var appState = PrivateAppState()
    @State private var selectedTab = 0
    @State private var inputScript = """
    script_key = "YOUR_PRIVATE_KEY"
    loadstring(game:HttpGet("https://raw.githubusercontent.com/user/private-repo/main/script.lua"))()
    """

    var body: some View {
        TabView(selection: $selectedTab) {
            Tab("Lấy Local", systemImage: "doc.text.below.ecg", value: 0) {
                InspectorTab(inputScript: $inputScript, appState: appState)
            }

            Tab("Kho Riêng Tư", systemImage: "lock.shield", value: 1) {
                PrivateVaultTab(appState: appState) { scriptCode in
                    inputScript = scriptCode
                    selectedTab = 0
                }
            }

            Tab("Private Auth", systemImage: "key.fill", value: 2) {
                PrivateSettingsTab(appState: appState)
            }
        }
    }
}

struct InspectorTab: View {
    @Binding var inputScript: String
    @ObservedObject var appState: PrivateAppState

    @State private var isExtracting = false
    @State private var errorMessage: String?
    @State private var extractionResult: LocalExtractionResult?

    private var parsed: RobloxParseResult {
        ObfuscatedLoadstringEngine.parse(inputScript)
    }

    var body: some View {
        NavigationStack {
            List {
                Section("Dán Loadstring Roblox (Mã hóa / Private)") {
                    TextEditor(text: $inputScript)
                        .font(.system(.footnote, design: .monospaced))
                        .frame(minHeight: 120)
                }

                Section("Nhận diện cấu trúc") {
                    Label {
                        VStack(alignment: .leading, spacing: 2) {
                            Text(parsed.kind.rawValue)
                                .font(.headline)
                            Text(parsed.summary)
                                .font(.subheadline)
                                .foregroundStyle(.secondary)
                        }
                    } icon: {
                        Image(systemName: parsed.isValid ? "checkmark.shield.fill" : "xmark.octagon.fill")
                            .foregroundStyle(parsed.isValid ? .green : .red)
                    }

                    if let key = parsed.detectedScriptKey {
                        LabeledContent(
                            "Script Key",
                            value: appState.hideSensitiveOnScreen ? "••••••••" : key
                        )
                    }
                }

                if parsed.isValid {
                    Section {
                        Button {
                            runLocalExtraction()
                        } label: {
                            HStack {
                                Label("Lấy ra dạng Local (.lua)", systemImage: "arrow.down.doc.fill")
                                    .font(.headline)
                                Spacer()
                                if isExtracting {
                                    ProgressView()
                                }
                            }
                        }
                        .disabled(isExtracting)
                    } footer: {
                        Text("Tự động gỡ tối đa 5 lớp loadstring (HttpGet, Private Repo, byte escape, string.char) thành mã Luau local offline.")
                    }
                }

                if let decoded = parsed.decodedInlineCode {
                    Section("Xem nhanh lớp giải mã chuỗi") {
                        Text(decoded)
                            .font(.system(.caption, design: .monospaced))
                            .textSelection(.enabled)
                    }
                }

                if let errorMessage {
                    Section("Lỗi xử lý") {
                        Text(errorMessage)
                            .foregroundStyle(.red)
                    }
                }
            }
            .listStyle(.insetGrouped)
            .navigationTitle("RBX Local")
            .toolbar {
                ToolbarItem(placement: .topBarLeading) {
                    Button("Xóa", role: .destructive) {
                        inputScript = ""
                        errorMessage = nil
                    }
                    .disabled(inputScript.isEmpty)
                }
                ToolbarItem(placement: .topBarTrailing) {
                    Button("Dán", systemImage: "doc.on.clipboard") {
                        if let pasted = UIPasteboard.general.string {
                            inputScript = pasted
                        }
                    }
                }
            }
            .sheet(item: $extractionResult) { result in
                LocalResultSheet(
                    result: result,
                    originalLoadstring: inputScript,
                    appState: appState
                )
            }
        }
    }

    private func runLocalExtraction() {
        isExtracting = true
        errorMessage = nil
        let sourceText = inputScript
        let config = appState.fetchConfig

        Task {
            do {
                let extracted = try await ObfuscatedLoadstringEngine.extractToLocal(
                    from: sourceText,
                    config: config
                )
                await MainActor.run {
                    extractionResult = extracted
                    isExtracting = false
                }
            } catch {
                await MainActor.run {
                    errorMessage = error.localizedDescription
                    isExtracting = false
                }
            }
        }
    }
}

struct LocalResultSheet: View {
    let result: LocalExtractionResult
    let originalLoadstring: String
    @ObservedObject var appState: PrivateAppState

    @Environment(\.dismiss) private var dismiss
    @State private var useFormattedLocal = true
    @State private var showExporter = false
    @State private var exportDocument = LuaFileDocument()
    @State private var statusBanner: String?

    private var activeCode: String {
        useFormattedLocal ? result.formattedLocalCode : result.rawLocalCode
    }

    var body: some View {
        NavigationStack {
            List {
                Section("Trạng thái bản Local") {
                    LabeledContent("Số lớp đã gỡ", value: "\(result.layersUnwrapped) lớp")
                    LabeledContent("Định dạng", value: result.report.obfuscatorName)
                    LabeledContent("SHA-256", value: result.report.sha256Short)
                    Label(
                        result.report.mobileAssessment,
                        systemImage: result.report.isMobileFriendly ? "iphone.gen3" : "exclamationmark.triangle.fill"
                    )
                    .foregroundStyle(result.report.isMobileFriendly ? .green : .orange)
                }

                Section("Xuất & Lưu bản Local") {
                    Button {
                        exportDocument = LuaFileDocument(text: activeCode)
                        showExporter = true
                    } label: {
                        Label("Lưu thành file \(result.suggestedFilename) vào Tệp", systemImage: "folder.badge.plus")
                    }

                    Button {
                        appState.addScript(
                            name: result.suggestedFilename.replacingOccurrences(of: ".lua", with: ""),
                            gameName: "Local Offline",
                            code: originalLoadstring,
                            isPrivateRepo: !appState.githubToken.isEmpty,
                            localExtractedCode: activeCode,
                            hash: result.report.sha256Short
                        )
                        statusBanner = "Đã lưu bản Local vào Kho Riêng Tư (xem offline được)."
                    } label: {
                        Label("Lưu vào Kho Riêng Tư (Offline)", systemImage: "lock.doc")
                    }

                    ShareLink(item: activeCode) {
                        Label("Chia sẻ mã Luau Local", systemImage: "square.and.arrow.up")
                    }

                    if let statusBanner {
                        Text(statusBanner)
                            .font(.caption)
                            .foregroundStyle(.green)
                    }
                }

                if !result.stepLog.isEmpty {
                    Section("Các bước đã gỡ") {
                        ForEach(result.stepLog, id: \.self) { step in
                            Text(step)
                                .font(.caption)
                        }
                    }
                }

                if !result.localDeclarations.isEmpty {
                    Section("Biến / hàm local tìm thấy (\(result.localDeclarations.count))") {
                        Text(result.localDeclarations.joined(separator: ", "))
                            .font(.system(.caption, design: .monospaced))
                            .foregroundStyle(.secondary)
                    }
                }

                if !result.report.warnings.isEmpty {
                    Section("Cảnh báo") {
                        ForEach(result.report.warnings, id: \.self) { warning in
                            Label(warning, systemImage: "exclamationmark.shield")
                                .foregroundStyle(.orange)
                        }
                    }
                }

                Section("Mã nguồn Luau dạng Local") {
                    Toggle("Tách dòng & thụt lề (local)", isOn: $useFormattedLocal)
                    ScrollView([.horizontal, .vertical]) {
                        Text(String(activeCode.prefix(35000)))
                            .font(.system(.caption2, design: .monospaced))
                            .textSelection(.enabled)
                    }
                    .frame(maxHeight: 300)
                }
            }
            .listStyle(.insetGrouped)
            .navigationTitle("Bản Local Luau")
            .navigationBarTitleDisplayMode(.inline)
            .toolbar {
                ToolbarItem(placement: .topBarLeading) {
                    Button("Copy Local", systemImage: "doc.on.doc") {
                        UIPasteboard.general.string = activeCode
                        statusBanner = "Đã sao chép toàn bộ mã nguồn Local."
                    }
                }
                ToolbarItem(placement: .confirmationAction) {
                    Button("Xong") { dismiss() }
                }
            }
            .fileExporter(
                isPresented: $showExporter,
                document: exportDocument,
                contentType: .plainText,
                defaultFilename: result.suggestedFilename
            ) { exportResult in
                switch exportResult {
                case .success:
                    statusBanner = "Đã lưu file \(result.suggestedFilename) vào ứng dụng Tệp."
                case .failure(let error):
                    statusBanner = "Lỗi lưu file: \(error.localizedDescription)"
                }
            }
        }
    }
}

struct PrivateVaultTab: View {
    @ObservedObject var appState: PrivateAppState
    let onInspect: (String) -> Void

    @State private var isUnlocked = false
    @State private var showAddSheet = false
    @State private var viewingLocalScript: SavedPrivateScript?
    @State private var newName = ""
    @State private var newGame = ""
    @State private var newCode = ""
    @State private var isPrivateRepo = true
    @State private var validationError: String?

    var body: some View {
        NavigationStack {
            Group {
                if isUnlocked {
                    List {
                        Section {
                            Toggle("Che Script Key & Link trên màn hình", isOn: $appState.hideSensitiveOnScreen)
                        }

                        Section("Kho script & bản Local (\(appState.scripts.count))") {
                            if appState.scripts.isEmpty {
                                ContentUnavailableView(
                                    "Chưa có script nào",
                                    systemImage: "doc.badge.plus",
                                    description: Text("Nhấn + để thêm loadstring hoặc bấm Lưu vào Kho Riêng Tư sau khi lấy bản Local.")
                                )
                            } else {
                                ForEach(appState.scripts) { item in
                                    VStack(alignment: .leading, spacing: 6) {
                                        HStack {
                                            Text(item.name)
                                                .font(.headline)
                                            Spacer()
                                            if item.localExtractedCode != nil {
                                                Image(systemName: "internaldrive.fill")
                                                    .foregroundStyle(.blue)
                                            }
                                            if item.isPrivateRepo {
                                                Image(systemName: "lock.fill")
                                                    .foregroundStyle(.secondary)
                                            }
                                        }

                                        Text(item.gameName)
                                            .font(.subheadline)
                                            .foregroundStyle(.secondary)

                                        Text(appState.hideSensitiveOnScreen
                                             ? ObfuscatedLoadstringEngine.maskSensitive(item.loadstringCode)
                                             : item.loadstringCode)
                                            .font(.system(.caption, design: .monospaced))
                                            .foregroundStyle(.secondary)
                                            .lineLimit(2)

                                        HStack {
                                            if item.localExtractedCode != nil {
                                                Button("Mở bản Local") {
                                                    viewingLocalScript = item
                                                }
                                                .buttonStyle(.borderedProminent)
                                                .controlSize(.small)
                                            } else {
                                                Button("Lấy Local") {
                                                    onInspect(item.loadstringCode)
                                                }
                                                .buttonStyle(.borderedProminent)
                                                .controlSize(.small)
                                            }

                                            Button("Copy") {
                                                UIPasteboard.general.string = item.localExtractedCode ?? item.loadstringCode
                                            }
                                            .buttonStyle(.bordered)
                                            .controlSize(.small)
                                        }
                                        .padding(.top, 2)
                                    }
                                    .padding(.vertical, 4)
                                }
                                .onDelete(perform: appState.removeScripts)
                            }
                        }
                    }
                    .listStyle(.insetGrouped)
                    .toolbar {
                        ToolbarItem(placement: .topBarLeading) {
                            Button("Khóa", systemImage: "lock") {
                                isUnlocked = false
                            }
                        }
                        ToolbarItem(placement: .topBarTrailing) {
                            Button("Thêm", systemImage: "plus") {
                                showAddSheet = true
                            }
                        }
                    }
                } else {
                    ContentUnavailableView {
                        Label("Kho Riêng Tư đang khóa", systemImage: "faceid")
                    } description: {
                        Text("Dùng Face ID, Touch ID hoặc mật mã iPhone để xem các script Private và bản Local offline.")
                    } actions: {
                        Button("Mở khóa ngay") {
                            Task {
                                isUnlocked = await BiometricAuth.unlock()
                            }
                        }
                        .buttonStyle(.borderedProminent)
                    }
                }
            }
            .navigationTitle("Kho Riêng Tư")
            .sheet(item: $viewingLocalScript) { saved in
                NavigationStack {
                    ScrollView([.horizontal, .vertical]) {
                        Text(saved.localExtractedCode ?? saved.loadstringCode)
                            .font(.system(.caption, design: .monospaced))
                            .textSelection(.enabled)
                            .padding()
                    }
                    .navigationTitle(saved.name)
                    .navigationBarTitleDisplayMode(.inline)
                    .toolbar {
                        ToolbarItem(placement: .topBarLeading) {
                            Button("Copy Local") {
                                UIPasteboard.general.string = saved.localExtractedCode ?? saved.loadstringCode
                            }
                        }
                        ToolbarItem(placement: .confirmationAction) {
                            Button("Xong") { viewingLocalScript = nil }
                        }
                    }
                }
            }
            .sheet(isPresented: $showAddSheet) {
                NavigationStack {
                    Form {
                        TextField("Tên script (VD: Private Hub V3)", text: $newName)
                        TextField("Tên game Roblox", text: $newGame)
                        Toggle("Dùng nguồn Private Repo", isOn: $isPrivateRepo)

                        Section("Mã loadstring Roblox") {
                            TextEditor(text: $newCode)
                                .font(.system(.footnote, design: .monospaced))
                                .frame(minHeight: 120)
                        }

                        if let validationError {
                            Section {
                                Text(validationError)
                                    .foregroundStyle(.red)
                            }
                        }
                    }
                    .navigationTitle("Thêm Script")
                    .navigationBarTitleDisplayMode(.inline)
                    .toolbar {
                        ToolbarItem(placement: .cancellationAction) {
                            Button("Hủy") { showAddSheet = false }
                        }
                        ToolbarItem(placement: .confirmationAction) {
                            Button("Lưu") {
                                let parsed = ObfuscatedLoadstringEngine.parse(newCode)
                                if !parsed.isValid {
                                    validationError = parsed.summary
                                    return
                                }
                                appState.addScript(
                                    name: newName.isEmpty ? "Private Script" : newName,
                                    gameName: newGame.isEmpty ? "Universal" : newGame,
                                    code: newCode.trimmingCharacters(in: .whitespacesAndNewlines),
                                    isPrivateRepo: isPrivateRepo
                                )
                                newName = ""
                                newGame = ""
                                newCode = ""
                                validationError = nil
                                showAddSheet = false
                            }
                        }
                    }
                }
            }
        }
    }
}

struct PrivateSettingsTab: View {
    @ObservedObject var appState: PrivateAppState

    var body: some View {
        NavigationStack {
            Form {
                Section(
                    header: Text("GitHub Private Token"),
                    footer: Text("Lưu trong iOS Keychain. Dùng để tải và lấy bản local từ repo GitHub để chế độ Private.")
                ) {
                    SecureField("ghp_... hoặc github_pat_...", text: $appState.githubToken)
                        .textInputAutocapitalization(.never)
                        .autocorrectionDisabled()
                    if !appState.githubToken.isEmpty {
                        Button("Xóa Token đã lưu", role: .destructive) {
                            appState.githubToken = ""
                            KeychainHelper.delete(account: "github_pat")
                        }
                    }
                }

                Section(
                    header: Text("User-Agent Mobile"),
                    footer: Text("Một số loader chỉ trả về mã nguồn khi nhận đúng User-Agent của Roblox.")
                ) {
                    Picker("User-Agent", selection: $appState.userAgent) {
                        Text("Roblox/WinInet").tag("Roblox/WinInet")
                        Text("RobloxApp/iOS").tag("RobloxApp/iOS")
                        Text("Delta-iOS").tag("Delta-iOS")
                        Text("Codex-Mobile").tag("Codex-Mobile")
                    }
                }

                Section(
                    header: Text("Custom Header (Server riêng)"),
                    footer: Text("Tùy chọn: gửi kèm header bí mật nếu script để trên máy chủ riêng.")
                ) {
                    TextField("Tên Header (VD: X-Private-Key)", text: $appState.customHeaderName)
                        .textInputAutocapitalization(.never)
                        .autocorrectionDisabled()
                    SecureField("Giá trị Header", text: $appState.customHeaderValue)
                        .textInputAutocapitalization(.never)
                        .autocorrectionDisabled()
                }
            }
            .navigationTitle("Private Auth")
        }
    }
}
