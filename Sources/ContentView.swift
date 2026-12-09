import SwiftUI
import UIKit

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

    func addScript(name: String, gameName: String, code: String, isPrivateRepo: Bool) {
        scripts.insert(
            SavedPrivateScript(
                name: name,
                gameName: gameName,
                loadstringCode: code,
                isPrivateRepo: isPrivateRepo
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

struct FetchedPrivatePayload: Identifiable {
    let id = UUID()
    let url: String
    let rawCode: String
    let report: ObfuscationReport
}

struct ContentView: View {
    @StateObject private var appState = PrivateAppState()
    @State private var selectedTab = 0
    @State private var inputScript = """
    script_key = "YOUR_PRIVATE_KEY"
    loadstring(game:HttpGet("https://raw.githubusercontent.com/user/private-repo/main/obfuscated.lua"))()
    """

    var body: some View {
        TabView(selection: $selectedTab) {
            Tab("Giải mã", systemImage: "wand.and.stars", value: 0) {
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

    @State private var isLoading = false
    @State private var errorMessage: String?
    @State private var fetchedPayload: FetchedPrivatePayload?

    private var parsed: RobloxParseResult {
        ObfuscatedLoadstringEngine.parse(inputScript)
    }

    var body: some View {
        NavigationStack {
            List {
                Section("Script Loadstring Roblox") {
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

                if let decoded = parsed.decodedInlineCode {
                    Section("Giải mã lớp byte / string.char") {
                        Text(decoded)
                            .font(.system(.caption, design: .monospaced))
                            .textSelection(.enabled)
                    }
                }

                if parsed.isValid && !parsed.extractedURLs.isEmpty {
                    Section("Nguồn tải & phân tích") {
                        ForEach(parsed.extractedURLs, id: \.self) { url in
                            Button {
                                fetchAndAnalyze(url)
                            } label: {
                                HStack {
                                    Text(appState.hideSensitiveOnScreen
                                         ? ObfuscatedLoadstringEngine.maskSensitive(url)
                                         : url)
                                        .font(.subheadline)
                                        .lineLimit(2)
                                    Spacer()
                                    if isLoading {
                                        ProgressView()
                                    } else {
                                        Image(systemName: "arrow.down.circle")
                                    }
                                }
                            }
                            .disabled(isLoading)
                        }
                    }
                }

                if let errorMessage {
                    Section("Lỗi truy cập") {
                        Text(errorMessage)
                            .foregroundStyle(.red)
                    }
                }
            }
            .listStyle(.insetGrouped)
            .navigationTitle("RBX Private")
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
            .sheet(item: $fetchedPayload) { payload in
                ObfuscationReportSheet(payload: payload)
            }
        }
    }

    private func fetchAndAnalyze(_ url: String) {
        isLoading = true
        errorMessage = nil
        let config = appState.fetchConfig
        Task {
            do {
                let raw = try await ObfuscatedLoadstringEngine.fetchSource(from: url, config: config)
                let report = ObfuscatedLoadstringEngine.analyzePayload(raw)
                await MainActor.run {
                    fetchedPayload = FetchedPrivatePayload(url: url, rawCode: raw, report: report)
                    isLoading = false
                }
            } catch {
                await MainActor.run {
                    errorMessage = error.localizedDescription
                    isLoading = false
                }
            }
        }
    }
}

struct ObfuscationReportSheet: View {
    let payload: FetchedPrivatePayload
    @Environment(\.dismiss) private var dismiss

    var body: some View {
        NavigationStack {
            List {
                Section("Phân tích mã hóa") {
                    LabeledContent("Trình mã hóa", value: payload.report.obfuscatorName)
                    LabeledContent("Entropy", value: String(format: "%.2f / 8.00", payload.report.entropy))
                    LabeledContent("SHA-256", value: payload.report.sha256Short)
                    Label(
                        payload.report.mobileAssessment,
                        systemImage: payload.report.isMobileFriendly ? "iphone.gen3" : "exclamationmark.triangle.fill"
                    )
                    .foregroundStyle(payload.report.isMobileFriendly ? .green : .orange)
                }

                if !payload.report.warnings.isEmpty {
                    Section("Cảnh báo") {
                        ForEach(payload.report.warnings, id: \.self) { warning in
                            Label(warning, systemImage: "exclamationmark.shield")
                                .foregroundStyle(.orange)
                        }
                    }
                }

                if !payload.report.hiddenURLs.isEmpty {
                    Section("URL phát hiện bên trong") {
                        ForEach(payload.report.hiddenURLs, id: \.self) { url in
                            Text(url)
                                .font(.system(.caption, design: .monospaced))
                                .textSelection(.enabled)
                        }
                    }
                }

                Section("Nội dung thô (25.000 ký tự đầu)") {
                    ScrollView([.horizontal, .vertical]) {
                        Text(String(payload.rawCode.prefix(25000)))
                            .font(.system(.caption2, design: .monospaced))
                            .textSelection(.enabled)
                    }
                    .frame(maxHeight: 280)
                }
            }
            .listStyle(.insetGrouped)
            .navigationTitle("Kết quả phân tích")
            .navigationBarTitleDisplayMode(.inline)
            .toolbar {
                ToolbarItem(placement: .topBarLeading) {
                    Button("Sao chép", systemImage: "doc.on.doc") {
                        UIPasteboard.general.string = payload.rawCode
                    }
                }
                ToolbarItem(placement: .confirmationAction) {
                    Button("Xong") { dismiss() }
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

                        Section("Script riêng tư (\(appState.scripts.count))") {
                            if appState.scripts.isEmpty {
                                ContentUnavailableView(
                                    "Chưa có script nào",
                                    systemImage: "doc.badge.plus",
                                    description: Text("Nhấn nút + ở góc trên bên phải để thêm loadstring riêng tư.")
                                )
                            } else {
                                ForEach(appState.scripts) { item in
                                    VStack(alignment: .leading, spacing: 6) {
                                        HStack {
                                            Text(item.name)
                                                .font(.headline)
                                            Spacer()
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
                                            Button("Giải mã") {
                                                onInspect(item.loadstringCode)
                                            }
                                            .buttonStyle(.borderedProminent)
                                            .controlSize(.small)

                                            Button("Copy bản gốc") {
                                                UIPasteboard.general.string = item.loadstringCode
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
                        Text("Dùng Face ID, Touch ID hoặc mật mã iPhone để mở khóa các script Private và Script Key.")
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
                    footer: Text("Lưu trong iOS Keychain. Dùng để tải loadstring từ repo GitHub để chế độ Private.")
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
                    footer: Text("Một số loader mã hóa chỉ trả về script khi nhận đúng User-Agent của Roblox.")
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
                    footer: Text("Tùy chọn: gửi kèm header bí mật nếu script lưu trên máy chủ riêng.")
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
