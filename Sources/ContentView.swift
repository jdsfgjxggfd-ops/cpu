import LocalAuthentication
import Security
import SwiftUI
import UIKit
import UniformTypeIdentifiers

private struct LuaExportDocument: FileDocument {
    static var readableContentTypes: [UTType] { [.plainText] }
    var text: String

    init(text: String = "") {
        self.text = text
    }

    init(configuration: ReadConfiguration) throws {
        if let data = configuration.file.regularFileContents,
           let content = String(data: data, encoding: .utf8) {
            self.text = content
        } else {
            self.text = ""
        }
    }

    func fileWrapper(configuration: WriteConfiguration) throws -> FileWrapper {
        FileWrapper(regularFileWithContents: Data(text.utf8))
    }
}

private enum LocalAuthKeychain {
    private static let service = "com.robloxprivate.loadstring.v3"

    static func save(_ value: String, account: String) {
        let data = Data(value.utf8)
        let query: [String: Any] = [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: service,
            kSecAttrAccount as String: account
        ]
        SecItemDelete(query as CFDictionary)
        guard !value.isEmpty else { return }
        var addQuery = query
        addQuery[kSecValueData as String] = data
        SecItemAdd(addQuery as CFDictionary, nil)
    }

    static func load(account: String) -> String {
        let query: [String: Any] = [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: service,
            kSecAttrAccount as String: account,
            kSecReturnData as String: true,
            kSecMatchLimit as String: kSecMatchLimitOne
        ]
        var result: AnyObject?
        let status = SecItemCopyMatching(query as CFDictionary, &result)
        guard status == errSecSuccess,
              let data = result as? Data,
              let string = String(data: data, encoding: .utf8) else {
            return ""
        }
        return string
    }
}

struct ContentView: View {
    @State private var selectedTab = 0

    // Extractor states
    @State private var inputScript = ""
    @State private var extractionMode: ExtractionMode = .thorough
    @State private var isExtracting = false
    @State private var extractionResult: LocalExtractionResult?
    @State private var useFormattedOutput = true
    @State private var errorMessage: String?
    @State private var toastMessage: String?

    // Export & Save Vault states
    @State private var showExporter = false
    @State private var exportDocument = LuaExportDocument()
    @State private var showSaveSheet = false
    @State private var saveScriptName = ""
    @State private var saveGameName = "Roblox"
    @State private var savedScripts: [SavedPrivateScript] = []

    // Private Auth & Lock states
    @State private var githubToken = ""
    @AppStorage("rbx_user_agent") private var userAgent = "Roblox/WinInet"
    @AppStorage("rbx_custom_header_name") private var customHeaderName = ""
    @State private var customHeaderValue = ""
    @AppStorage("rbx_require_faceid") private var requireFaceID = false
    @State private var isUnlocked = true
    @State private var hasCheckedLock = false

    private let vaultStorageKey = "rbx_saved_private_scripts_v3"

    private var parseResult: RobloxParseResult {
        ObfuscatedLoadstringEngine.parse(inputScript)
    }

    private var activeOutputCode: String {
        guard let result = extractionResult else { return "" }
        return useFormattedOutput ? result.formattedLocalCode : result.rawLocalCode
    }

    private var previewCode: String {
        let full = activeOutputCode
        if full.count > 25_000 {
            return String(full.prefix(25_000))
                + "\n\n-- [Đang xem trước 25.000 / \(full.count) ký tự để mượt máy — bấm Copy Local hoặc Lưu file để lấy trọn 100%]"
        }
        return full
    }

    var body: some View {
        Group {
            if isUnlocked {
                mainTabs
            } else {
                lockScreen
            }
        }
        .overlay(alignment: .top) {
            if let toast = toastMessage {
                Text(toast)
                    .font(.footnote.weight(.semibold))
                    .foregroundStyle(.white)
                    .padding(.horizontal, 14)
                    .padding(.vertical, 9)
                    .background(.black.opacity(0.85), in: Capsule())
                    .padding(.top, 10)
                    .transition(.move(edge: .top).combined(with: .opacity))
            }
        }
        .animation(.easeInOut(duration: 0.2), value: toastMessage)
        .onAppear {
            loadPersistedData()
            if !hasCheckedLock {
                hasCheckedLock = true
                if requireFaceID {
                    isUnlocked = false
                    authenticateFaceID()
                }
            }
        }
        .fileExporter(
            isPresented: $showExporter,
            document: exportDocument,
            contentType: .plainText,
            defaultFilename: extractionResult?.suggestedFilename ?? "script_local.lua"
        ) { result in
            switch result {
            case .success:
                showToast("Đã lưu file .lua thành công")
            case .failure(let err):
                errorMessage = "Không thể lưu file: \(err.localizedDescription)"
            }
        }
        .sheet(isPresented: $showSaveSheet) {
            saveToVaultSheet
        }
    }

    // MARK: - Main Tabs

    private var mainTabs: some View {
        TabView(selection: $selectedTab) {
            extractorTab
                .tabItem {
                    Label("Tách Local", systemImage: "doc.text.magnifyingglass")
                }
                .tag(0)

            vaultTab
                .tabItem {
                    Label("Kho Script", systemImage: "folder.fill")
                }
                .tag(1)

            privateAuthTab
                .tabItem {
                    Label("Private Auth", systemImage: "key.fill")
                }
                .tag(2)
        }
    }

    // MARK: - Tab 1: Extractor

    private var extractorTab: some View {
        NavigationStack {
            ScrollView {
                VStack(alignment: .leading, spacing: 16) {
                    inputSection
                    modeSelectorSection
                    actionButtonSection

                    if let err = errorMessage {
                        HStack(alignment: .top, spacing: 10) {
                            Image(systemName: "exclamationmark.triangle.fill")
                                .foregroundStyle(.orange)
                            Text(err)
                                .font(.footnote)
                                .foregroundStyle(.primary)
                        }
                        .padding(12)
                        .frame(maxWidth: .infinity, alignment: .leading)
                        .background(Color.orange.opacity(0.14), in: RoundedRectangle(cornerRadius: 12))
                    }

                    if let result = extractionResult {
                        resultSection(result)
                    }
                }
                .padding()
            }
            .navigationTitle("RBX Local v3.1")
            .toolbar {
                ToolbarItemGroup(placement: .topBarTrailing) {
                    Button {
                        if let clip = UIPasteboard.general.string {
                            inputScript = clip
                            showToast("Đã dán từ bảng nhớ tạm")
                        }
                    } label: {
                        Label("Dán", systemImage: "doc.on.clipboard")
                    }

                    if !inputScript.isEmpty {
                        Button(role: .destructive) {
                            inputScript = ""
                            extractionResult = nil
                            errorMessage = nil
                        } label: {
                            Image(systemName: "trash")
                        }
                    }
                }
            }
        }
    }

    private var inputSection: some View {
        VStack(alignment: .leading, spacing: 8) {
            HStack {
                Text("Link hoặc Loadstring Roblox")
                    .font(.headline)
                Spacer()
                Button("Ẩn phím") {
                    hideKeyboard()
                }
                .font(.caption)
            }

            TextEditor(text: $inputScript)
                .font(.system(.footnote, design: .monospaced))
                .frame(minHeight: 120, maxHeight: 180)
                .padding(8)
                .background(Color(.secondarySystemBackground), in: RoundedRectangle(cornerRadius: 12))
                .overlay(
                    RoundedRectangle(cornerRadius: 12)
                        .stroke(parseResult.isValid ? Color.green.opacity(0.5) : Color.gray.opacity(0.25), lineWidth: 1)
                )
                .autocorrectionDisabled()
                .textInputAutocapitalization(.never)

            HStack(spacing: 6) {
                Image(systemName: parseResult.isValid ? "checkmark.circle.fill" : "info.circle")
                    .foregroundStyle(parseResult.isValid ? .green : .secondary)
                Text(parseResult.summary)
                    .font(.caption)
                    .foregroundStyle(.secondary)
            }
        }
    }

    private var modeSelectorSection: some View {
        VStack(alignment: .leading, spacing: 6) {
            Text("Chế độ tách & lọc local")
                .font(.subheadline.weight(.semibold))

            Picker("Chế độ tách", selection: $extractionMode) {
                ForEach(ExtractionMode.allCases) { mode in
                    Text(mode.rawValue).tag(mode)
                }
            }
            .pickerStyle(.segmented)

            Text(extractionMode.subtitle)
                .font(.caption)
                .foregroundStyle(.secondary)
        }
        .padding(12)
        .background(Color(.secondarySystemBackground), in: RoundedRectangle(cornerRadius: 12))
    }

    private var actionButtonSection: some View {
        Button {
            hideKeyboard()
            runExtraction()
        } label: {
            HStack(spacing: 10) {
                if isExtracting {
                    ProgressView()
                        .tint(.white)
                    Text("Đang tách (\(extractionMode.rawValue))...")
                } else {
                    Image(systemName: "wand.and.stars")
                    Text("Lấy ra dạng Local (.lua)")
                }
            }
            .font(.headline)
            .frame(maxWidth: .infinity)
            .padding(.vertical, 14)
            .background(parseResult.isValid && !isExtracting ? Color.blue : Color.gray)
            .foregroundStyle(.white)
            .clipShape(RoundedRectangle(cornerRadius: 14))
        }
        .disabled(!parseResult.isValid || isExtracting)
    }

    @ViewBuilder
    private func resultSection(_ result: LocalExtractionResult) -> some View {
        VStack(alignment: .leading, spacing: 14) {
            Divider()

            HStack {
                Text("Bản Local Luau")
                    .font(.title3.bold())
                Spacer()
                Text(result.report.obfuscatorName)
                    .font(.caption.weight(.semibold))
                    .padding(.horizontal, 8)
                    .padding(.vertical, 4)
                    .background(
                        (result.report.isVMObfuscated ? Color.orange : Color.green).opacity(0.18),
                        in: Capsule()
                    )
                    .foregroundStyle(result.report.isVMObfuscated ? .orange : .green)
            }

            Toggle(isOn: $useFormattedOutput) {
                VStack(alignment: .leading, spacing: 2) {
                    Text("Tách dòng & lọc local (đã giải mã)")
                        .font(.subheadline.weight(.medium))
                    Text(useFormattedOutput ? "Đang hiện bản đã lọc, gộp chuỗi & tách dòng" : "Đang hiện bản thô nguyên gốc tải từ nguồn")
                        .font(.caption)
                        .foregroundStyle(.secondary)
                }
            }
            .padding(12)
            .background(Color(.secondarySystemBackground), in: RoundedRectangle(cornerRadius: 12))

            // Quick Actions
            HStack(spacing: 10) {
                Button {
                    UIPasteboard.general.string = activeOutputCode
                    showToast("Đã copy \(activeOutputCode.count) ký tự")
                } label: {
                    Label("Copy Local", systemImage: "doc.on.doc")
                        .font(.subheadline.weight(.semibold))
                        .frame(maxWidth: .infinity)
                        .padding(.vertical, 10)
                        .background(Color.blue.opacity(0.14), in: RoundedRectangle(cornerRadius: 10))
                }

                Button {
                    exportDocument = LuaExportDocument(text: activeOutputCode)
                    showExporter = true
                } label: {
                    Label("Lưu .lua", systemImage: "square.and.arrow.down")
                        .font(.subheadline.weight(.semibold))
                        .frame(maxWidth: .infinity)
                        .padding(.vertical, 10)
                        .background(Color.green.opacity(0.14), in: RoundedRectangle(cornerRadius: 10))
                }

                Button {
                    saveScriptName = result.suggestedFilename.replacingOccurrences(of: "_local.lua", with: "")
                    showSaveSheet = true
                } label: {
                    Image(systemName: "bookmark.fill")
                        .font(.subheadline.weight(.semibold))
                        .padding(.horizontal, 14)
                        .padding(.vertical, 10)
                        .background(Color.purple.opacity(0.14), in: RoundedRectangle(cornerRadius: 10))
                }
            }

            // Report & Warnings
            VStack(alignment: .leading, spacing: 6) {
                Text("Đánh giá: \(result.report.mobileAssessment)")
                    .font(.caption.weight(.semibold))
                Text("Gỡ: \(result.layersUnwrapped) lớp • Entropy: \(String(format: "%.2f", result.report.entropy)) • SHA: \(result.report.sha256Short)")
                    .font(.caption2)
                    .foregroundStyle(.secondary)

                ForEach(result.report.warnings, id: \.self) { warn in
                    Label(warn, systemImage: "exclamationmark.circle.fill")
                        .font(.caption)
                        .foregroundStyle(.orange)
                }

                if !result.report.hiddenURLs.isEmpty {
                    DisclosureGroup("URL phát hiện (\(result.report.hiddenURLs.count))") {
                        VStack(alignment: .leading, spacing: 4) {
                            ForEach(result.report.hiddenURLs, id: \.self) { url in
                                Text(url)
                                    .font(.system(.caption2, design: .monospaced))
                                    .textSelection(.enabled)
                                    .padding(.vertical, 2)
                            }
                        }
                        .frame(maxWidth: .infinity, alignment: .leading)
                    }
                    .font(.caption.weight(.semibold))
                }
            }
            .padding(12)
            .frame(maxWidth: .infinity, alignment: .leading)
            .background(Color(.secondarySystemBackground), in: RoundedRectangle(cornerRadius: 12))

            // Steps & Locals
            DisclosureGroup("Các bước đã gỡ (\(result.stepLog.count))") {
                VStack(alignment: .leading, spacing: 4) {
                    ForEach(Array(result.stepLog.enumerated()), id: \.offset) { idx, step in
                        Text("\(idx + 1). \(step)")
                            .font(.caption)
                            .foregroundStyle(.secondary)
                    }
                }
                .frame(maxWidth: .infinity, alignment: .leading)
                .padding(.top, 4)
            }
            .font(.subheadline.weight(.semibold))

            if !result.localDeclarations.isEmpty {
                DisclosureGroup("Biến local phát hiện (\(result.localDeclarations.count))") {
                    ScrollView(.horizontal, showsIndicators: false) {
                        HStack(spacing: 6) {
                            ForEach(result.localDeclarations.prefix(40), id: \.self) { decl in
                                Text(decl)
                                    .font(.system(.caption2, design: .monospaced))
                                    .padding(.horizontal, 8)
                                    .padding(.vertical, 4)
                                    .background(Color.blue.opacity(0.12), in: Capsule())
                            }
                        }
                        .padding(.vertical, 4)
                    }
                }
                .font(.subheadline.weight(.semibold))
            }

            // Code Preview
            VStack(alignment: .leading, spacing: 6) {
                Text("Xem trước mã nguồn (\(activeOutputCode.count) ký tự)")
                    .font(.caption.weight(.semibold))
                    .foregroundStyle(.secondary)

                ScrollView([.vertical, .horizontal]) {
                    Text(previewCode)
                        .font(.system(size: 11.5, design: .monospaced))
                        .textSelection(.enabled)
                        .frame(maxWidth: .infinity, alignment: .leading)
                        .padding(10)
                }
                .frame(height: 360)
                .background(Color(.secondarySystemBackground), in: RoundedRectangle(cornerRadius: 12))
            }
        }
    }

    // MARK: - Tab 2: Vault

    private var vaultTab: some View {
        NavigationStack {
            List {
                if savedScripts.isEmpty {
                    ContentUnavailableView(
                        "Kho script trống",
                        systemImage: "tray",
                        description: Text("Sau khi tách xong, bấm biểu tượng dấu trang để lưu bản local vào đây.")
                    )
                } else {
                    ForEach(savedScripts) { item in
                        VStack(alignment: .leading, spacing: 6) {
                            HStack {
                                Text(item.name)
                                    .font(.headline)
                                Spacer()
                                Text(item.gameName)
                                    .font(.caption)
                                    .padding(.horizontal, 8)
                                    .padding(.vertical, 3)
                                    .background(Color.blue.opacity(0.15), in: Capsule())
                            }

                            Text(ObfuscatedLoadstringEngine.maskSensitive(item.loadstringCode))
                                .font(.system(.caption2, design: .monospaced))
                                .foregroundStyle(.secondary)
                                .lineLimit(2)

                            HStack(spacing: 12) {
                                Button("Mở lại") {
                                    inputScript = item.loadstringCode
                                    selectedTab = 0
                                    showToast("Đã nạp \(item.name)")
                                }
                                .font(.caption.weight(.semibold))

                                if let localCode = item.localExtractedCode, !localCode.isEmpty {
                                    Button("Copy Local") {
                                        UIPasteboard.general.string = localCode
                                        showToast("Đã copy bản local của \(item.name)")
                                    }
                                    .font(.caption.weight(.semibold))
                                    .foregroundStyle(.green)
                                }
                            }
                            .padding(.top, 2)
                        }
                        .padding(.vertical, 4)
                    }
                    .onDelete { offsets in
                        savedScripts.remove(atOffsets: offsets)
                        persistScripts()
                    }
                }
            }
            .navigationTitle("Kho Script Local")
        }
    }

    // MARK: - Tab 3: Private Auth

    private var privateAuthTab: some View {
        NavigationStack {
            Form {
                Section("GitHub Private Repo") {
                    SecureField("GitHub Personal Access Token (ghp_...)", text: $githubToken)
                        .autocorrectionDisabled()
                        .textInputAutocapitalization(.never)
                        .onChange(of: githubToken) {
                            LocalAuthKeychain.save(githubToken, account: "github_token")
                        }
                }

                Section("Header tùy chỉnh (tuỳ chọn)") {
                    TextField("User-Agent", text: $userAgent)
                        .autocorrectionDisabled()
                        .textInputAutocapitalization(.never)

                    TextField("Tên Header (vd: X-Api-Key)", text: $customHeaderName)
                        .autocorrectionDisabled()
                        .textInputAutocapitalization(.never)

                    SecureField("Giá trị Header", text: $customHeaderValue)
                        .autocorrectionDisabled()
                        .textInputAutocapitalization(.never)
                        .onChange(of: customHeaderValue) {
                            LocalAuthKeychain.save(customHeaderValue, account: "custom_header_value")
                        }
                }

                Section("Bảo mật") {
                    Toggle("Khóa ứng dụng bằng Face ID", isOn: $requireFaceID)
                }
            }
            .navigationTitle("Private Auth")
        }
    }

    // MARK: - Sheets & Lock Screen

    private var saveToVaultSheet: some View {
        NavigationStack {
            Form {
                TextField("Tên script", text: $saveScriptName)
                TextField("Tên game", text: $saveGameName)
            }
            .navigationTitle("Lưu vào Kho Script")
            .toolbar {
                ToolbarItem(placement: .cancellationAction) {
                    Button("Hủy") { showSaveSheet = false }
                }
                ToolbarItem(placement: .confirmationAction) {
                    Button("Lưu") {
                        let name = saveScriptName.trimmingCharacters(in: .whitespacesAndNewlines)
                        let newItem = SavedPrivateScript(
                            name: name.isEmpty ? "Script mới" : name,
                            gameName: saveGameName.isEmpty ? "Roblox" : saveGameName,
                            loadstringCode: inputScript,
                            isPrivateRepo: !githubToken.isEmpty,
                            lastHash: extractionResult?.report.sha256Short,
                            localExtractedCode: activeOutputCode
                        )
                        savedScripts.insert(newItem, at: 0)
                        persistScripts()
                        showSaveSheet = false
                        showToast("Đã lưu vào Kho Script")
                    }
                }
            }
        }
        .presentationDetents([.medium])
    }

    private var lockScreen: some View {
        VStack(spacing: 18) {
            Image(systemName: "faceid")
                .font(.system(size: 56))
                .foregroundStyle(.blue)
            Text("RBX Private đã khóa")
                .font(.title2.bold())
            Button("Mở khóa bằng Face ID") {
                authenticateFaceID()
            }
            .buttonStyle(.borderedProminent)
        }
        .padding()
    }

    // MARK: - Helpers

    private func runExtraction() {
        isExtracting = true
        errorMessage = nil
        let source = inputScript
        let mode = extractionMode
        let config = PrivateFetchConfig(
            githubToken: githubToken,
            userAgent: userAgent,
            customHeaderName: customHeaderName,
            customHeaderValue: customHeaderValue
        )

        Task {
            do {
                let result = try await ObfuscatedLoadstringEngine.extractToLocal(
                    from: source,
                    config: config,
                    mode: mode
                )
                extractionResult = result
                useFormattedOutput = true
                showToast("Tách xong (\(mode.rawValue))")
            } catch {
                errorMessage = error.localizedDescription
            }
            isExtracting = false
        }
    }

    private func authenticateFaceID() {
        let context = LAContext()
        var err: NSError?
        if context.canEvaluatePolicy(.deviceOwnerAuthentication, error: &err) {
            context.evaluatePolicy(
                .deviceOwnerAuthentication,
                localizedReason: "Mở khóa kho script loadstring riêng tư."
            ) { success, _ in
                DispatchQueue.main.async {
                    if success { isUnlocked = true }
                }
            }
        } else {
            isUnlocked = true
        }
    }

    private func loadPersistedData() {
        githubToken = LocalAuthKeychain.load(account: "github_token")
        customHeaderValue = LocalAuthKeychain.load(account: "custom_header_value")
        if let data = UserDefaults.standard.data(forKey: vaultStorageKey),
           let decoded = try? JSONDecoder().decode([SavedPrivateScript].self, from: data) {
            savedScripts = decoded
        }
    }

    private func persistScripts() {
        if let data = try? JSONEncoder().encode(savedScripts) {
            UserDefaults.standard.set(data, forKey: vaultStorageKey)
        }
    }

    private func showToast(_ msg: String) {
        toastMessage = msg
        DispatchQueue.main.asyncAfter(deadline: .now() + 2.2) {
            if toastMessage == msg {
                toastMessage = nil
            }
        }
    }

    private func hideKeyboard() {
        UIApplication.shared.sendAction(#selector(UIResponder.resignFirstResponder), to: nil, from: nil, for: nil)
    }
}
