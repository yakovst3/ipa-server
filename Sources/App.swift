import SwiftUI

@main
struct IPAServerApp: App {
    @StateObject private var model = Model()
    var body: some Scene {
        WindowGroup {
            ContentView(model: model)
        }
    }
}

final class Model: ObservableObject {
    @Published var running = false
    @Published var address = ""
    @Published var files: [FileItem] = []
    @Published var error = ""
    @Published var secure = false
    @Published var certificateNote = "אין תעודה מקומית - התקנה מהדף כבויה"
    @Published var certificateTrace = ""
    @Published var serverNote = ""
    @Published var documentsNote = ""
    private var server: LocalServer?
    private var retries = 0

    var documents: URL {
        FileManager.default.urls(for: .documentDirectory, in: .userDomainMask)[0]
    }

    /// A visible file, so the app's folder is never empty: an empty container
    /// can stay hidden from Files and from a-Shell's picker.
    func ensureVisibleFolder() {
        let manager = FileManager.default
        let marker = documents.appendingPathComponent("קרא אותי.txt")
        guard !manager.fileExists(atPath: marker.path) else { return }
        let text = """
        התיקייה הזאת היא מה שהאפליקציה מגישה לרשת.

        קבצי IPA שתשימו כאן יופיעו בדף של השרת, ואפשר יהיה להתקין אותם משם.
        אפשר להעביר לכאן קבצים דרך קבצים ← באייפון שלי ← שרת IPA, או להעלות אותם מהדף.

        הקובץ הזה קיים כדי שהתיקייה תופיע בקבצים גם כשהיא ריקה.
        """
        try? text.write(to: marker, atomically: true, encoding: .utf8)
    }

    func start() {
        guard server == nil else { return }
        ensureVisibleFolder()
        let probe = documents.appendingPathComponent(".write-test")
        let writable = (try? Data("x".utf8).write(to: probe)) != nil
        try? FileManager.default.removeItem(at: probe)
        documentsNote = "\(documents.path) - \(writable ? "כתיבה לתיקייה עובדת" : "כתיבה לתיקייה נכשלה")"
        let resolved = IdentityResolver.resolve(documents: documents)
        let signing = resolved.identity
        certificateNote = resolved.note
        certificateTrace = resolved.trace
        // Also on disk: the card can be hard to read from a screenshot, and
        // the file can be opened in Files or sent as is.
        try? resolved.trace.write(to: documents.appendingPathComponent("אבחון.txt"),
                                  atomically: true, encoding: .utf8)
        do {
            let server = try LocalServer(documents: documents, signing: signing)
            server.onFailure = { [weak self] text in
                DispatchQueue.main.async { self?.serverNote = text }
            }
            try server.start()
            self.server = server
            address = server.address
            secure = server.secure
            running = true
            error = ""
            refresh()
        } catch {
            self.error = error.localizedDescription
            running = false
            return
        }
        // The keychain pairs a certificate with its key a moment after the
        // add, so a first launch can miss it. Two quiet retries cost nothing.
        if signing == nil && retries < 2 {
            retries += 1
            DispatchQueue.main.asyncAfter(deadline: .now() + 1.2) { [weak self] in
                guard let self = self, !self.secure else { return }
                self.stop()
                self.start()
            }
        }
    }

    func retry() {
        retries = 0
        stop()
        start()
    }

    func stop() {
        server?.stop()
        server = nil
        running = false
    }

    func refresh() {
        let manager = FileManager.default
        let items = (try? manager.contentsOfDirectory(at: documents, includingPropertiesForKeys: [.fileSizeKey, .contentModificationDateKey])) ?? []
        files = items.filter { $0.pathExtension.lowercased() == "ipa" }
            .compactMap { url in
                let values = try? url.resourceValues(forKeys: [.fileSizeKey, .contentModificationDateKey])
                return FileItem(name: url.lastPathComponent,
                                size: Int64(values?.fileSize ?? 0),
                                modified: values?.contentModificationDate ?? Date())
            }
            .sorted { $0.name.localizedStandardCompare($1.name) == .orderedAscending }
    }
}

struct FileItem: Identifiable {
    var id: String { name }
    let name: String
    let size: Int64
    let modified: Date
}

struct ContentView: View {
    @ObservedObject var model: Model

    var body: some View {
        NavigationView {
            List {
                Section(header: Text("השרת")) {
                    HStack {
                        Text(model.running ? "פעיל" : "כבוי")
                            .foregroundColor(model.running ? .green : .secondary)
                        Spacer()
                        Button(model.running ? "עצור" : "הפעל") {
                            model.running ? model.stop() : model.start()
                        }
                    }
                    if model.running {
                        Text(model.address)
                            .font(.system(.footnote, design: .monospaced))
                            .textSelection(.enabled)
                    }
                    Text(model.certificateNote).font(.footnote).foregroundColor(model.secure ? .secondary : .orange)
                    if !model.documentsNote.isEmpty {
                        Text(model.documentsNote)
                            .font(.system(size: 11, design: .monospaced))
                            .foregroundColor(.secondary)
                            .textSelection(.enabled)
                    }
                    if !model.serverNote.isEmpty {
                        Text(model.serverNote).font(.footnote).foregroundColor(.red)
                    }
                    if !model.secure {
                        Button("בדוק תעודה שוב") { model.retry() }
                        Text(model.certificateTrace)
                            .font(.system(size: 11, design: .monospaced))
                            .foregroundColor(.secondary)
                            .textSelection(.enabled)
                    }
                    if !model.error.isEmpty {
                        Text(model.error).font(.footnote).foregroundColor(.red)
                    }
                }
                Section(header: Text("קבצי IPA בתיקייה")) {
                    if model.files.isEmpty {
                        Text("אין כאן קבצים. העבר אליהם IPA דרך קבצים ← באייפון שלי ← שרת IPA.")
                            .font(.footnote).foregroundColor(.secondary)
                    }
                    ForEach(model.files) { item in
                        VStack(alignment: .leading, spacing: 2) {
                            Text(item.name).font(.body)
                            Text(ByteCountFormatter.string(fromByteCount: item.size, countStyle: .file))
                                .font(.caption).foregroundColor(.secondary)
                        }
                    }
                }
                Section(footer: Text("הדף פתוח רק כשהאפליקציה בחזית. מכשיר אחר ברשת פותח את הכתובת שלמעלה בספארי.")) {
                    EmptyView()
                }
            }
            .navigationTitle("שרת IPA")
            .onAppear { model.start() }
            .refreshable { model.refresh() }
        }
        .environment(\.layoutDirection, .rightToLeft)
    }
}
