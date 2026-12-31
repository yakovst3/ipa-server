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
    @Published var certificateNote = "אין תעודה - התקנה מהדף כבויה"
    private var server: LocalServer?
    private var store: CertStore?

    var documents: URL {
        FileManager.default.urls(for: .documentDirectory, in: .userDomainMask)[0]
    }

    func start() {
        guard server == nil else { return }
        let store = CertStore(documents: documents)
        self.store = store
        let signing = IdentityResolver.resolve(documents: documents)
        do {
            let server = try LocalServer(documents: documents, signing: signing)
            try server.start()
            self.server = server
            address = server.address
            secure = server.secure
            running = true
            error = ""
            if let signing = signing {
                certificateNote = signing.detail
            }
            refresh()
        } catch {
            self.error = error.localizedDescription
            running = false
            return
        }
        // A newer public certificate is picked up without the user doing
        // anything: the server is restarted once it arrives.
        let hadPublic = signing?.kind == "public"
        store.refreshIfNeeded { [weak self] loaded in
            guard let self = self, let loaded = loaded else { return }
            self.certificateNote = "תעודה ציבורית: \(loaded.hostname)"
            if !hadPublic {
                self.stop()
                self.start()
            }
        }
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
