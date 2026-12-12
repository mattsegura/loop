import SwiftUI

@main
struct LoopApp: App {
    @Environment(\.scenePhase) private var phase
    var body: some Scene {
        WindowGroup {
            Console().privacySensitive().overlay {
                if phase != .active { Color.black.ignoresSafeArea() }
            }
        }
    }
}

struct Console: View {
    @Environment(\.scenePhase) private var phase
    @State private var link: Link?
    @State private var entry = ""
    @State private var data: Payload = [:]
    @State private var busy = false
    @State private var message = ""
    @State private var draft = ""
    @State private var ticket = ""
    @State private var input = ""
    @State private var operation = ""
    @State private var status = ""
    @State private var output = ""
    @State private var deadline: ContinuousClock.Instant?
    private var role: RestrictedRole? {
        #if os(tvOS)
        RestrictedRole.from(data, displayOnly: true)
        #else
        RestrictedRole.from(data, displayOnly: false)
        #endif
    }

    var body: some View {
        NavigationStack {
            ScrollView {
                VStack(alignment: .leading, spacing: 22) {
                    Label("LOOP", systemImage: "infinity").font(.headline).foregroundStyle(.mint)
                    if let link {
                        Text(role == .questions ? "Ask a question" : (data["target"] as? String ?? "Overview")).font(.largeTitle.bold())
                        Text(link.origin).font(.footnote.monospaced()).foregroundStyle(.secondary)
                        if role == .display {
                            LazyVGrid(columns: [.init(.flexible()), .init(.flexible())], spacing: 16) {
                                ForEach(["waiting","devices","offers","activity"], id: \.self) { key in
                                    VStack(alignment: .leading, spacing: 10) {
                                        Text(key.capitalized).foregroundStyle(.secondary)
                                        Text("\(data[key] as? Int ?? 0)").font(.largeTitle.bold())
                                    }.frame(maxWidth: .infinity, alignment: .leading)
                                     .padding(24).background(.thinMaterial, in: RoundedRectangle(cornerRadius: 20))
                                }
                            }
                        }
                        #if os(iOS)
                        if let role, role != .display {
                            Text(role == .questions ? "Confirm the recipient’s device ID" : "Verified endpoint").font(.headline)
                            Text(data["peer"] as? String ?? "").font(.caption.monospaced()).textSelection(.enabled)
                            if role == .review { inbox } else { compose(role) }
                        }
                        #endif
                        HStack {
                            Button("Refresh") { refresh() }
                            Button("Disconnect", role: .destructive) { reset() }
                        }
                    } else {
                        #if os(tvOS)
                        Text("Your Loop at a glance").font(.largeTitle.bold())
                        Text("Enter a private HTTPS display link from your Loop device.")
                        #else
                        Text("Connect to Loop").font(.largeTitle.bold())
                        Text("Use a private HTTPS link for questions, actions, reviews or display. The link stays in memory until you disconnect.")
                        #endif
                        SecureField("Private link", text: $entry).autocorrectionDisabled().textInputAutocapitalization(.never)
                            .padding().background(.thinMaterial, in: RoundedRectangle(cornerRadius: 16))
                        Button("Connect") {
                            do {
                                link = try Link(entry.trimmingCharacters(in: .whitespacesAndNewlines))
                                entry = ""
                                refresh()
                            } catch { message = "Use a private HTTPS link from Loop." }
                        }.buttonStyle(.borderedProminent)
                    }
                    if busy { ProgressView() }
                    if !message.isEmpty { Text(message).foregroundStyle(.orange) }
                }.disabled(busy).frame(maxWidth: 840, alignment: .leading).padding(28)
            }.tint(.mint)
        }.preferredColorScheme(.dark)
        .task(id: deadline) {
            guard let end = deadline else { return }
            do { try await ContinuousClock().sleep(until: end) } catch { return }
            if !Task.isCancelled && deadline == end { expire() }
        }
        .task {
            while !Task.isCancelled {
                do { try await Task.sleep(for: .seconds(15)) } catch { return }
                if phase == .active && !busy && ticket.isEmpty && (role == .display || role == .review) { refresh() }
            }
        }
    }

    #if os(iOS)
    @ViewBuilder private var inbox: some View {
        if ticket.isEmpty {
            let waiting = (data["requests"] as? [Payload] ?? []).filter { $0["status"] as? String == "waiting" }
            Text("\(waiting.count) waiting for review").font(.title2.bold())
            ForEach(waiting.compactMap { $0["ticket"] as? String }, id: \.self) { id in
                Button("Review · \(id.suffix(10))") {
                    send("review", ["ticket": id]) { r in
                        guard r["status"] as? String == "waiting", r["ticket"] as? String == id,
                              let exact = r["input"] as? String else { refresh(); return }
                        ticket = id
                        input = String(reflecting: exact)
                    }
                }.buttonStyle(.bordered)
            }
        } else {
            Text("Exact input").font(.headline)
            Text(verbatim: input).font(.body.monospaced()).textSelection(.enabled)
            Button("Run once") { decide("once") }.buttonStyle(.borderedProminent)
            Button("Decline", role: .destructive) { decide("decline") }
            Button("Back") { ticket = ""; input = ""; refresh() }
        }
    }
    private func decide(_ op: String) {
        let id = ticket
        ticket = ""; input = ""
        send(op, ["ticket": id]) { _ in refresh() }
    }
    @ViewBuilder private func compose(_ mode: RestrictedRole) -> some View {
        let question = mode == .questions
        let offer = (data["offers"] as? [Payload])?.first?["offer"] as? String
        if !operation.isEmpty {
            Text(status.capitalized).font(.headline)
            Text(operation).font(.caption.monospaced()).textSelection(.enabled)
            if !output.isEmpty { Text(verbatim: output).textSelection(.enabled) }
            if status == "waiting" && question {
                Text("Keep this session open to check for a reply before the link expires.")
            }
            Button(question ? "Check reply" : "Check result") { request(mode, .check) }
            if status == "waiting" {
                Button("Cancel request", role: .destructive) { request(mode, .cancel) }
            } else if ["replied", "declined", "cancelled", "expired", "changed", "succeeded", "failed"].contains(status) {
                Button(question ? "New question" : "New request") {
                    operation = ""; output = ""; draft = ""; status = ""; refresh()
                }
            }
        } else if question || offer != nil {
            Text(question
                ? "The recipient sees a guest label and the sending device’s identity. Its owner can also check your reply."
                : "The owner will review this input.")
            TextField(question ? "Enter your question" : "Enter your request", text: $draft, axis: .vertical)
                .textFieldStyle(.roundedBorder).lineLimit(3...12)
            Text("\(draft.utf8.count) / \(mode.inputLimit) bytes").font(.caption)
            Button(question ? "Send question" : "Request run") {
                request(mode, .submit, offer: offer)
            }.buttonStyle(.borderedProminent)
                .disabled(mode.request(.submit, id: "preview", text: draft, offer: offer) == nil)
        } else { Text("This offer is unavailable.") }
    }

    private func request(_ mode: RestrictedRole, _ action: RestrictedRole.Action, offer: String? = nil) {
        guard !busy, role == mode, operation.isEmpty == (action == .submit),
              action != .cancel || status == "waiting" else { return }
        let id = action == .submit ? UUID().uuidString.lowercased() : operation
        guard let (op, fields) = mode.request(action, id: id, text: draft, offer: offer) else { return }
        if action == .submit { operation = id; status = "submitting" }
        send(op, fields) { result in
            guard operation == id else { return }
            status = result["status"] as? String ?? "unknown"
            output = result["result"] as? String ?? ""
            draft = ""
        }
    }
    #endif

    private func refresh() {
        send("snapshot") { reply in
            #if os(tvOS)
            let displayOnly = true
            #else
            let displayOnly = false
            #endif
            guard let next = RestrictedRole.from(reply, displayOnly: displayOnly) else {
                reset(); message = "Use a restricted link for this device."; return
            }
            if !data.isEmpty && (next != role || data["peer"] as? String != reply["peer"] as? String ||
                                  data["target"] as? String != reply["target"] as? String) {
                reset(); message = "The destination changed. Verify a fresh link."; return
            }
            data = reply
        }
    }

    private func expire() {
        reset()
        message = "This private link is invalid or has expired. Ask the owner to check pending requests before using a new link."
    }

    private func send(_ op: String, _ fields: Payload = [:], _ done: @escaping (Payload) -> Void) {
        guard let link, !busy else { return }
        if let deadline, deadline <= .now { expire(); return }
        busy = true
        message = ""
        Task { @MainActor in
            do {
                let (result, end) = try await link.call(op, fields)
                guard self.link === link else { return }
                if let end { deadline = min(deadline ?? end, end) }
                if let deadline, deadline <= .now { expire(); return }
                busy = false
                done(result)
            } catch {
                guard self.link === link else { return }
                busy = false
                if case LinkError.expired = error { expire(); return }
                if case LinkError.questionNotSent = error {
                    operation = ""; status = ""
                    message = "Question not sent. Check the connection and whether the recipient accepts questions."
                    return
                }
                if role == nil { reset() }
                if status == "submitting" { status = "unconfirmed" }
                message = operation.isEmpty
                    ? "Check the link and connection. Check existing requests before retrying."
                    : "Delivery is uncertain. Check the original request before sending again."
            }
        }
    }
    private func reset() {
        link?.close()
        link = nil
        busy = false; deadline = nil
        data = [:]
        draft = ""; ticket = ""; input = ""; operation = ""; status = ""; output = ""; message = ""
    }
}
