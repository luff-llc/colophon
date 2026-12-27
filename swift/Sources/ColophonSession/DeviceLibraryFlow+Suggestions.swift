import ColophonKit
import ColophonKeys
import Foundation
import os

// Changes apps and agents with propose access suggested, waiting for the person to accept or decline.
extension DeviceLibraryFlow {
    public func suggestions() async -> (rows: [LibrarySuggestion], complete: Bool) {
        guard let session, session.hasUsableContent else { return ([], false) }
        let context = session.context
        var found: [LibrarySuggestion] = []
        var complete = true
        // `library` holds which app is the default for each kind: an app from another maker suggests itself there.
        for namespace in app.namespaces + (app.namespaces.contains("library") ? [] : ["library"])
            where namespace != ColophonSession.deviceNamespace {
            guard !Task.isCancelled, self.session === session, session.context == context,
                  session.hasUsableContent else { return ([], false) }
            do {
                let waiting = try await session.suggestions(in: namespace)
                found += await Self.review(waiting, session: session)
            } catch {
                complete = false
            }
        }
        if complete { complete = await session.worker.suggestionReadComplete() }
        guard !Task.isCancelled, self.session === session, session.context == context,
              session.hasUsableContent else { return ([], false) }
        return (found, complete)
    }

    public func accept(_ suggestion: LibrarySuggestion) async { await resolve(suggestion, accept: true) }

    public func decline(_ suggestion: LibrarySuggestion) async { await resolve(suggestion, accept: false) }

    public func answer(_ suggestions: [LibrarySuggestion], accept: Bool) async -> [LibrarySuggestion.ID: SuggestionAnswer] {
        var answers: [LibrarySuggestion.ID: SuggestionAnswer] = [:]
        // Nothing is thrown: each row has its own answer.
        try? await alone { session in
            let context = session.context
            var signed: [LibrarySuggestion] = []
            var asking: [LibrarySuggestion] = [], left: [LibraryLeftBehind] = []
            // An app's registration is answered with the row that offers the app as a default.
            let twins = Set(suggestions.compactMap(\.registrationID))
            for suggestion in suggestions where !twins.contains(suggestion.id) && answers[suggestion.id] == nil
                && !signed.contains(where: { $0.id == suggestion.id }) {
                guard self.session === session, session.context == context else { break }
                do {
                    // Each is read again: an answer before it may have changed what it is about.
                    if !accept || suggestion.canAccept, try await sign(suggestion, accept: accept, in: session) {
                        signed.append(suggestion)
                    } else {
                        answers[suggestion.id] = .notAnswered(nil)
                    }
                } catch {
                    answers[suggestion.id] = .notAnswered(failed(error))
                    guard case SessionError.leavesBehind(let who) = error else { continue }
                    asking.append(suggestion)
                    left += who.filter { one in !left.contains { $0.id == one.id } }
                }
            }
            // One question for all that wait for the person's word (`leavingBehind`); a yes answers those again.
            let again = asking
            _ = asks(SessionError.leavesBehind(left), toRun: { [weak self] in _ = await self?.answer(again, accept: accept) })
            guard !signed.isEmpty else { return }
            for suggestion in signed { answers[suggestion.id] = .unconfirmed }
            for (id, answer) in await confirmed(signed, accept: accept, in: session, context: context) ?? [:] {
                answers[id] = answer
            }
        }
        for suggestion in suggestions {
            guard let twin = suggestion.registrationID, suggestions.contains(where: { $0.id == twin }) else { continue }
            answers[twin] = answers[suggestion.id]
        }
        return answers
    }

    private func resolve(_ suggestion: LibrarySuggestion, accept: Bool) async {
        await manage { [self] session in
            let context = session.context
            guard try await sign(suggestion, accept: accept, in: session) else { throw SessionError.destinationChanged }
            switch await confirmed([suggestion], accept: accept, in: session, context: context)?[suggestion.id] {
            case .differs(let accepted): self.notice = LibraryNotice(kind: .suggestionChanged(accepted: accepted))
            case .split(let details): self.notice = LibraryNotice(kind: .appChoiceSplit(detailsAccepted: details))
            case .unconfirmed: self.notice = LibraryNotice(kind: .suggestionUnconfirmed)
            case .settled, .notAnswered, nil: break
            }
        }
    }

    /// Signs the person's answer, if the suggestion still waits and is what they were shown.
    private func sign(_ suggestion: LibrarySuggestion, accept: Bool, in session: ColophonSession) async throws -> Bool {
        let observed = session.observedRevision
        let waiting = try await session.suggestions(in: suggestion.namespace)
        let current = await Self.review(waiting, session: session)
        // What it is about, and whether it may be accepted, is read from the library now, never from the caller's copy.
        guard let now = current.first(where: { $0.id == suggestion.id }), now == suggestion, self.session === session else { return false }
        if accept, !now.canAccept { throw SessionError.notReady }
        let selected = waiting.filter { $0.id == suggestion.id || $0.id == suggestion.registrationID }
        try await session.resolve(selected, accept: accept, observed: observed)
        return true
    }

    /// Syncs once and reads what the library holds for each signed answer. Both acceptance and decline remove a pending
    /// row. Another writer’s earlier decision can win on exchange, even though our own choice was saved locally.
    /// `nil` when another library is open by then.
    private func confirmed(_ signed: [LibrarySuggestion], accept: Bool, in session: ColophonSession,
                           context: UUID) async -> [LibrarySuggestion.ID: SuggestionAnswer]? {
        guard self.session === session, session.context == context else { return nil }
        let hosted = session.hasConfiguredHomes
        let synced = hosted ? await session.syncNow() : true
        var answers: [LibrarySuggestion.ID: SuggestionAnswer] = [:]
        for suggestion in signed {
            guard self.session === session, session.context == context else { return nil }
            let revision = session.observedRevision
            let outcome = try? await session.worker.suggestionOutcome(
                namespace: suggestion.namespace, id: suggestion.id,
                registrationID: suggestion.registrationID, accept: accept)
            guard self.session === session, session.context == context else { return nil }
            // A refresh can run while we read. Only this collection and its authority
            // affect the decision, just as when authorizing the write.
            let after = session.observedRevision
            let unchanged = revision.namespaces.isEmpty ? revision.revision == after.revision
                : [suggestion.namespace, "colophon.authority"].allSatisfy { revision.namespaces[$0] == after.namespaces[$0] }
            guard unchanged, session.hasUsableContent, session.phase == .ready || session.phase == .refreshing else {
                answers[suggestion.id] = .unconfirmed
                continue
            }
            let confirmed = !hosted || (synced && session.settledSyncState == .idle
                && session.homeIssues.isEmpty && session.homeFaults.isEmpty)
            let answer: SuggestionAnswer = switch outcome {
            case .differs? where confirmed || suggestion.registrationID == nil: .differs(accepted: !accept)
            case .split(let details)? where confirmed: .split(detailsAccepted: details)
            case .matches? where confirmed: .settled
            default: .unconfirmed
            }
            answers[suggestion.id] = answer
        }
        return answers
    }

    /// A player can suggest its description and its selection separately. Show one
    /// choice only when the two signed operations unambiguously name the same app.
    private static func review(_ asSigned: [Suggestion], session: ColophonSession) async -> [LibrarySuggestion] {
        let waiting = asSigned.map(\.alone)
        guard !waiting.isEmpty else { return [] }
        let names = Dictionary(session.members.map { ($0.id, $0.label) }, uniquingKeysWith: { first, _ in first })
        let groups = Dictionary(grouping: waiting.filter { $0.namespace == "library" && $0.chatApp == nil }, by: \.proposer)
        var rows: [LibrarySuggestion] = []
        var paired = Set<String>()
        for item in waiting {
            let suggester = names[item.proposer].flatMap { $0.isEmpty ? nil : $0 } ?? LibraryFlowWords.Suggestions.unknownSuggester
            let from = item.chatApp.map { LibraryFlowWords.Suggestions.chatApp($0.callsItself, through: suggester) } ?? suggester
            var row = LibrarySuggestion(id: item.id, namespace: item.namespace, from: from,
                                        kind: item.kind, line: await describe(item, in: session) ?? line(of: item.payload))
            row.reviewContext = session.observedRevision.context
            if item.namespace == "reading.books" {
                await row.reviewBook(item, in: session)
            }
            if item.namespace == "library", item.kind == "app" {
                row.line = "The suggested app is unavailable."
                if let app = try? JSONDecoder().decode(LibraryApp.self, from: item.payload),
                   !app.name.isEmpty, app.opens, app.id == item.proposer {
                    do {
                        let existing = try await session.libraryApp(id: app.id)
                        row.destination = app
                        row.replaces = existing
                        row.destinationIsClaimed = existing != app
                        if let existing, existing != app, existing.name == app.name, existing.publisher == app.publisher {
                            // The same app with a new way in: say it changed, never show the link itself.
                            row.line = "\(LibraryFlowWords.Suggestions.known(app)) changed how it opens items"
                        } else if let existing, existing != app {
                            row.line = "\(LibraryFlowWords.Suggestions.known(existing)) now calls itself \(LibraryFlowWords.Suggestions.quoted(app))"
                        } else if existing == app {
                            row.line = "Use \(LibraryFlowWords.Suggestions.known(app)) to open items"
                        } else {
                            row.line = "Use \(LibraryFlowWords.Suggestions.claimed(app)) to open items"
                        }
                    } catch {
                        // A failed lookup cannot be treated as a new registration.
                    }
                }
            }
            if item.namespace == "library", item.kind == "default",
               let target = try? JSONDecoder().decode([String: String].self, from: item.payload),
               let part = target["id"], let id = target["app"] {
                // A changed registration is a separate decision. A failed lookup
                // cannot stand in for a missing app.
                do {
                    let existing = try await session.libraryApp(id: id)
                    if id == item.proposer, item.chatApp == nil, let group = groups[id], group.count == 2,
                       let registration = group.first(where: { $0.kind == "app" }),
                       let offered = try? JSONDecoder().decode(LibraryApp.self, from: registration.payload),
                       offered.id == id, !offered.name.isEmpty, offered.opens,
                       existing == nil || existing == offered {
                        row.registrationID = registration.id
                        row.destination = offered
                        row.destinationIsClaimed = existing == nil
                        paired.insert(registration.id)
                    } else if let existing, !existing.name.isEmpty, existing.opens {
                        row.destination = existing
                    }
                } catch {
                    row.destination = nil
                }
                let subject = LibraryFlowWords.part(part)
                if let app = row.destination {
                    row.line = row.destinationIsClaimed ? "Add \(LibraryFlowWords.Suggestions.claimed(app)), and open \(subject) with it"
                        : "Open \(subject) with \(LibraryFlowWords.Suggestions.known(app))"
                } else {
                    row.line = "The suggested app for \(subject) is unavailable."
                }
            }
            rows.append(row)
        }
        return rows.filter { !paired.contains($0.id) }
    }

    /// The change in words, with the title of the thing it changes as the library has it now. Nil when the kind has no
    /// words of its own (`SuggestionLine`).
    private static func describe(_ suggestion: Suggestion, in session: ColophonSession) async -> String? {
        typealias Fields = SuggestionLine.Fields
        let namespace = suggestion.namespace, saved = namespace == "reading.saved"
        guard saved || SuggestionLine.table[namespace] != nil,
              let fields = try? JSONDecoder().decode(Fields.self, from: suggestion.payload) else { return nil }
        func read(_ name: String, _ arguments: [String: String]) async throws -> Fields {
            let data = try await session.query(namespace: namespace, name: name, arguments: JSONEncoder().encode(arguments))
            return try JSONDecoder().decode(DomainQueryResult<Fields>.self, from: data).get()
        }
        func target(_ name: String, _ id: String) async -> SuggestionLine.Target {
            do {
                let value = try await read(name, ["id": id])
                // `item` and `show` hold the thing under their own name; the others are the thing.
                if case .object(let thing)? = value[name] { return .found(thing) }
                return .found(value)
            } catch DomainQueryFailure.deleted { return .deleted } catch { return .missing }
        }
        var line = SuggestionLine(kind: suggestion.kind, fields: fields)
        if let (field, query) = SuggestionLine.reference(namespace, suggestion.kind), let id = SuggestionLine.string(fields[field]) {
            line.target = await target(query, id)
        } else if saved, ["unfollowFeed", "organizeFeed", "refreshFeed"].contains(suggestion.kind),
                  let id = SuggestionLine.string(fields["id"]) {
            line.target = await feed(id, in: session)
        } else if namespace == "listening.podcasts", suggestion.kind == "queue", let now = await upNext(in: session) {
            line.queue = now.episodes
            line.queueHead = now.head
            if case .array(let wanted)? = fields["episodes"] {
                let added = wanted.compactMap(SuggestionLine.string).filter { !now.episodes.contains($0) }
                if added.count == 1 { line.target = await target("getEpisode", added[0]) }
            }
        } else if saved, suggestion.kind == "setQueue", let now = try? await read("queue", [:]), case .array(let items)? = now["items"] {
            let queue = items.compactMap { item -> String? in
                guard case .object(let row) = item else { return nil }
                return SuggestionLine.string(row["id"])
            }
            line.queue = queue
            line.queueHead = now["revision"] ?? .null
            if case .array(let wanted)? = fields["items"] {
                let added = wanted.compactMap(SuggestionLine.string).filter { !queue.contains($0) }
                if added.count == 1 { line.target = await target("item", added[0]) }
            }
        }
        return saved ? line.saved() : line.other(namespace)
    }

    /// The episodes in Up Next now, read page by page, and the change that made it so. Nil when it can't be read whole.
    private static func upNext(in session: ColophonSession) async -> (episodes: [String], head: DomainJSON)? {
        var episodes: [String] = [], cursor: String?
        while !Task.isCancelled {
            var arguments: SuggestionLine.Fields = ["limit": .number(100)]
            if let cursor { arguments["cursor"] = .string(cursor) }
            guard let data = try? await session.query(namespace: "listening.podcasts", name: "queue", arguments: JSONEncoder().encode(arguments)),
                  let value = try? JSONDecoder().decode(DomainQueryResult<SuggestionLine.Fields>.self, from: data).get(),
                  case .object(let page)? = value["page"], case .array(let rows)? = page["rows"] else { return nil }
            episodes += rows.compactMap { row -> String? in
                guard case .object(let episode) = row else { return nil }
                return SuggestionLine.string(episode["id"])
            }
            guard let next = SuggestionLine.string(page["next"]) else { return (episodes, value["head"] ?? .null) }
            cursor = next
        }
        return nil
    }

    /// There is no query for one feed: the followed feeds are read page by page until it is found.
    private static func feed(_ id: String, in session: ColophonSession) async -> SuggestionLine.Target {
        var cursor: String?
        repeat {
            var arguments: SuggestionLine.Fields = ["limit": .number(100)]
            if let cursor { arguments["cursor"] = .string(cursor) }
            guard let data = try? await session.query(namespace: "reading.saved", name: "feeds", arguments: JSONEncoder().encode(arguments)),
                  let page = try? JSONDecoder().decode(DomainQueryResult<DomainPage<SuggestionLine.Fields>>.self, from: data).get()
            else { return .missing }
            if let feed = page.rows.first(where: { $0["id"] == .string(id) }) { return .found(feed) }
            cursor = page.next
        } while cursor != nil && !Task.isCancelled
        return .missing
    }

    /// The first text a payload carries under a common name, cut to one short line.
    nonisolated static func line(of payload: Data) -> String? {
        guard let object = try? JSONSerialization.jsonObject(with: payload) as? [String: Any] else { return nil }
        for key in ["title", "text", "note", "body", "name", "quote"] {
            if let text = (object[key] as? String)?.trimmingCharacters(in: .whitespacesAndNewlines), !text.isEmpty {
                return text.count > 140 ? String(text.prefix(139)) + "…" : text
            }
        }
        return nil
    }
}
