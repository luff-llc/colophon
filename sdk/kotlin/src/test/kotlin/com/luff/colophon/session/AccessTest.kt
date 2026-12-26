package com.luff.colophon.session

import com.luff.colophon.AccountMemberKind
import com.luff.colophon.AccountRequest
import com.luff.colophon.RequestSpec
import com.luff.colophon.Signature
import com.luff.colophon.accountFormatDate
import kotlinx.coroutines.runBlocking
import org.junit.Test
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertFalse
import kotlin.test.assertNotNull
import kotlin.test.assertNull
import kotlin.test.assertTrue

/** More access for an agent or a device, and access again after it ended, only as the person read it. At the real relay. */
class AccessTest {
    private val books = "reading.books"
    private val words = LibraryFlowWords("Taupe", "notes")
    private suspend fun PhonesAtAHome.sync(vararg phones: PhonesAtAHome.Phone) =
        repeat(3) { for (phone in phones) { pass(1000); phone.session.syncNow(); relay.tick() } }
    private fun PhonesAtAHome.Phone.row(id: String) = flow.facts(session.state.value).access.single { it.id == id }

    /** The signed request of a new agent. */
    private suspend fun agent(test: PhonesAtAHome, account: String, terms: Map<String, Any?>): ByteArray {
        val keys = SoftwareKeys()
        val public = keys.publicKeys()
        return AccountRequest.prepare(RequestSpec(account, public.signing, public.agreement, "Book helper", AccountMemberKind.AGENT,
            Json.write(terms), accountFormatDate(test.now.get() - 1000), null, null, listOf())).use { r ->
            r.finish(Signature(keys.sign(r.step().body), null, null)).raw
        }
    }

    @Test(timeout = 300_000)
    fun anAgentGetsWhatThePersonReadAndNothingElse() = runBlocking<Unit> {
        val test = PhonesAtAHome("agent-access")
        try {
            val phone = test.Phone("Phone", listOf("notes", books, "library"))
            test.library(phone)
            val service = ServiceTerms("https://service.test", listOf("photos.read"))
            val raw = agent(test, phone.session.libraryId!!, mapOf("records" to listOf(mapOf("namespace" to books, "access" to "propose", "kinds" to listOf("addBook"))),
                "services" to listOf(mapOf("audience" to service.audience, "purposes" to service.purposes))))
            val asked = phone.session.scanRequest(raw)
            val end = (test.now.get() / 1000 + 86_400) * 1000
            phone.session.approve(asked.request, asked.pairing, ServiceGrant(listOf(service), accountFormatDate(end), records = listOf(books)))
            test.sync(phone)
            val id = asked.request.id
            val row = phone.row(id)
            assertTrue(row.isAgent && row.suggests == listOf(books) && row.changes.isEmpty() && row.endsMs == end, "$row")
            assertEquals<List<ServiceTerms>?>(listOf(service), row.services)
            assertTrue("signs for https://service.test (photos.read)" in words.access(row, test.now.get()), words.access(row, test.now.get()))

            // More needs what the person read, and gives the operations that says.
            suspend fun give(endsMs: Long?, reviewed: LibraryRenewal?): LibraryFlowNotice? {
                phone.flow.changeAccess(id, listOf(), listOf(), listOf(books), endsMs, reviewed)
                return phone.flow.notice.value
            }
            assertEquals<LibraryFlowNotice?>(LibraryFlowNotice.AccessChanged, give(end, null))
            val read = assertNotNull(phone.flow.renewalReview(row))
            assertEquals(listOf(LibraryRenewal.Record(books, LibraryRenewal.Level.PROPOSE, listOf("addBook"))), read.records)
            assertEquals<LibraryFlowNotice?>(LibraryFlowNotice.AccessChanged, give(end + 86_400_000, read), "one thing at a time")
            assertEquals(row, phone.row(id))
            // Reading a part is a level like the others: what the review doesn't offer isn't given.
            assertNull(read.operations("notes", LibraryRenewal.Level.READ))
            phone.flow.changeAccess(id, listOf("notes"), listOf(), listOf(), end, read)
            assertEquals<LibraryFlowNotice?>(LibraryFlowNotice.AccessChanged, phone.flow.notice.value)
            assertEquals(row, phone.row(id))
            assertNull(give(end, read), "${phone.session.lastError}")
            val wider = phone.row(id)
            assertEquals(listOf(books), wider.changes)
            val now = assertNotNull(phone.flow.renewalReview(wider))
            assertEquals(listOf(LibraryRenewal.Record(books, LibraryRenewal.Level.WRITE, listOf("addBook"))), now.records)
            assertTrue(words.renewal(now).any { "Only: addBook" in it } && words.renewal(now).any { "https://service.test" in it }, "${words.renewal(now)}")

            // What was read before that change gives nothing any more, also past the screen's own check.
            assertEquals<LibraryFlowNotice?>(LibraryFlowNotice.AccessChanged, give(end + 86_400_000, read))
            assertFailsWith<SessionError.StaleRevision> { phone.session.renewAccess(id, end + 86_400_000, read, extendingActive = true) }
            assertEquals(wider, phone.row(id))
            assertNull(give(end + 86_400_000, now))
            assertEquals(end + 86_400_000, phone.row(id).endsMs)

            // Once it ended nothing is left of it, and only Give Access Again starts it.
            test.pass(3 * 86_400_000L)
            test.sync(phone)
            val ended = phone.row(id)
            assertTrue(ended.hasEnded && ended.services == listOf<ServiceTerms>(), "$ended")
            val until = (test.now.get() / 1000 + 30 * 86_400) * 1000
            assertEquals<LibraryFlowNotice?>(LibraryFlowNotice.AccessChanged, give(until, null))
            assertFailsWith<SessionError.StaleRevision> { phone.session.renewAccess(id, until) }
            val before = assertNotNull(phone.flow.renewalReview(ended))
            // The library's rules change while that is on the screen.
            val limit = (test.now.get() / 1000 + 45 * 86_400) * 1000
            phone.session.performAct("member.limit", Json.write(mapOf("member" to id, "scope" to mapOf(books to "propose"), "expires" to limit / 1000)))
            assertEquals(LibraryRenewal.Result.REVIEW_AGAIN, phone.flow.giveAccessAgain(before, until))
            assertEquals<LibraryFlowNotice?>(LibraryFlowNotice.AccessChanged, phone.flow.notice.value)
            assertTrue(phone.row(id).hasEnded)
            test.sync(phone)
            val after = assertNotNull(phone.flow.renewalReview(phone.row(id)))
            assertEquals(listOf(LibraryRenewal.Level.PROPOSE), after.records.map { it.level })
            assertEquals<Long?>(limit, after.latestEndMs)
            assertEquals(LibraryRenewal.Result.CONFIRMED, phone.flow.giveAccessAgain(after, until), "${phone.flow.notice.value} ${phone.session.lastError}")
            val again = phone.row(id)
            assertTrue(!again.hasEnded && again.endsMs == until && again.changes.isEmpty() && again.suggests == listOf(books), "$again")
            assertEquals(LibraryRenewal.Result.REVIEW_AGAIN, phone.flow.giveAccessAgain(after, until + 1000))
            assertEquals(again, phone.row(id))
        } finally { test.close() }
    }

    /** A device already in reads what was written before, and writes, with the key it has. */
    @Test(timeout = 300_000)
    fun moreAccessReachesWhatWasThereBefore() = runBlocking<Unit> {
        val test = PhonesAtAHome("device-access")
        try {
            val parts = listOf("notes", books, "library")
            val phone = test.Phone("Phone", parts); val tablet = test.Phone("Tablet", parts)
            val address = test.library(phone)
            suspend fun add(on: PhonesAtAHome.Phone, id: String) =
                on.session.perform(DomainCommand(books, "addBook", Json.write(mapOf("id" to id, "title" to id, "creator" to "X"))), on.session.observedRevision)
            suspend fun title(on: PhonesAtAHome.Phone, id: String) =
                runCatching { on.session.objectValue(books, "book", mapOf("id" to id)).obj("value")?.obj("book")?.string("title") }.getOrNull()
            add(phone, "early")
            assertEquals<String?>("early", title(phone, "early"))
            tablet.flow.start(); tablet.flow.askAnotherDevice(address)
            val asked = phone.session.scanRequest(java.util.Base64.getUrlDecoder().decode(tablet.waiting.code))
            phone.session.approve(asked.request, asked.pairing, """{"records":[{"namespace":"notes","access":"write"}]}""")
            test.sync(phone)
            tablet.flow.checkAgain()
            test.sync(tablet, phone, tablet)
            val id = assertNotNull(tablet.session.memberId)
            assertNull(title(tablet, "early"), "books are not its own to read yet")

            phone.flow.changeAccess(id, listOf(), listOf(), listOf(books), null)
            assertNull(phone.flow.notice.value, "${phone.session.lastError}")
            test.sync(phone, tablet)
            assertEquals<String?>("early", title(tablet, "early"))
            add(tablet, "late")
            test.sync(tablet, phone)
            assertEquals<String?>("late", title(phone, "late"))
            assertEquals(id, tablet.session.memberId)
            // Nothing is taken away here: the same again signs nothing, and an earlier end is refused.
            phone.flow.changeAccess(id, listOf(books), listOf(), listOf(), test.now.get() + 86_400_000)
            assertNotNull(phone.flow.notice.value)
            assertFalse(phone.session.state.value.members.single { it.id == id }.expiresMs?.let { it < test.now.get() + 86_400_001 } ?: false)
        } finally { test.close() }
    }
}
