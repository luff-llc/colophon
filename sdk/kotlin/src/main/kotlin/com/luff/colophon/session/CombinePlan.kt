package com.luff.colophon.session

import com.luff.colophon.deviceJourneyStep

/** The two verified libraries of a bring-in. Labels can change or be the same; these can't. */
data class LibraryPair(val source: String, val kept: String)

/**
 * What a bring-in would do, from the core (`bring_in_plan_json`), kept as it came. What can come in now, and whether
 * everything already has, are the core's own answers ([deviceJourneyStep]).
 */
class CombinePlan internal constructor(
    internal val json: Map<String, Any?>,
    /** The kept library doesn't declare a collection the earlier one holds items of. */
    val needsCatalog: Boolean = false,
    /** Where this device's request to bring records in stands. */
    val importRequest: ImportRequest? = null,
) {
    /** [due]: when a waiting permission takes effect. [code]: the signed request for a key on another device. */
    data class ImportRequest(val member: String, val state: State, val code: String?, val dueMs: Long?) {
        enum class State(internal val wire: String) { NEEDS_OWNER("needsOwner"), PENDING("pending"), FINISHING("finishing"), ENDED("ended") }
    }

    private val answers: Map<String, Any?> by lazy {
        Json.obj(deviceJourneyStep(Json.write(mapOf("plan" to json, "needsCatalog" to needsCatalog, "nowMs" to 0L)))) ?: emptyMap()
    }
    /** This device may copy the records now. */
    val canBringIn: Boolean get() = answers["canBringIn"] == true
    /** Every record the earlier library holds in these collections is in the kept one. */
    val everythingIn: Boolean get() = answers["everythingIn"] == true

    internal val review: String? get() = json.string("review")
    val earlierName: String? get() = json.string("closingLibraryName")
    val keptName: String? get() = json.string("keptLibraryName")
    /** Changes that would come in, per collection. */
    val counts: Map<String, Long> by lazy { totals("operations") }
    /** Things a person counts in the earlier library, per collection and category (`show`, `episode`, `book`). */
    val items: Map<String, Map<String, Long>> by lazy { categories("items") }
    /** The same in the kept library, as this device can read it. */
    val keptItems: Map<String, Map<String, Long>> by lazy { categories("keptItems") }
    /** What can't come in, per collection. */
    val leftBehind: Map<String, Long> by lazy {
        val skipped = totals("cantBringHere").toMutableMap()
        for (row in rows("operationBlockers") + rows("notices").filter { n ->
            n.list("reasons").orEmpty().any { it == "declined proposal has no accepted result" || it == "pending proposal has no accepted result" } })
            row.string("namespace")?.let { skipped[it] = (skipped[it] ?: 0) + (row.long("count") ?: 0) }
        skipped
    }
    val itemsInBoth: Long get() = json.long("itemsPresentInBoth") ?: 0
    /** Null when some items could not be compared. */
    val conflicts: Long? get() = json.long("conflictsExpected")
    val alreadyIn: Long get() = json.long("alreadyImported") ?: 0
    val canCloseEarlier: Boolean get() = json["canCloseSource"] == true
    val blockers: List<String> get() = json.list("blockers").orEmpty().filterIsInstance<String>()
    /** Collections a temporary key needs the kept library's permission for. */
    val permissionFor: List<String> get() = json.list("importAccessNamespaces").orEmpty().filterIsInstance<String>().sorted()
    /** The earlier library holds something the kept one lacks, also when it can't come in: the person is told, not moved on. */
    val hasSomethingToBring: Boolean get() = items.values.sumOf { it.values.sum() } > 0 && (!everythingIn || leftBehind.isNotEmpty())

    internal fun with(needsCatalog: Boolean = this.needsCatalog, importRequest: ImportRequest? = this.importRequest) =
        CombinePlan(json, needsCatalog, importRequest)

    /** The same warnings: what stays behind, and what is in both. */
    private fun warnsTheSame(other: CombinePlan) = leftBehind == other.leftBehind && needsCatalog == other.needsCatalog

    /**
     * What the person reviewed is still what this plan would do. The review digest also covers both histories, which
     * move for things nobody sees (a device's own decision, the catalog at open).
     */
    internal fun showsTheSame(reviewed: CombinePlan): Boolean = review == reviewed.review && review != null ||
        warnsTheSame(reviewed) && counts == reviewed.counts && items == reviewed.items && keptItems == reviewed.keptItems &&
        itemsInBoth == reviewed.itemsInBoth && conflicts == reviewed.conflicts && alreadyIn == reviewed.alreadyIn && canBringIn == reviewed.canBringIn

    /** More of the earlier library's records may arrive during a copy, and copying lowers the overlap; no new warning may appear. */
    internal fun continues(reviewed: CombinePlan, afterCopy: Boolean): Boolean {
        if (!warnsTheSame(reviewed)) return false
        val now = conflicts; val then = reviewed.conflicts
        if (afterCopy && now != null && then != null) return itemsInBoth <= reviewed.itemsInBoth && now <= then
        return itemsInBoth == reviewed.itemsInBoth && now == then
    }

    @Suppress("UNCHECKED_CAST")
    private fun rows(field: String) = json.list(field).orEmpty().mapNotNull { it as? Map<String, Any?> }
    private fun categories(field: String): Map<String, Map<String, Long>> = json.obj(field).orEmpty().mapValues { (_, kinds) ->
        (kinds as? Map<*, *>).orEmpty().entries.associate { (kind, n) -> kind as String to (n as Number).toLong() }
    }
    private fun totals(field: String): Map<String, Long> = categories(field).mapValues { it.value.values.sum() }.filterValues { it > 0 }
}
