package com.luff.colophon.session

/**
 * Colophon's shared kinds catalog (`kinds/` at the repository root), as far as the Kotlin SDK declares it: the parts only
 * some apps keep. A library declares one, with its kinds, when an app that lists it in `DeviceApp.namespaces` makes the
 * library here, or when this device lets in a device whose request asks for it. Never by default: a new part changes the
 * library's rules, and no library should get one from an update to an app that doesn't use it.
 *
 * These are compact copies: change `kinds/` first (`LibraryCatalogTest` compares the two).
 */
object LibraryCatalog {
    /** Each part's kinds, as the JSON array `namespace.add` signs. One a line, in order, so that apps can be added side by side. */
    val appParts: Map<String, String> = linkedMapOf(
        "body.plans" to """[{"fields":{"equipment":{"max":32,"type":"string"},"measure":{"max":32,"type":"string"},"muscles":{"max":16,"of":"string","type":"list"},"name":{"max":400,"type":"string"},"note":{"max":4000,"type":"string"},"removed":{"type":"boolean"}},"maxBytes":16384,"merge":"fields","name":"exercise","required":["measure","name"],"version":1},{"fields":{"archived":{"type":"boolean"},"items":{"max":60000,"type":"json"},"name":{"max":400,"type":"string"},"note":{"max":4000,"type":"string"},"position":{"type":"integer"},"removed":{"type":"boolean"}},"maxBytes":65536,"merge":"fields","name":"plan","required":["items","name"],"version":1}]""",
        "body.workouts" to """[{"fields":{"activity":{"max":32,"type":"string"},"day":{"max":10,"type":"string"},"device":{"max":200,"type":"string"},"exercises":{"max":200000,"type":"json"},"finished":{"type":"timestamp"},"note":{"max":16000,"type":"string"},"plan":{"max":256,"type":"string"},"removed":{"type":"boolean"},"seconds":{"type":"integer"},"started":{"type":"timestamp"},"summary":{"max":400,"type":"string"},"title":{"max":400,"type":"string"},"utcOffset":{"type":"integer"}},"maxBytes":262144,"merge":"fields","name":"workout","required":["day","finished","seconds","started","title"],"version":1}]""",
    )

    /** The `namespace.add` declarations for the [asked] app parts a library that has [declared] still lacks; null when none. */
    internal fun missingDeclarations(asked: Collection<String>, declared: Set<String>): String? {
        val missing = appParts.filterKeys { it in asked && it !in declared }
        if (missing.isEmpty()) return null
        return Json.write(missing.map { (name, kinds) ->
            mapOf("namespace" to name, "kinds" to Json.parse(kinds))
        })
    }
}
