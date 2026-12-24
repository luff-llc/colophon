package com.luff.colophon.session

/**
 * A namespace from Colophon's shared catalog (`kinds/` at the repository root): its name and its kind documents as a JSON
 * array ([kindsJson]), as `kinds/<namespace>.kinds.json` holds them.
 */
data class CatalogNamespace(val namespace: String, val kindsJson: String)

/**
 * The shared catalog every LUFF app declares in a library that lacks it, so that one app's data can point at another's
 * (`connections`) and the person can say which app opens a kind of data (`library`). A copy of `kinds/`, as Swift's
 * `LibraryCatalog` is: `LibraryCatalogTest` fails when one differs, because a namespace declared with other kinds cannot
 * be declared again.
 */
object LibraryCatalog {
    /** Display-name metadata is declared when the owner chooses to share it. */
    val displayNames = CatalogNamespace("library.names", """[{"fields":{"labels":{"max":65000,"type":"json"}},"maxBytes":65536,"merge":"replace","name":"names","required":["labels"],"rules":{"writers":{"labels":["controllers"]}},"version":2}]""")

    /** From where each part of the library can be opened, declared when the owner first lets one be opened beyond its own computer. */
    val tiers = CatalogNamespace("library.tiers", """[{"fields":{"tier":{"max":16,"type":"string"}},"maxBytes":1024,"merge":"replace","name":"tier","required":["tier"],"rules":{"transitions":{"tier":{"":["local","public","tailnet","tunnel"],"local":["public","tailnet","tunnel"],"public":["local","tailnet","tunnel"],"tailnet":["local","public","tunnel"],"tunnel":["local","public","tailnet"]}},"writers":{"tier":["controllers"]}},"version":2}]""")

    val namespaces: List<CatalogNamespace> = listOf(
        CatalogNamespace("connections", """[{"fields":{"from":{"type":"ref"},"reason":{"max":2000,"type":"string"},"relation":{"max":32,"type":"string"},"to":{"type":"ref"},"via":{"max":32,"type":"string"}},"maxBytes":8192,"merge":"fields","name":"connection","required":["from","to"],"version":1}]"""),
        CatalogNamespace("library.devices", """[{"fields":{"bringing":{"type":"boolean"},"broughtIn":{"type":"boolean"},"choice":{"max":16,"type":"string"},"closed":{"max":128,"type":"string"},"earlier":{"max":200,"type":"string"},"working":{"max":8,"type":"string"}},"maxBytes":2048,"merge":"fields","name":"pair","required":["earlier"],"version":1},{"fields":{"count":{"type":"integer"},"lastMs":{"type":"integer"}},"maxBytes":1024,"merge":"fields","name":"nudge","required":["count"],"version":1}]"""),
        CatalogNamespace("library", """[{"fields":{"link":{"max":2048,"type":"string"},"name":{"max":200,"type":"string"},"publisher":{"max":200,"type":"string"}},"maxBytes":8192,"merge":"fields","name":"app","required":["link","name","publisher"],"version":1},{"fields":{"app":{"type":"id"}},"maxBytes":4096,"merge":"replace","name":"default","required":["app"],"version":1}]"""),
        displayNames,
        CatalogNamespace("library.purchases", """[{"fields":{"app":{"max":200,"type":"string"},"jws":{"max":16000,"type":"string"},"product":{"max":200,"type":"string"},"renewal":{"max":16000,"type":"string"}},"maxBytes":40000,"merge":"replace","name":"purchase","required":["app","jws","product"],"version":1}]"""),
        tiers,
        CatalogNamespace("reading.projects", """[{"fields":{"about":{"max":4000,"type":"string"},"archived":{"type":"boolean"},"form":{"max":16,"type":"string"},"name":{"max":200,"type":"string"}},"maxBytes":8192,"merge":"fields","name":"project","required":["name"],"version":1},{"fields":{"item":{"type":"ref"},"note":{"max":2000,"type":"string"},"position":{"type":"integer"},"project":{"type":"id"},"removed":{"type":"boolean"}},"maxBytes":4096,"merge":"fields","name":"entry","required":["item","project"],"version":1}]"""),
    )

    /** Catalog namespaces installed by the normal device flow. */
    val defaultNamespaces: List<CatalogNamespace> = namespaces.filter { it != displayNames && it != tiers }

    /** [names] without the catalog's: a new library never declares or grants those bare, [ColophonSession.ensureCatalog] does it with their kinds. */
    internal fun without(names: List<String>): List<String> {
        val catalog = namespaces.map { it.namespace }.toSet()
        return names.filter { it !in catalog }
    }
}
