package com.luff.colophon.session

/** What a module's document (`colophon/module/1`) brings and asks for, before anything of it is installed. */
data class ModuleDocument(
    val name: String,
    val about: String,
    val digest: String,
    /** The names of the kinds of record it brings, by namespace. */
    val kinds: Map<String, List<String>>,
    /** The digests of the rules it brings, by name. */
    val rules: Map<String, String>,
    val asks: List<Ask>,
    val warnings: List<String>,
    /** All of it in the core's words. */
    val text: String,
) {
    /** One thing it asks to do. [rules]: the settings it suggests, by the name of the rule. */
    data class Ask(val id: String, val acts: List<String>, val passOn: Boolean, val reach: String, val rules: Map<String, Any?>)
}

/** A module the library's law holds, and the keys that do its work. */
data class InstalledModule(val name: String, val account: String?, val keys: List<Key>, val grants: List<Grant>) {
    data class Key(val id: String, val label: String)
    /** [ended]: the grant stands in the law, and whoever did its work no longer may. */
    data class Grant(val id: String, val acts: List<String>, val reach: String, val passOn: Boolean, val rules: List<Any?>, val ended: Boolean)
}

/** What a change to a module would do, before anyone signs. */
data class ModulePreview(
    /** Kinds of record still to be added; they go in first and at once. */
    val kinds: List<Kinds>,
    /** Translations that go into the library, or are taken out of it, once its rules have the change. */
    val translations: List<Translation>,
    /** False when the library's rules stay as they are. */
    val changesLaw: Boolean,
    /** The library's rules make the change wait; it then shows in `notices.waiting`. */
    val held: Boolean,
    /** The namespaces someone stops reading. */
    val endsReading: List<String>,
    /** What someone may write or suggest now and no longer after it. It takes a last sync ([ConfirmFinalSync]). */
    val endsWriting: List<Loss>,
    /** Someone is no longer a member. */
    val endsMembership: Boolean,
    /** All of it in the core's words; show it. */
    val text: String,
) {
    /** [from], [to]: `namespace/kind`. */
    data class Translation(val name: String, val removed: Boolean, val from: String, val to: String)
    data class Kinds(val namespace: String, val kinds: List<String>, val new: Boolean)
    /** [level]: `write` or `propose`. */
    data class Loss(val member: String, val namespace: String, val level: String)
}

/**
 * Asked before a change that ends someone's writing ([ModulePreview.endsWriting]): show the preview and ask to sync one last
 * time. Edits still offline elsewhere will be excluded. Answering false changes nothing.
 */
typealias ConfirmFinalSync = suspend (ModulePreview) -> Boolean

/**
 * The modules a library installs. Each change is one of the library's law, signed by the owner key on this device.
 * Nothing of a module runs here. Documents are JSON text.
 */
class Modules internal constructor(private val session: ColophonSession) {
    /** What a document brings and asks for, in the section [into] where it leaves that open. */
    suspend fun read(document: String, into: String? = null): ModuleDocument {
        val m = answer(session.moduleRead(args(document, listOf(), mapOf(), into)))
        return ModuleDocument(m.text("name"), m.text("about"), m.text("digest"),
            m.obj("kinds").orEmpty().mapValues { (_, names) -> texts(names) },
            m.obj("rules").orEmpty().mapValues { (_, rule) -> row(rule).text("digest") },
            m.rows("asks").map { ModuleDocument.Ask(it.text("id"), texts(it["acts"]), it["passOn"] == true, it.text("reach"), it.obj("rules").orEmpty()) },
            texts(m["warnings"]), m.text("text"))
    }
    /** The modules installed. */
    suspend fun list(): List<InstalledModule> = answer(session.moduleList()).rows("modules").map { m ->
        InstalledModule(m.text("name"), m.string("account"), m.rows("keys").map { InstalledModule.Key(it.text("id"), it.text("label")) },
            m.rows("grants").map { InstalledModule.Grant(it.text("id"), texts(it["acts"]), it.text("reach"), it["passOn"] == true, it.list("rules").orEmpty(), it["ended"] == true) })
    }

    suspend fun previewInstall(document: String, keys: List<String> = listOf(), settings: Map<String, Map<String, Any?>> = mapOf(), into: String? = null): ModulePreview =
        preview("module.install", args(document, keys, settings, into))
    suspend fun previewUpgrade(document: String, keys: List<String> = listOf(), settings: Map<String, Map<String, Any?>> = mapOf(), into: String? = null): ModulePreview =
        preview("module.upgrade", args(document, keys, settings, into))
    suspend fun previewRemove(name: String): ModulePreview = preview("module.remove", Json.write(mapOf("name" to name)))

    /**
     * Adds the kinds the module brings, then grants what it asks for to [keys], the members (their IDs) that do its work.
     * [into] is the section, for a module that fits any; the library then calls it `name@section`.
     * [settings] stand in place of those the document suggests: rule, then field. Then it puts the module's translations in.
     * Under a law with a delay the grants wait; [upgrade], once they stand, puts the translations in.
     * It answers false when [confirm] did, and nothing changed.
     */
    suspend fun install(document: String, keys: List<String>, settings: Map<String, Map<String, Any?>> = mapOf(), into: String? = null, confirm: ConfirmFinalSync? = null): Boolean =
        change("module.install", args(document, keys, settings, into), confirm)
    /**
     * Puts another version of the document in the place of the one installed. Without [keys] the same ones do its work, and
     * settings stay where the new version still has them. Called again, it finishes what is left.
     */
    suspend fun upgrade(document: String, keys: List<String> = listOf(), settings: Map<String, Map<String, Any?>> = mapOf(), into: String? = null, confirm: ConfirmFinalSync? = null): Boolean =
        change("module.upgrade", args(document, keys, settings, into), confirm)
    /** Ends what the module's key could do, and takes out the translations it brought that nobody changed. Its records and kinds stay. */
    suspend fun remove(name: String, confirm: ConfirmFinalSync? = null): Boolean =
        change("module.remove", Json.write(mapOf("name" to name)), confirm)

    private suspend fun change(act: String, args: String, confirm: ConfirmFinalSync?): Boolean {
        // Judged and agreed to whole before its first entry: one that is refused leaves no kinds behind.
        val plan = preview(act, args)
        if (plan.endsWriting.isNotEmpty()) {
            if (confirm == null) throw SessionError.InvalidCommand("Confirm a final sync before reducing write access.")
            if (!confirm(plan)) return false
        }
        if (plan.translations.isNotEmpty()) session.readyToTranslate()
        if (plan.kinds.isNotEmpty()) session.addModuleKinds(args)
        if (plan.changesLaw) session.performModuleAct(act, args,
            plan.endsWriting.map { mapOf("member" to it.member, "namespace" to it.namespace, "level" to it.level) })
        // A change that waits is no change yet: called again once it stands, this does what is left.
        if (plan.translations.isNotEmpty() && !(plan.changesLaw && plan.held)) session.translate(act, args)
        return true
    }
    private suspend fun preview(act: String, args: String): ModulePreview {
        val m = answer(session.modulePreview(act, args))
        return ModulePreview(m.rows("kinds").map { ModulePreview.Kinds(it.text("namespace"), texts(it["kinds"]), it["new"] == true) },
            m.rows("translations").map { ModulePreview.Translation(it.text("name"), it["removed"] == true, it.text("from"), it.text("to")) }, m["changesLaw"] == true, m["held"] == true, texts(m["endsReading"]),
            m.rows("endsWriting").map { ModulePreview.Loss(it.text("member"), it.text("namespace"), it.text("level")) }, m["endsMembership"] == true, m.text("text"))
    }
    private fun args(document: String, keys: List<String>, settings: Map<String, Map<String, Any?>>, into: String?): String = Json.write(buildMap {
        put("module", RawJson(document))
        if (into != null) put("into", into)
        if (keys.isNotEmpty()) put("keys", keys)
        if (settings.isNotEmpty()) put("settings", settings)
    })

    private fun answer(json: String): Map<String, Any?> = Json.obj(json) ?: throw SessionError.InvalidCommand()
    @Suppress("UNCHECKED_CAST")
    private fun row(value: Any?): Map<String, Any?> = value as? Map<String, Any?> ?: throw SessionError.InvalidCommand()
    private fun Map<String, Any?>.rows(key: String): List<Map<String, Any?>> = list(key).orEmpty().map(::row)
    private fun Map<String, Any?>.text(key: String): String = string(key) ?: throw SessionError.InvalidCommand()
    private fun texts(value: Any?): List<String> = (value as? List<*>).orEmpty().map { it as String }
}
