import Foundation

/// A namespace from Colophon's shared catalog (`kinds/` at the repository root): its name and kind documents.
public struct CatalogNamespace: Sendable, Equatable {
    public let namespace: String
    /// The kind documents as a JSON array, exactly as `kinds/<namespace>.kinds.json` holds them.
    public let kindsJSON: String

    public init(namespace: String, kindsJSON: String) {
        self.namespace = namespace
        self.kindsJSON = kindsJSON
    }
}

/// The shared catalog every LUFF app declares in a library that lacks it, so that one app's data can point at
/// another's (`connections`) and the person can say which app opens a kind of data (`library`). A copy of `kinds/`:
/// `LibraryCatalogTests` fails when the two differ, because a namespace declared with other kinds cannot be declared
/// again.
public enum LibraryCatalog {
    /// Display-name metadata is declared when the owner chooses to share it.
    public static let displayNames = CatalogNamespace(namespace: "library.names", kindsJSON: #"[{"fields":{"labels":{"max":65000,"type":"json"}},"maxBytes":65536,"merge":"replace","name":"names","required":["labels"],"rules":{"writers":{"labels":["controllers"]}},"version":2}]"#)

    /// From where each part of the library can be opened, declared when the owner first lets one be opened beyond
    /// its own computer.
    public static let tiers = CatalogNamespace(namespace: "library.tiers", kindsJSON: #"[{"fields":{"tier":{"max":16,"type":"string"}},"maxBytes":1024,"merge":"replace","name":"tier","required":["tier"],"rules":{"transitions":{"tier":{"":["local","public","tailnet","tunnel"],"local":["public","tailnet","tunnel"],"public":["local","tailnet","tunnel"],"tailnet":["local","public","tunnel"],"tunnel":["local","public","tailnet"]}},"writers":{"tier":["controllers"]}},"version":2}]"#)

    /// How records of one kind read as records of another, declared when the first translation is installed.
    public static let translations = CatalogNamespace(namespace: "library.translations", kindsJSON: #"[{"fields":{"brought":{"max":64,"type":"string"},"document":{"max":65536,"type":"json"},"module":{"max":256,"type":"string"},"removed":{"type":"boolean"}},"maxBytes":70000,"merge":"replace","name":"translation","required":["document"],"rules":{"writers":{"document":["controllers"]}},"version":2}]"#)

    public static let namespaces: [CatalogNamespace] = [
        CatalogNamespace(namespace: "connections", kindsJSON: #"[{"fields":{"from":{"type":"ref"},"reason":{"max":2000,"type":"string"},"relation":{"max":32,"type":"string"},"to":{"type":"ref"},"via":{"max":32,"type":"string"}},"maxBytes":8192,"merge":"fields","name":"connection","required":["from","to"],"version":1}]"#),
        CatalogNamespace(namespace: "journal", kindsJSON: #"[{"fields":{"at":{"type":"timestamp"},"day":{"max":10,"type":"string"},"edited":{"type":"timestamp"},"excerpt":{"max":1200,"type":"string"},"favorite":{"type":"boolean"},"feeling":{"type":"integer"},"feelings":{"max":32,"of":"string","type":"list"},"journal":{"max":256,"type":"string"},"place":{"max":1000,"type":"json"},"prompt":{"max":1000,"type":"string"},"removed":{"type":"boolean"},"tags":{"max":100,"of":"string","type":"list"},"text":{"type":"id"},"title":{"max":500,"type":"string"},"words":{"type":"integer"},"zone":{"max":64,"type":"string"}},"maxBytes":24576,"merge":"fields","name":"entry","required":["at","day"],"version":1},{"fields":{"archived":{"type":"boolean"},"name":{"max":200,"type":"string"},"position":{"type":"integer"},"symbol":{"max":64,"type":"string"},"tone":{"type":"integer"}},"maxBytes":4096,"merge":"fields","name":"journal","required":["name"],"version":1},{"fields":{"blob":{"max":1000,"type":"json"},"caption":{"max":2000,"type":"string"},"entry":{"type":"id"},"height":{"type":"integer"},"milliseconds":{"type":"integer"},"name":{"max":500,"type":"string"},"position":{"type":"integer"},"removed":{"type":"boolean"},"role":{"max":16,"type":"string"},"taken":{"type":"timestamp"},"transcript":{"max":100000,"type":"string"},"width":{"type":"integer"}},"maxBytes":131072,"merge":"fields","name":"media","required":["blob","entry","role"],"version":1},{"fields":{"action":{"max":32,"type":"string"},"at":{"type":"timestamp"},"by":{"max":300,"type":"string"},"entry":{"type":"id"},"item":{"type":"ref"},"label":{"max":500,"type":"string"},"position":{"type":"integer"},"quote":{"max":4000,"type":"string"},"removed":{"type":"boolean"}},"maxBytes":16384,"merge":"fields","name":"mention","required":["entry","item","label"],"version":1},{"fields":{"at":{"type":"timestamp"}},"maxBytes":1024,"merge":"replace","name":"passed","required":["at"],"version":1},{"fields":{"body":{"max":20000,"type":"string"},"name":{"max":200,"type":"string"},"position":{"type":"integer"},"removed":{"type":"boolean"}},"maxBytes":32768,"merge":"fields","name":"template","required":["name"],"version":1},{"fields":{"after":{"max":100,"of":"id","type":"list"},"at":{"type":"timestamp"},"body":{"max":240000,"type":"string"},"entry":{"type":"id"},"title":{"max":500,"type":"string"}},"maxBytes":262144,"merge":"replace","name":"text","required":["body","entry"],"version":1}]"#),
        CatalogNamespace(namespace: "library.devices", kindsJSON: #"[{"fields":{"bringing":{"type":"boolean"},"broughtIn":{"type":"boolean"},"choice":{"max":16,"type":"string"},"closed":{"max":128,"type":"string"},"earlier":{"max":200,"type":"string"},"working":{"max":8,"type":"string"}},"maxBytes":2048,"merge":"fields","name":"pair","required":["earlier"],"version":1},{"fields":{"count":{"type":"integer"},"lastMs":{"type":"integer"}},"maxBytes":1024,"merge":"fields","name":"nudge","required":["count"],"version":1}]"#),
        CatalogNamespace(namespace: "library", kindsJSON: #"[{"fields":{"link":{"max":2048,"type":"string"},"name":{"max":200,"type":"string"},"publisher":{"max":200,"type":"string"}},"maxBytes":8192,"merge":"fields","name":"app","required":["link","name","publisher"],"rules":{"writers":{"link":["controllers"],"name":["controllers"],"publisher":["controllers"]}},"version":2},{"fields":{"app":{"type":"id"}},"maxBytes":4096,"merge":"replace","name":"default","required":["app"],"rules":{"writers":{"app":["controllers"]}},"version":2}]"#),
        displayNames,
        CatalogNamespace(namespace: "library.purchases", kindsJSON: #"[{"fields":{"app":{"max":200,"type":"string"},"jws":{"max":16000,"type":"string"},"product":{"max":200,"type":"string"},"renewal":{"max":16000,"type":"string"}},"maxBytes":40000,"merge":"replace","name":"purchase","required":["app","jws","product"],"version":1}]"#),
        tiers,
        translations,
        CatalogNamespace(namespace: "reading.projects", kindsJSON: #"[{"fields":{"about":{"max":4000,"type":"string"},"archived":{"type":"boolean"},"form":{"max":16,"type":"string"},"name":{"max":200,"type":"string"}},"maxBytes":8192,"merge":"fields","name":"project","required":["name"],"version":1},{"fields":{"item":{"type":"ref"},"note":{"max":2000,"type":"string"},"position":{"type":"integer"},"project":{"type":"id"},"removed":{"type":"boolean"}},"maxBytes":4096,"merge":"fields","name":"entry","required":["item","project"],"version":1}]"#),
    ]

    /// Parts only the apps that keep them declare, when one first opens on a device that may (`DeviceLibraryFlow.openParts`).
    /// Never by default: a new part changes the library's rules, and a library should not get one from an update to an app
    /// that doesn't use it. One name a line, in order, so that apps can be added side by side.
    static let appParts: Set<String> = [
        "journal",
    ]

    /// Catalog namespaces installed by the normal device flow.
    public static let defaultNamespaces = namespaces.filter {
        $0 != displayNames && $0 != tiers && $0 != translations
            && !appParts.contains($0.namespace)
    }

    /// The catalog namespaces with these names, in catalog order: what an app passes to `DeviceLibraryFlow.openParts`.
    /// A name the catalog doesn't hold is left out.
    public static func parts(_ names: [String]) -> [CatalogNamespace] { namespaces.filter { names.contains($0.namespace) } }
}
