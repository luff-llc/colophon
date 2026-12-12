/// A plain record. On the web build every field is a getter and a setter, the class has a
/// constructor taking every field in order, and the record is `Clone` (wasm-bindgen's getters
/// clone their field). `secret_record!` is the same without `Clone`.
///
/// `record! { js = "Name"; … }` exports the record to JavaScript under another name (the Rust and
/// UniFFI name stays the struct's), for a binding name that would collide in one language only.
macro_rules! record {
    (js = $js:literal; $(#[$m:meta])* pub struct $n:ident { $( $(#[$fm:meta])* pub $f:ident : $t:ty ),* $(,)? }) => {
        $(#[$m])*
        #[cfg_attr(feature = "web05", derive(Clone))]
        #[cfg_attr(feature = "native05", derive(uniffi::Record))]
        #[cfg_attr(feature = "web05", wasm_bindgen::prelude::wasm_bindgen(getter_with_clone, js_name = $js))]
        pub struct $n { $( $(#[$fm])* pub $f: $t ),* }
        #[cfg(feature = "web05")]
        #[wasm_bindgen::prelude::wasm_bindgen(js_class = $js)]
        impl $n {
            /// Every field, in order.
            #[wasm_bindgen::prelude::wasm_bindgen(constructor)]
            #[allow(clippy::too_many_arguments)]
            pub fn new($($f: $t),*) -> $n { $n { $($f),* } }
        }
    };
    ($(#[$m:meta])* pub struct $n:ident { $( $(#[$fm:meta])* pub $f:ident : $t:ty ),* $(,)? }) => {
        $(#[$m])*
        #[cfg_attr(feature = "web05", derive(Clone))]
        #[cfg_attr(feature = "native05", derive(uniffi::Record))]
        #[cfg_attr(feature = "web05", wasm_bindgen::prelude::wasm_bindgen(getter_with_clone))]
        pub struct $n { $( $(#[$fm])* pub $f: $t ),* }
        #[cfg(feature = "web05")]
        #[wasm_bindgen::prelude::wasm_bindgen]
        impl $n {
            /// Every field, in order.
            #[wasm_bindgen::prelude::wasm_bindgen(constructor)]
            #[allow(clippy::too_many_arguments)]
            pub fn new($($f: $t),*) -> $n { $n { $($f),* } }
        }
    };
}
