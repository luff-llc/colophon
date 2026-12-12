//! WebAssembly bindings for verifying signed service calls and membership proofs.
#![deny(unsafe_code)]

#[path = "../../colophon-wasm/src/v05/js_fault.rs"]
mod js_fault;
#[allow(
    unexpected_cfgs,
    reason = "the shared sources also check colophon-ffi's native05 feature"
)]
mod server_api;
#[path = "../../colophon-wasm/src/server_calls.rs"]
mod server_calls;

/// Wipe freed transfer buffers just as the full wasm bindings do.
#[path = "../../colophon-ffi/src/v05/zero_alloc.rs"]
pub mod zero_alloc;
#[global_allocator]
static ALLOCATOR: zero_alloc::ZeroOnFree = zero_alloc::ZeroOnFree::new(std::alloc::System);

pub use server_api::{AccountError, AuthorityObjects, ByteString, CallOrigin, CallTarget};
pub use server_calls::{server_call_key, server_prepare_call, server_prepare_membership};
