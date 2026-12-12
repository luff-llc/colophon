//! Only the binding records and conversions used on the service side.
#[macro_use]
#[path = "../../colophon-ffi/src/v05/api/record.rs"]
mod record;

// The error uses these enums internally. JavaScript receives the fault's string fields.
macro_rules! cenum {
    ($item:item) => {
        #[derive(Clone, Copy, Debug, Eq, PartialEq)]
        $item
    };
}

#[path = "../../colophon-ffi/src/v05/api/fault.rs"]
mod fault;
#[path = "../../colophon-ffi/src/v05/api/call_inputs.rs"]
mod types;

pub(crate) use fault::guard;
pub use fault::AccountError;
pub(crate) use types::{authority_objects, target_of};
pub use types::{AuthorityObjects, ByteString, CallOrigin, CallTarget};
