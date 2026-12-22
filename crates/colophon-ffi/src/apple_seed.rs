use colophon_core::v05::vault::SoftwareIdentity;

/// Fills two caller-owned scalar buffers from a caller-owned software seed.
///
/// # Safety
/// Each pointer must cover 32 bytes. The input must be initialized and the two writable
/// outputs must be disjoint from the input and each other.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn colophon_apple_derive_software_keys(
    seed: *const u8,
    signing: *mut u8,
    agreement: *mut u8,
) -> bool {
    if seed.is_null() || signing.is_null() || agreement.is_null() {
        return false;
    }
    // SAFETY: the caller supplies the three distinct buffers described above.
    unsafe {
        SoftwareIdentity::write_host_seed_scalars(
            &*seed.cast(),
            &mut *signing.cast(),
            &mut *agreement.cast(),
        )
        .is_ok()
    }
}
