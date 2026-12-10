//! Prepared P-256 verification and parallel evaluation of records.
use crate::{Error, Result};
use p256::{
    ecdsa::{Signature, VerifyingKey},
    elliptic_curve::{
        bigint::U256,
        group::Group,
        ops::{Invert, Reduce},
        point::AffineCoordinates,
    },
    ProjectivePoint, Scalar,
};
use sha2::{Digest, Sha256};
use std::sync::OnceLock;
// Fixed-base tables contain PUBLIC points only. Unlike signing, verification may index
// tables by public signature/message scalars. All field/point arithmetic remains in p256.
// p256 0.13.2/primeorder 0.13.6 have no precomputed-table feature; their default
// multiplication builds a table and performs 256 doublings for each scalar each time.
type Table = Vec<[ProjectivePoint; 16]>;
fn table(point: ProjectivePoint) -> Table {
    let mut base = point;
    (0..64)
        .map(|_| {
            let mut row = [ProjectivePoint::IDENTITY; 16];
            for i in 1..16 {
                row[i] = row[i - 1] + base;
            }
            base = base.double().double().double().double();
            row
        })
        .collect()
}
fn multiply(table: &Table, scalar: Scalar) -> ProjectivePoint {
    let bytes = scalar.to_bytes();
    let mut sum = ProjectivePoint::IDENTITY;
    for (i, byte) in bytes.iter().rev().enumerate() {
        if byte & 15 != 0 {
            sum += table[i * 2][(byte & 15) as usize];
        }
        if byte >> 4 != 0 {
            sum += table[i * 2 + 1][(byte >> 4) as usize];
        }
    }
    sum
}
#[derive(Debug)]
pub(crate) struct PreparedKey {
    key: VerifyingKey,
    table: OnceLock<Table>,
}
impl PreparedKey {
    pub(crate) fn new(public: &[u8]) -> Result<Self> {
        let key = VerifyingKey::from_sec1_bytes(public)
            .map_err(|_| Error("Invalid signing public key".into()))?;
        Ok(Self {
            key,
            table: OnceLock::new(),
        })
    }
    pub(crate) fn verify_body(&self, body: &[u8], sig: &Signature) -> bool {
        self.verify_prehash(&Sha256::digest(body), sig)
    }
    pub(crate) fn verify_prehash(&self, hash: &p256::FieldBytes, sig: &Signature) -> bool {
        static GENERATOR: OnceLock<Table> = OnceLock::new();
        let z = <Scalar as Reduce<U256>>::reduce_bytes(hash);
        let (r, s) = sig.split_scalars();
        let inverse = *s.invert_vartime();
        let point = multiply(
            GENERATOR.get_or_init(|| table(ProjectivePoint::GENERATOR)),
            z * inverse,
        ) + multiply(
            self.table
                .get_or_init(|| table(ProjectivePoint::from(*self.key.as_affine()))),
            *r * inverse,
        );
        !bool::from(point.is_identity())
            && *r == <Scalar as Reduce<U256>>::reduce_bytes(&point.to_affine().x())
    }
}

/// Evaluate independent items in input order, in parallel when enabled and supported.
pub fn parallel_map<T: Sync, R: Send>(input: &[T], f: impl Fn(&T) -> R + Sync) -> Vec<R> {
    #[cfg(all(feature = "parallel", not(target_arch = "wasm32")))]
    {
        let threads = std::thread::available_parallelism()
            .map_or(1, |n| n.get())
            .min(16)
            .min(input.len().div_ceil(64))
            .max(1);
        if threads > 1 {
            return std::thread::scope(|scope| {
                let handles: Vec<_> = input
                    .chunks(input.len().div_ceil(threads))
                    .map(|chunk| {
                        let f = &f;
                        scope.spawn(move || chunk.iter().map(f).collect::<Vec<_>>())
                    })
                    .collect();
                handles
                    .into_iter()
                    .flat_map(|h| match h.join() {
                        Ok(rows) => rows,
                        Err(panic) => std::panic::resume_unwind(panic),
                    })
                    .collect()
            });
        }
    }
    input.iter().map(f).collect()
}
