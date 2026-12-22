//! Public verification arithmetic for SP1. Keep key generation and signing on
//! the original kernels. Both NTT interfaces use canonical elements in FIPS order.
use crate::{
    B32, MlDsaParams, Signature,
    algebra::{BaseField, Elem, Polynomial, Vector},
};
use hybrid_array::{Array, ArraySize};
use module_lattice::{Field, Truncate};
use shake::{
    Shake128,
    digest::{ExtendableOutput, Update, XofReader},
};
use sp1_zkvm::syscalls::{MlDsaMac, syscall_ml_dsa_mac, syscall_ml_dsa_ntt};

/// The syscall works in place on a polynomial aligned to a machine word.
#[repr(align(8))]
#[derive(Clone, Debug, PartialEq)]
pub(super) struct AlignedPoly([u32; 256]);

pub(super) type NttVector<K> = Array<AlignedPoly, K>;

impl Default for AlignedPoly {
    fn default() -> Self {
        Self([0; 256])
    }
}

#[inline]
pub(super) fn forward_vector<K: ArraySize>(p: &Vector<K>, shift: u32) -> NttVector<K> {
    let mut out = NttVector::default();
    for (dst, src) in out.iter_mut().zip(&p.0) {
        for (word, x) in dst.0.iter_mut().zip(&src.0) {
            *word = x.0 << shift;
        }
        syscall_ml_dsa_ntt(&mut dst.0, false);
    }
    out
}

// Algorithms 30 and 32. The syscall samples 256 candidates and returns the
// number accepted. Continue the same XOF at byte 768 for any missing products.
fn accumulate(buf: &mut MlDsaMac, rho: &B32, row: u8, col: u8, z: &AlignedPoly) {
    let mut state = Shake128::default();
    state.update(rho);
    state.update(&[col, row]);
    let mut stream = state.finalize_xof();
    stream.read(bytemuck::cast_slice_mut(&mut buf.random));
    buf.z = z.0;
    syscall_ml_dsa_mac(buf);

    let mut i = usize::try_from(buf.count).expect("at most 256 candidates");
    while i < 256 {
        let mut b = [0u8; 3];
        stream.read(&mut b);
        if let Some(x) = crate::sampling::coeff_from_three_bytes(b) {
            buf.acc[i] += u64::from(x.0) * u64::from(buf.z[i]);
            i += 1;
        }
    }
}

/// Apply the hints to NTT⁻¹(Â · ẑ − ĉ · NTT(2ᵈ t₁)) one row at a time.
pub(super) fn reconstruct_w1<P: MlDsaParams>(
    rho: &B32,
    sigma: &Signature<P>,
    c: &Polynomial,
    t_hat: &NttVector<P::K>,
) -> Vector<P::K> {
    let z_hat = forward_vector(&sigma.z, 0);
    let mut c_hat = AlignedPoly(core::array::from_fn(|i| c.0[i].0));
    syscall_ml_dsa_ntt(&mut c_hat.0, false);
    let mut buf = MlDsaMac {
        random: [0; 96],
        z: [0; 256],
        acc: [0; 256],
        count: 0,
    };
    let mut out = Vector::default();
    for (row, poly_out) in out.0.iter_mut().enumerate() {
        buf.acc.fill(0);
        for (col, poly) in z_hat.iter().enumerate() {
            accumulate(
                &mut buf,
                rho,
                Truncate::truncate(row),
                Truncate::truncate(col),
                poly,
            );
        }
        // The largest parameter set has seven products plus the challenge
        // term. The sum is below 8 q² and fits comfortably in u64.
        // After the last MAC, reuse its aligned z buffer for the inverse NTT.
        for (i, x) in buf.z.iter_mut().enumerate() {
            let neg_c = u64::from(BaseField::Q - c_hat.0[i]);
            let sum = buf.acc[i] + neg_c * u64::from(t_hat[row].0[i]);
            *x = Truncate::truncate(sum % u64::from(BaseField::Q));
        }
        syscall_ml_dsa_ntt(&mut buf.z, true);
        for (i, x) in poly_out.0.iter_mut().enumerate() {
            *x = crate::hint::public_hint::<P::TwoGamma2>(sigma.h.0[row][i], Elem::new(buf.z[i]));
        }
    }
    out
}
