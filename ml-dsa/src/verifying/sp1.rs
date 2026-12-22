//! Public verification arithmetic for SP1. Keep key generation and signing on
//! the original kernels. Both NTT interfaces use canonical elements in FIPS order.
use crate::{
    B32,
    algebra::{BaseField, Elem, NttPolynomial, NttVector, Polynomial, Vector},
};
use hybrid_array::{Array, ArraySize};
use module_lattice::{Field, Truncate};
use shake::{
    Shake128,
    digest::{ExtendableOutput, Update, XofReader},
};
use sp1_zkvm::syscalls::{MlDsaMac, syscall_ml_dsa_mac, syscall_ml_dsa_ntt};

#[repr(align(8))]
struct Aligned([u32; 256]);

fn forward(p: &Polynomial) -> NttPolynomial {
    let mut words = Aligned(p.0.0.map(|x| x.0));
    syscall_ml_dsa_ntt(&mut words.0, false);
    NttPolynomial::new(Array(words.0.map(Elem::new)))
}

pub(super) fn forward_vector<K: ArraySize>(p: &Vector<K>) -> NttVector<K> {
    let mut result = NttVector::default();
    for (dst, src) in result.0.iter_mut().zip(&p.0) {
        *dst = forward(src);
    }
    result
}

// Algorithms 30 and 32. The syscall samples 256 candidates and returns the
// number accepted. Continue the same XOF at byte 768 for any missing products.
fn accumulate(buf: &mut MlDsaMac, rho: &B32, row: u8, col: u8, z: &NttPolynomial) {
    let mut state = Shake128::default();
    state.update(rho);
    state.update(&[col, row]);
    let mut stream = state.finalize_xof();
    stream.read(bytemuck::cast_slice_mut(&mut buf.random));
    buf.z = z.0.0.map(|x| x.0);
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

/// Compute NTT⁻¹(Â · ẑ − ĉ · NTT(2ᵈ t₁)) one row at a time.
pub(super) fn reconstruct<K: ArraySize, L: ArraySize>(
    rho: &B32,
    z: &Vector<L>,
    c: &Polynomial,
    t_hat: &NttVector<K>,
) -> Vector<K> {
    let z_hat = forward_vector(z);
    let c_hat = forward(c);
    let mut buf = MlDsaMac {
        random: [0; 96],
        z: [0; 256],
        acc: [0; 256],
        count: 0,
    };
    let mut out = Vector::default();
    for (row, poly_out) in out.0.iter_mut().enumerate() {
        buf.acc.fill(0);
        for (col, poly) in z_hat.0.iter().enumerate() {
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
        let mut result = Aligned(core::array::from_fn(|i| {
            let neg_c = u64::from(BaseField::Q - c_hat.0[i].0);
            let x = buf.acc[i] + neg_c * u64::from(t_hat.0[row].0[i].0);
            Truncate::truncate(x % u64::from(BaseField::Q))
        }));
        syscall_ml_dsa_ntt(&mut result.0, true);
        poly_out.0 = Array(result.0.map(Elem::new));
    }
    out
}
