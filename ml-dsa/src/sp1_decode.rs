//! Decode public verification inputs in five-byte groups, writing each
//! coefficient directly to its destination. No alignment assumptions.
use crate::{
    MlDsaParams,
    algebra::{AlgebraExt, BaseField, Elem, Vector},
    param::{EncodedT1, EncodedZ},
};
use hybrid_array::typenum::Unsigned;
use module_lattice::{Field, Truncate};

#[inline]
fn read_40(bytes: &[u8]) -> u64 {
    u64::from_le_bytes([bytes[0], bytes[1], bytes[2], bytes[3], bytes[4], 0, 0, 0])
}

// Four unsigned 10-bit coefficients per group.
#[inline]
pub(crate) fn decode_t1<P: MlDsaParams>(enc: &EncodedT1<P>) -> Vector<P::K> {
    let mut t1 = Vector::default();
    let mut groups = enc.chunks_exact(5);
    for poly in &mut t1.0 {
        for (dst, bytes) in poly.0.chunks_exact_mut(4).zip(&mut groups) {
            let bits = read_40(bytes);
            for (i, x) in dst.iter_mut().enumerate() {
                *x = Elem::new(Truncate::truncate((bits >> (10 * i)) & 0x3ff));
            }
        }
    }
    t1
}

// BitUnpack stores value = gamma1 - z. The strict bound
// |z| < gamma1 - beta is equivalent to beta < value < 2*gamma1 - beta.
#[inline]
fn response<P: MlDsaParams>(value: u32) -> Option<Elem> {
    let gamma = P::Gamma1::U32;
    if value <= P::BETA || value >= 2 * gamma - P::BETA {
        return None;
    }
    let residue = if value <= gamma {
        gamma - value
    } else {
        BaseField::Q + gamma - value
    };
    Some(Elem::new(residue))
}

#[inline]
pub(crate) fn decode_z<P: MlDsaParams>(enc: &EncodedZ<P>) -> Option<Vector<P::L>> {
    if P::Gamma1::U32 != 1 << 19 {
        // ML-DSA-44 uses 18-bit coefficients. Keep its original decoder.
        let z = P::decode_z(enc);
        return (z.infinity_norm() < P::GAMMA1_MINUS_BETA).then_some(z);
    }

    // ML-DSA-65 and ML-DSA-87 pack two 20-bit responses per group.
    let mut z = Vector::default();
    let mut groups = enc.chunks_exact(5);
    for poly in &mut z.0 {
        for (dst, bytes) in poly.0.chunks_exact_mut(2).zip(&mut groups) {
            let bits = read_40(bytes);
            for (i, x) in dst.iter_mut().enumerate() {
                let value = Truncate::truncate((bits >> (20 * i)) & 0xfffff);
                *x = response::<P>(value)?;
            }
        }
    }
    Some(z)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{MlDsa44, MlDsa65, MlDsa87};

    #[test]
    fn every_20_bit_response_matches_reference() {
        fn check<P: MlDsaParams>() {
            let gamma = Elem::new(P::Gamma1::U32);
            for value in 0..1 << 20 {
                let z = gamma - Elem::new(value);
                let expected = (z.infinity_norm() < P::GAMMA1_MINUS_BETA).then_some(z);
                assert_eq!(response::<P>(value), expected);
            }
        }
        check::<MlDsa65>();
        check::<MlDsa87>();
    }

    #[test]
    fn packed_vectors_match_reference() {
        fn check<P: MlDsaParams>() {
            let mut key = EncodedT1::<P>::default();
            for (i, byte) in key.iter_mut().enumerate() {
                *byte = Truncate::truncate(i.wrapping_mul(37));
            }
            assert_eq!(decode_t1::<P>(&key), P::decode_t1(&key));

            let mut z = Vector::<P::L>::default();
            for (i, x) in (0u32..).zip(z.0.iter_mut().flat_map(|p| p.0.iter_mut())) {
                let magnitude = Elem::new(i);
                *x = if i & 1 == 0 { magnitude } else { -magnitude };
            }
            let packed = P::encode_z(&z);
            assert_eq!(decode_z::<P>(&packed), Some(P::decode_z(&packed)));

            // An out-of-bounds coefficient in the final lane must reject the vector.
            z.0[P::L::USIZE - 1].0[255] = Elem::new(P::GAMMA1_MINUS_BETA);
            assert!(decode_z::<P>(&P::encode_z(&z)).is_none());
        }
        check::<MlDsa44>();
        check::<MlDsa65>();
        check::<MlDsa87>();
    }
}
