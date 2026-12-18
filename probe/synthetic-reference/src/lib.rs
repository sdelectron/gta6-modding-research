//! A tiny reference library you compile yourself. It stands in for
//! "the binary you already trust" so the probe can run end to end
//! without shipping anyone's binary.
/// Round `value` up to a multiple of a power-of-two `alignment`.
/// Alignment 0 or 1 returns the value; overflow saturates.
#[no_mangle] pub extern "C" fn align_up_saturating(value:u32, alignment:u32)->u32{
    if alignment<=1 {return value}
    let mask=alignment-1; value.saturating_add(mask) & !mask
}
/// FNV-1a over the four little-endian bytes of `value`, seeded.
#[no_mangle] pub extern "C" fn hash_u32(value:u32)->u32{
    let mut h=0x811c9dc5u32; for b in value.to_le_bytes(){h^=b as u32; h=h.wrapping_mul(0x01000193);} h
}
