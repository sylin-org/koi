// Independent authenticator for the provisioning URI returned by Koi.
pub fn code(secret: &str, ms:u64) -> String {
    use aws_lc_rs::hmac::{Key, sign, HMAC_SHA1_FOR_LEGACY_USE_ONLY};
    let bytes = data_encoding::BASE32_NOPAD.decode(secret.as_bytes()).unwrap();
    let tag = sign(&Key::new(HMAC_SHA1_FOR_LEGACY_USE_ONLY, &bytes), &(ms/30_000).to_be_bytes());
    let tag = tag.as_ref();
    let i = (tag[19] & 15) as usize;
    let n = u32::from_be_bytes(tag[i..i+4].try_into().unwrap()) & 0x7fff_ffff;
    format!("{:06}", n%1_000_000)
}
