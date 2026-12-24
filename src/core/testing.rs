//! Public synthetic fixtures, see tests/data/README.md.
use ua_kep::{Certificate, Decode, PureRust};

pub const P12: &[u8] = include_bytes!("../../tests/data/seller.p12");
pub const PK8: &[u8] = include_bytes!("../../tests/data/seller.pk8");
pub const BUYER_PK8: &[u8] = include_bytes!("../../tests/data/buyer.pk8");
pub const BUYER_CER: &[u8] = include_bytes!("../../tests/data/buyer.cer");
pub const BUYER_PEM: &[u8] = include_bytes!("../../tests/data/buyer-pem.cer");
pub const BUNDLE: &[u8] = include_bytes!("../../tests/data/both.p7b");
pub const PDF: &[u8] = include_bytes!("../../tests/data/contract.pdf");

/// Signatures of `contract.txt` or `contract.pdf` with a synthetic provider, see
/// `signing::tests::every_level_with_a_local_provider`, which makes them.
pub fn leveled(name: &str) -> Vec<u8> {
    let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/data/levels").join(name);
    std::fs::read(&path).unwrap_or_else(|e| panic!("{}: {e}", path.display()))
}
/// Trusts only the synthetic provider.
pub fn local_store() -> ua_kep::asice::trust::TrustStore {
    let root = Certificate::from_der(&leveled("root.cer")).unwrap();
    ua_kep::asice::trust::TrustStore::new(vec![root]).unwrap()
}
pub const TEXT: &[u8] = include_bytes!("../../tests/data/contract.txt");

pub fn leaf_der() -> Vec<u8> {
    include_bytes!("../../tests/data/seller.cer").to_vec()
}
pub fn leaf() -> Certificate {
    Certificate::from_der(&leaf_der()).unwrap()
}
pub fn seller() -> PureRust {
    PureRust::signer(leaf(), PK8).unwrap()
}
pub fn buyer() -> PureRust {
    PureRust::signer(Certificate::from_der(BUYER_CER).unwrap(), BUYER_PK8).unwrap()
}
