//! Levels of CAdES signatures: what they are, what a file claims and how to reach them.
//!
//! [`inspect`] only reads the structure. A level is confirmed by the checks of `ua_kep`,
//! see [`super::verify`].
use super::{Error, Result, certs};
use base64::{Engine, engine::general_purpose::STANDARD};
use cms::{
    cert::CertificateChoices,
    content_info::{CmsVersion, ContentInfo},
    signed_data::{
        DigestAlgorithmIdentifiers, EncapsulatedContentInfo, SignedData, SignerIdentifier, SignerInfo,
        SignerInfos,
    },
};
use der::{
    Any, Decode, Encode, Sequence,
    asn1::{ObjectIdentifier, OctetString, SetOfVec},
};
use jiff::Timestamp;
use serde::{Deserialize, Serialize};
use ua_kep::{
    Certificate, DigestAlgorithm, Format, PureRust,
    asice::{
        Package,
        trust::{Transport, TrustStore},
    },
};
use x509_tsp::TstInfo;

/// From the simplest to the longest lasting.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub enum Level {
    #[default]
    B,
    T,
    /// References to the evidence without the evidence. Only read, never made.
    C,
    /// Values without the second timestamp. Only read, never made.
    XLong,
    Lt,
    /// X Long Type 1.
    Xl,
    Lta,
}

impl Level {
    pub const OFFERED: [Level; 5] = [Level::B, Level::T, Level::Lt, Level::Xl, Level::Lta];

    pub fn name(self, format: Format) -> &'static str {
        if format == Format::Pades {
            return match self {
                Level::B => "PAdES-B",
                Level::T => "PAdES-T",
                Level::Lta => "PAdES-LTA",
                _ => "PAdES-LT",
            };
        }
        match self {
            Level::B => "CAdES-B",
            Level::T => "CAdES-T",
            Level::C => "CAdES-C",
            Level::XLong => "CAdES-X Long",
            Level::Lt => "CAdES-LT",
            Level::Xl => "CAdES-X Long Type 1",
            Level::Lta => "CAdES-LTA",
        }
    }

    pub fn description(self) -> &'static str {
        match self {
            Level::B => "Лише підпис. Час підписання й чинність сертифіката не зафіксовано",
            Level::T => "Підпис і позначка часу",
            Level::C => "Позначка часу й посилання на дані для перевірки",
            Level::XLong => "Позначка часу й дані для перевірки без інтернету",
            Level::Lt => "Позначка часу й дані для перевірки без інтернету",
            Level::Xl => "Як LT, у давнішому форматі, з другою позначкою часу на даних для перевірки",
            Level::Lta => "Як LT, з архівною позначкою часу для тривалого зберігання",
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum StampKind {
    /// On the signature: it existed at this time.
    Signature,
    /// On the evidence of an X-L signature.
    Evidence,
    /// On everything at once.
    Archive,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum StampState {
    /// The stamp and its authority are checked up to ЦЗО.
    Confirmed,
    /// The stamp matches the signature, its authority is not confirmed.
    Intact,
    /// Only read from the file.
    NotChecked,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Stamp {
    pub kind: StampKind,
    pub time: Timestamp,
    /// Who issued it, as written in the certificate.
    pub authority: String,
    pub state: StampState,
    /// The certificate of the authority, if the stamp holds exactly one that fits.
    pub(super) certificate: Option<Certificate>,
}

/// The hash of the document written in the first signature, for finding that document.
/// It proves nothing: the signature itself is not checked here.
pub fn document_hash(der: &[u8]) -> Option<(DigestAlgorithm, Vec<u8>)> {
    const MESSAGE_DIGEST: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.2.840.113549.1.9.4");
    let envelope = Envelope::read(der).ok()?;
    let signer = envelope.signers.0.iter().next()?;
    let algorithm = match signer.digest_alg.oid.to_string().as_str() {
        "2.16.840.1.101.3.4.2.1" => DigestAlgorithm::Sha256,
        "2.16.840.1.101.3.4.2.2" => DigestAlgorithm::Sha384,
        "2.16.840.1.101.3.4.2.3" => DigestAlgorithm::Sha512,
        "1.2.804.2.1.1.1.1.2.1" => DigestAlgorithm::Gost34311,
        "1.2.804.2.1.1.1.1.2.2.1" => DigestAlgorithm::Kupyna256,
        _ => return None,
    };
    let attribute = signer.signed_attrs.as_ref()?.iter().find(|a| a.oid == MESSAGE_DIGEST)?;
    let hash = attribute.values.iter().next()?.decode_as::<OctetString>().ok()?;
    Some((algorithm, hash.as_bytes().to_vec()))
}

/// What one signature of a file claims.
#[derive(Clone, Debug)]
pub struct Claim {
    pub level: Level,
    pub stamps: Vec<Stamp>,
    signer: SignerIdentifier,
}

impl Claim {
    pub fn belongs_to(&self, certificate: &Certificate) -> bool {
        match &self.signer {
            SignerIdentifier::IssuerAndSerialNumber(id) => {
                id.issuer == certificate.tbs_certificate.issuer
                    && id.serial_number == certificate.tbs_certificate.serial_number
            }
            _ => false,
        }
    }
}

const SIGNATURE_STAMP: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.2.840.113549.1.9.16.2.14");
const CERT_REFS: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.2.840.113549.1.9.16.2.21");
const REVOCATION_REFS: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.2.840.113549.1.9.16.2.22");
const CERT_VALUES: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.2.840.113549.1.9.16.2.23");
const REVOCATION_VALUES: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.2.840.113549.1.9.16.2.24");
const EVIDENCE_STAMP: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.2.840.113549.1.9.16.2.25");
const ARCHIVE_STAMP: ObjectIdentifier = ObjectIdentifier::new_unwrap("0.4.0.1733.2.4");
const SIGNED_DATA: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.2.840.113549.1.7.2");

/// `SignedData` of the `cms` crate cannot hold OCSP responses, here they stay as they are.
#[derive(Sequence)]
struct Envelope {
    version: CmsVersion,
    digest_algorithms: DigestAlgorithmIdentifiers,
    content: EncapsulatedContentInfo,
    #[asn1(context_specific = "0", tag_mode = "IMPLICIT", optional = "true")]
    certificates: Option<SetOfVec<Any>>,
    #[asn1(context_specific = "1", tag_mode = "IMPLICIT", optional = "true")]
    revocations: Option<SetOfVec<Any>>,
    signers: SignerInfos,
}

impl Envelope {
    fn read(cms: &[u8]) -> der::Result<Self> {
        let info = ContentInfo::from_der(cms)?;
        info.content_type.eq(&SIGNED_DATA).then_some(()).ok_or(der::ErrorKind::OidMalformed)?;
        info.content.decode_as()
    }
    fn write(&self) -> der::Result<Vec<u8>> {
        ContentInfo { content_type: SIGNED_DATA, content: Any::encode_from(self)? }.to_der()
    }
}

/// Signatures are often sent as Base64 text.
pub fn der(cms: &[u8]) -> Option<Vec<u8>> {
    if cms.first() == Some(&0x30) {
        return Some(cms.into());
    }
    let text = std::str::from_utf8(cms).ok()?;
    let body: String = text.lines().map(str::trim).filter(|l| !l.starts_with("-----")).collect();
    STANDARD.decode(body).ok()
}

/// Take the document out of a signature that holds it: the document and the signature alone.
pub fn detach(cms: &[u8]) -> Option<(Vec<u8>, Vec<u8>)> {
    let mut envelope = Envelope::read(cms).ok()?;
    let content = envelope.content.econtent.take()?.decode_as::<OctetString>().ok()?;
    Some((content.into_bytes(), envelope.write().ok()?))
}

/// Put the document into its signature. The signed bytes do not change.
pub fn attach(cms: &[u8], document: &[u8]) -> Result<Vec<u8>> {
    let build = || {
        let mut envelope = Envelope::read(cms)?;
        envelope.content.econtent = Some(Any::encode_from(&OctetString::new(document)?)?);
        envelope.write()
    };
    build().map_err(|_| Error::SelfCheck)
}

/// Levels of all signatures in a CMS file.
pub fn inspect(cms: &[u8]) -> Vec<Claim> {
    let Ok(envelope) = Envelope::read(cms) else { return vec![] };
    let revocations = envelope.revocations.as_ref().is_some_and(|r| !r.is_empty());
    envelope.signers.0.iter().map(|signer| claim(signer, revocations)).collect()
}

fn claim(signer: &SignerInfo, revocations: bool) -> Claim {
    let has = |oid| signer.unsigned_attrs.iter().flat_map(|a| a.iter()).any(|a| a.oid == oid);
    let references = has(CERT_REFS) && has(REVOCATION_REFS);
    let values = has(CERT_VALUES) && has(REVOCATION_VALUES);
    let level = if !has(SIGNATURE_STAMP) {
        Level::B
    } else if has(ARCHIVE_STAMP) && (values || revocations) {
        Level::Lta
    } else if references && values && has(EVIDENCE_STAMP) {
        Level::Xl
    } else if references && values {
        Level::XLong
    } else if values || revocations {
        Level::Lt
    } else if references {
        Level::C
    } else {
        Level::T
    };
    let mut stamps = vec![];
    for attribute in signer.unsigned_attrs.iter().flat_map(|a| a.iter()) {
        let kind = match attribute.oid {
            SIGNATURE_STAMP => StampKind::Signature,
            EVIDENCE_STAMP => StampKind::Evidence,
            ARCHIVE_STAMP => StampKind::Archive,
            _ => continue,
        };
        stamps.extend(attribute.values.iter().filter_map(|token| stamp(kind, token)));
    }
    stamps.sort_by_key(|s| (s.time, s.kind != StampKind::Signature));
    Claim { level, stamps, signer: signer.sid.clone() }
}

fn stamp(kind: StampKind, token: &Any) -> Option<Stamp> {
    let info: ContentInfo = token.decode_as().ok()?;
    let signed: SignedData = info.content.decode_as().ok()?;
    let content = signed.encap_content_info.econtent.as_ref()?.decode_as::<OctetString>().ok()?;
    let details = TstInfo::from_der(content.as_bytes()).ok()?;
    let time = Timestamp::from_second(details.gen_time.to_unix_duration().as_secs() as i64).ok()?;
    let SignerIdentifier::IssuerAndSerialNumber(id) = &signed.signer_infos.0.get(0)?.sid else { return None };
    let mut fitting = signed.certificates.iter().flat_map(|c| c.0.iter()).filter_map(|c| match c {
        CertificateChoices::Certificate(c) => {
            let own = &c.tbs_certificate;
            (own.serial_number == id.serial_number && own.issuer == id.issuer).then_some(c)
        }
        _ => None,
    });
    let certificate = fitting.next().filter(|_| fitting.next().is_none()).cloned();
    let authority = certificate.as_ref().map(|c| certs::identity(c).name).unwrap_or_default();
    Some(Stamp { kind, time, authority, state: StampState::NotChecked, certificate })
}

/// The signature without its timestamps and evidence. They are not covered by it.
pub fn strip(cms: &[u8]) -> Option<Vec<u8>> {
    let mut envelope = Envelope::read(cms).ok()?;
    let [signer] = envelope.signers.0.as_slice() else { return None };
    let signer = SignerInfo { unsigned_attrs: None, ..signer.clone() };
    envelope.signers = SignerInfos(SetOfVec::from_iter([signer]).ok()?);
    envelope.revocations = None;
    envelope.version = CmsVersion::V1;
    envelope.write().ok()
}

/// One document with a separate signature, in the form the checks of the crate expect.
pub fn package(document: &[u8], cms: Vec<u8>) -> ua_kep::Result<Package> {
    Package::assemble_simple("document", document.into(), cms)
}

/// Sign the bytes that the package signs again, now up to the wanted level. The crate returns
/// nothing unless the result passes the check of this level without the network.
pub fn raise(
    package: Package,
    level: Level,
    signer: &PureRust,
    store: &TrustStore,
    transport: &dyn Transport,
) -> Result<Package> {
    let result = match level {
        Level::B => package,
        Level::T => {
            let signature = signer.sign_detached_t(package.signed_bytes(), store, transport)?;
            if package.is_simple() {
                self::package(package.document(), signature)?
            } else {
                let documents =
                    package.documents().iter().map(|d| (d.name.clone(), d.data.clone())).collect();
                let manifest = package.manifest().to_vec();
                Package::assemble_many(documents, manifest, signature)?
            }
        }
        Level::Lt => store.complete(&package, transport)?,
        Level::Xl => store.complete_xl(&package, transport)?,
        Level::Lta => store.complete_lta(&store.complete(&package, transport)?, transport)?,
        Level::C | Level::XLong => return Err(Error::Unavailable("Цей рівень підпису лише для читання")),
    };
    let claims = inspect(result.signature());
    if claims.len() != 1 || claims[0].level != level {
        return Err(Error::SelfCheck);
    }
    Ok(result)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::core::testing;

    #[test]
    fn finds_the_hash_of_the_document() {
        for level in ["b", "t", "lt", "xl", "lta"] {
            let der = der(&testing::leveled(&format!("detached-{level}"))).unwrap();
            let (algorithm, hash) = document_hash(&der).unwrap();
            assert_eq!(algorithm.hash(testing::TEXT), hash, "{level}");
        }
        assert!(document_hash(b"other").is_none());
    }
}
