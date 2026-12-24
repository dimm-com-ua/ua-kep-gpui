//! What a file says about its signatures, in terms the interface can show.
//!
//! Integrity and trust stay separate: a matching signature proves only that the document
//! was not changed. Who signed is confirmed by a chain to the ЦЗО roots, a timestamp and
//! a revocation status, and only then the verdict is [`Verdict::Trusted`].
use super::{
    certs::{self, Identity},
    level::{self, Claim, Level, Stamp, StampKind, StampState},
};
use ua_kep::{
    Certificate, DigestAlgorithm, Format, PureRust, Status, VerificationReport,
    asice::{
        self, Package,
        trust::{Transport, TrustStore, Validation},
    },
    pades,
    report::Issue,
    xades,
};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Verdict {
    Trusted,
    /// The signature matches, the signer is not confirmed.
    Intact,
    Invalid,
    /// A detached signature without its document.
    NeedsOriginal,
    NotChecked,
}

#[derive(Clone, Debug)]
pub struct Signer {
    pub identity: Identity,
    pub algorithm: &'static str,
    /// False if this signature is broken while others may be fine.
    pub valid: bool,
    /// What the signature claims to be, if it could be read.
    pub level: Option<Level>,
    /// Oldest first.
    pub stamps: Vec<Stamp>,
}

#[derive(Clone, Debug)]
pub struct Check {
    pub format: Format,
    pub verdict: Verdict,
    pub signers: Vec<Signer>,
    /// The level whose requirements are all met, checked up to ЦЗО.
    pub confirmed: Option<Level>,
    /// The authority of the timestamp can be checked over the network.
    pub needs_network: bool,
    /// Why the verdict is not better.
    pub notes: Vec<&'static str>,
}

impl Check {
    /// The stored file is missing or was changed on disk.
    pub fn unreadable() -> Self {
        Self {
            format: Format::Unknown,
            verdict: Verdict::NotChecked,
            signers: vec![],
            confirmed: None,
            needs_network: false,
            notes: vec!["Файл у сховищі відсутній або змінений поза програмою"],
        }
    }
}

/// A document taken out of a signed container.
#[derive(Clone)]
pub struct Inner {
    pub name: String,
    pub data: Vec<u8>,
}

/// Recognize a signed file by its contents. A plain document gives `None`.
pub fn detect(bytes: &[u8]) -> Option<Format> {
    match Format::detect(bytes) {
        Format::Unknown => None,
        // Any ZIP is reported as an archive, including .docx and .xlsx.
        Format::AsicE | Format::AsicS if !claims_asic(bytes) && Package::read_any(bytes).is_err() => None,
        format => Some(format),
    }
}

/// The first ZIP entry of ASiC is an uncompressed `mimetype`.
fn claims_asic(bytes: &[u8]) -> bool {
    const TYPE: &[u8] = b"application/vnd.etsi.asic-";
    bytes.get(30..38) == Some(b"mimetype")
        && bytes.get(38..120).is_some_and(|b| b.windows(TYPE.len()).any(|w| w == TYPE))
}

pub fn format_name(format: Format) -> &'static str {
    match format {
        Format::AttachedCms => "CAdES, документ усередині",
        Format::DetachedCms => "CAdES, окремий файл підпису",
        Format::AsicE => "ASiC-E",
        Format::AsicS => "ASiC-S",
        Format::Pades => "PDF (PAdES)",
        Format::Xades => "XML (XAdES)",
        _ => "Невідомий формат",
    }
}

fn algorithm_name(oid: &str, digest: DigestAlgorithm) -> &'static str {
    match digest {
        DigestAlgorithm::Gost34311 => "ДСТУ 4145, ГОСТ 34.311",
        DigestAlgorithm::Kupyna256 => "ДСТУ 4145, Купина",
        _ if oid.starts_with("1.2.840.113549.1.1") => "RSA",
        _ => "ECDSA",
    }
}

fn signer(certificate: &Certificate, oid: &str, digest: Option<DigestAlgorithm>) -> Signer {
    Signer {
        identity: certs::identity(certificate),
        algorithm: digest.map_or("", |d| algorithm_name(oid, d)),
        valid: digest.is_some(),
        level: None,
        stamps: vec![],
    }
}

/// Add what the signature says about its level.
fn with_claims(mut signer: Signer, certificate: &Certificate, claims: &[Claim]) -> Signer {
    let own = match claims {
        [only] => Some(only),
        _ => claims.iter().find(|c| c.belongs_to(certificate)),
    };
    if let Some(claim) = own.filter(|_| signer.valid) {
        signer.level = Some(claim.level);
        signer.stamps.clone_from(&claim.stamps);
        // The library accepts a signature only together with its own timestamp.
        for stamp in signer.stamps.iter_mut().filter(|s| s.kind == StampKind::Signature) {
            stamp.state = StampState::Intact;
        }
    }
    signer
}

/// The signed bytes and the signature of one signer in a PDF.
fn pdf_parts(pdf: &[u8], signed_len: usize) -> Option<(Vec<u8>, Vec<u8>)> {
    const KEY: &[u8] = b"/ByteRange";
    let mut from = 0;
    while let Some(at) = pdf[from..].windows(KEY.len()).position(|w| w == KEY) {
        from += at + KEY.len();
        let text = String::from_utf8_lossy(&pdf[from..pdf.len().min(from + 100)]);
        let Some((_, rest)) = text.split_once('[') else { continue };
        let Some((numbers, _)) = rest.split_once(']') else { continue };
        let numbers: Vec<usize> = numbers.split_whitespace().filter_map(|n| n.parse().ok()).collect();
        let [0, left, right, tail] = numbers[..] else { continue };
        if right.checked_add(tail) != Some(signed_len) || left + 2 > right || signed_len > pdf.len() {
            continue;
        }
        let digits = &pdf[left + 1..right - 1];
        let hex = |b: u8| (b as char).to_digit(16).map(|d| d as u8);
        let bytes: Option<Vec<u8>> =
            digits.as_chunks::<2>().0.iter().map(|[a, b]| Some(hex(*a)? << 4 | hex(*b)?)).collect();
        // The place for the signature is filled up with zeros.
        let bytes = bytes?;
        let length = der_length(&bytes)?;
        let data = [&pdf[..left], &pdf[right..signed_len]].concat();
        let cms = bytes.get(..length)?.to_vec();
        return asice::verify_detached(&data, &cms).is_ok().then_some((data, cms));
    }
    None
}

fn der_length(bytes: &[u8]) -> Option<usize> {
    use der::{Decode, Encode, Header, Reader, SliceReader};
    let mut reader = SliceReader::new(bytes).ok()?;
    let header = Header::decode(&mut reader).ok()?;
    debug_assert!(!reader.is_finished());
    let total = (header.encoded_len().ok()? + header.length).ok()?;
    usize::try_from(total).ok()
}

/// A single signature with the bytes it covers.
fn single(format: Format, bytes: &[u8], original: Option<&[u8]>) -> Option<Package> {
    let (document, cms) = match format {
        Format::AsicE | Format::AsicS => return Package::read_any(bytes).ok(),
        Format::DetachedCms => (original?.to_vec(), level::der(bytes)?),
        Format::AttachedCms => level::detach(&level::der(bytes)?)?,
        Format::Pades => {
            let [signature] = &pades::verify_all(bytes).ok()?[..] else { return None };
            pdf_parts(bytes, signature.signed_len)?
        }
        _ => return None,
    };
    level::package(&document, cms).ok()
}

fn signers(format: Format, bytes: &[u8], original: Option<&[u8]>) -> ua_kep::Result<Vec<Signer>> {
    let one = |v: ua_kep::VerifiedContent, claims: &[Claim]| {
        with_claims(signer(&v.certificate, &v.signature_oid, Some(v.digest)), &v.certificate, claims)
    };
    let claims = || level::der(bytes).map(|der| level::inspect(&der)).unwrap_or_default();
    Ok(match format {
        Format::Pades => {
            let signatures = pades::verify_all(bytes)?;
            // The evidence of a PDF is next to the signature, not inside it.
            let whole = pades::level(bytes).ok().filter(|_| signatures.len() == 1);
            let read = |s: pades::PdfSignature| {
                let parts = pdf_parts(bytes, s.signed_len);
                let mut found = one(s.verified, &parts.map(|p| level::inspect(&p.1)).unwrap_or_default());
                if whole == Some(pades::Level::Lt) {
                    found.level = Some(Level::Lt);
                }
                found
            };
            signatures.into_iter().map(read).collect()
        }
        Format::Xades => vec![one(xades::verify(bytes)?, &[])],
        Format::AsicE | Format::AsicS => {
            let package = Package::read_any(bytes)?;
            let report = VerificationReport::auto(bytes, None).signers;
            let report = report.first().ok_or(ua_kep::Error::Unsupported)?;
            let found = signer(package.signer(), &report.signature_oid, Some(report.digest));
            vec![with_claims(found, package.signer(), &level::inspect(package.signature()))]
        }
        _ => match PureRust::check_signatures(bytes, original) {
            Ok(set) => {
                let claims = claims();
                let read = |s: &ua_kep::SignatureCheck| {
                    let found = signer(&s.certificate, &s.signature_oid, s.digest.as_ref().ok().copied());
                    with_claims(found, &s.certificate, &claims)
                };
                set.signatures.iter().map(read).collect()
            }
            // Signatures with long-term evidence use a newer CMS version.
            Err(e) => {
                let Some(package) = single(format, bytes, original) else { return Err(e) };
                vec![one(asice::verify_detached(package.document(), package.signature())?, &claims())]
            }
        },
    })
}

/// Ask the provider about the certificates as they are now. The library itself accepts only
/// answers from the time of the signature. So the bare signature gets a fresh timestamp
/// with fresh answers here, and only what they prove is used, the result is thrown away.
/// A certificate that is good now was not revoked earlier.
fn confirm_now(
    format: Format,
    bytes: &[u8],
    original: Option<&[u8]>,
    store: &TrustStore,
    transport: &dyn Transport,
) -> ua_kep::Result<Validation> {
    let package = single(format, bytes, original).ok_or(ua_kep::Error::Unsupported)?;
    let bare = level::strip(package.signature()).ok_or(ua_kep::Error::Unsupported)?;
    let bare = level::package(package.signed_bytes(), bare)?;
    store.validate(&store.complete(&bare, transport)?, &[])
}

/// Which checks of the level pass. A weaker level can be confirmed when the claimed one is not.
fn confirm(
    format: Format,
    bytes: &[u8],
    original: Option<&[u8]>,
    claimed: Option<Level>,
    store: &TrustStore,
) -> ua_kep::Result<(Validation, Level)> {
    if format == Format::Pades && claimed == Some(Level::Lt) {
        return Ok((pades::validate_lt(bytes, store)?, Level::Lt));
    }
    let package = single(format, bytes, original).ok_or(ua_kep::Error::Unsupported)?;
    let result = store.validate(&package, &[])?;
    Ok(match claimed {
        Some(Level::Xl) if store.validate_xl(&package).is_ok() => (result, Level::Xl),
        Some(Level::Lta) => {
            match store.validate_lta(package.signature(), Some(package.signed_bytes()), &[]) {
                Ok(archived) => (archived, Level::Lta),
                Err(_) => (result, Level::Lt),
            }
        }
        Some(Level::Xl) => (result, Level::Lt),
        Some(claimed) => (result, claimed),
        None => (result, Level::T),
    })
}

/// Slow for large files, call it off the UI thread. Works without the network.
pub fn check(bytes: &[u8], original: Option<&[u8]>, store: Option<&TrustStore>) -> Check {
    check_with(bytes, original, store, None)
}

/// The same, but what the file does not prove by itself is asked from the provider of the
/// signer. It learns that somebody checks the signature, so only on request.
pub fn check_with(
    bytes: &[u8],
    original: Option<&[u8]>,
    store: Option<&TrustStore>,
    transport: Option<&dyn Transport>,
) -> Check {
    let format = Format::detect(bytes);
    // Only a detached signature is compared with a separate document.
    let original = original.filter(|_| format == Format::DetachedCms);
    // Both read the whole document, which takes long for big ones.
    let (integrity, found) = std::thread::scope(|scope| {
        let found = scope.spawn(|| signers(format, bytes, original));
        (VerificationReport::auto(bytes, original), found.join().expect("signers do not panic"))
    });
    let mut result = Check {
        format,
        verdict: Verdict::NotChecked,
        signers: vec![],
        confirmed: None,
        needs_network: false,
        notes: vec![],
    };
    if integrity.issues.contains(&Issue::MissingOriginal) {
        result.verdict = Verdict::NeedsOriginal;
        return result;
    }
    // The library report covers one PDF signature, `verify_all` covers any number.
    let several_in_pdf = format == Format::Pades && found.as_ref().is_ok_and(|s| s.len() > 1);
    let status = if several_in_pdf { Status::Valid } else { integrity.integrity };
    result.signers = found.unwrap_or_default();
    if result.signers.is_empty() {
        // Attached signatures with long-term evidence: names are known only as text.
        result.signers = integrity
            .signers
            .iter()
            .map(|s| Signer {
                identity: Identity {
                    name: s.subject.clone(),
                    issuer: s.issuer.clone(),
                    serial: s.serial_hex.to_uppercase(),
                    ..Default::default()
                },
                algorithm: algorithm_name(&s.signature_oid, s.digest),
                valid: true,
                level: None,
                stamps: vec![],
            })
            .collect();
    }
    match status {
        Status::Invalid => {
            result.verdict = Verdict::Invalid;
            result.notes.push("Документ або підпис змінено після підписання");
            return result;
        }
        Status::Indeterminate => {
            result.notes.push(if integrity.issues.contains(&Issue::Unsupported) {
                "Цей різновид підпису не підтримується"
            } else {
                "Файл підпису пошкоджено або його не вдалося прочитати"
            });
            return result;
        }
        Status::Valid => result.verdict = Verdict::Intact,
    }
    if result.signers.len() > 1 {
        result.notes.push("Для файлів із кількома підписами підписувачі поки не підтверджуються");
        return result;
    }
    let Some(store) = store else {
        result.notes.push("Щоб підтверджувати підписувачів, завантажте сертифікати ЦЗО в налаштуваннях");
        return result;
    };
    let claimed = result.signers.first().and_then(|s| s.level);
    let offline = if claimed == Some(Level::B) {
        result.notes.push(
            "У підписі немає позначки часу, тож невідомо, коли його створено і чи був тоді чинним сертифікат",
        );
        None
    } else {
        Some(confirm(format, bytes, original, claimed, store))
    };
    match offline {
        Some(Ok((validation, level))) => {
            result.verdict = Verdict::Trusted;
            result.confirmed = Some(level);
            for stamp in result.signers.iter_mut().flat_map(|s| &mut s.stamps) {
                let confirmed = match stamp.kind {
                    StampKind::Signature => true,
                    StampKind::Evidence => level == Level::Xl,
                    StampKind::Archive => validation.archive_times.contains(&(stamp.time.as_second() as u64)),
                };
                if confirmed {
                    stamp.state = StampState::Confirmed;
                }
            }
            if claimed.is_some_and(|c| c != level) {
                result.notes.push(
                    "Підписувача підтверджено, але дані для тривалого зберігання неповні або пошкоджені",
                );
            }
            return result;
        }
        Some(Err(ua_kep::Error::Revoked)) => {
            result.verdict = Verdict::Invalid;
            result.notes.push("Сертифікат підписувача було відкликано");
            return result;
        }
        _ => {}
    }
    let Some(transport) = transport else {
        result.needs_network = claimed.is_some();
        match claimed {
            Some(Level::B) => {}
            Some(Level::T | Level::C) => result.notes.push(
                "Позначка часу відповідає підпису. Щоб підтвердити її надавача й підписувача, потрібен інтернет",
            ),
            _ => result
                .notes
                .push("Даних про статус сертифікатів у підписі недостатньо, або вони не ведуть до ЦЗО"),
        }
        return result;
    };
    match confirm_now(format, bytes, original, store, transport) {
        Ok(now) => {
            result.verdict = Verdict::Trusted;
            result.notes.push("Надавач підтвердив, що сертифікат підписувача чинний зараз");
            // The authority was asked again, so its certificate is good as well.
            let authority = now.tsa_path.first();
            let mut stamps = result.signers.iter_mut().flat_map(|s| &mut s.stamps);
            let stamp = stamps.find(|s| s.kind == StampKind::Signature);
            let same = stamp.filter(|s| s.certificate.is_some() && s.certificate.as_ref() == authority);
            let valid = same.filter(|s| {
                let validity = &authority.expect("compared above").tbs_certificate.validity;
                let time = s.time.as_second() as u64;
                validity.not_before.to_unix_duration().as_secs() <= time && time <= now.timestamp_unix
            });
            match (claimed, valid) {
                (Some(Level::B), _) => result.confirmed = Some(Level::B),
                (_, Some(stamp)) => {
                    stamp.state = StampState::Confirmed;
                    // Broken evidence of higher levels stays broken.
                    result.confirmed = Some(Level::T);
                }
                _ => result.notes.push(
                    "Надавач уже має інший сертифікат для позначок часу, тож саму позначку не підтверджено",
                ),
            }
        }
        Err(ua_kep::Error::Revoked) => result.notes.push(
            "Зараз сертифікат відкликано. Чи був він чинним, коли документ підписували, з цього файлу не видно",
        ),
        Err(_) => {
            result.needs_network = true;
            result.notes.push("Підтвердити не вдалося: надавач не відповів, або строк дії сертифіката минув");
        }
    }
    result
}

/// Documents inside a signed container. Integrity is checked before anything is returned.
pub fn unpack(name: &str, bytes: &[u8]) -> ua_kep::Result<Vec<Inner>> {
    let stem = |suffixes: &[&str]| {
        let lower = name.to_lowercase();
        suffixes
            .iter()
            .find(|s| lower.ends_with(*s) && name.is_char_boundary(name.len() - s.len()))
            .map_or_else(|| name.to_owned(), |s| name[..name.len() - s.len()].to_owned())
    };
    Ok(match Format::detect(bytes) {
        Format::AsicE | Format::AsicS => Package::read_any(bytes)?
            .documents()
            .iter()
            .map(|d| Inner { name: d.name.clone(), data: d.data.clone() })
            .collect(),
        Format::AttachedCms => {
            let data = match PureRust::check_signatures(bytes, None) {
                Ok(set) => {
                    set.require_valid()?;
                    set.content
                }
                // The package is built only if the signature matches.
                Err(e) => single(Format::AttachedCms, bytes, None).ok_or(e)?.document().to_vec(),
            };
            vec![Inner { name: stem(&[".p7s", ".p7m", ".sig"]), data }]
        }
        Format::Xades => {
            vec![Inner { name: stem(&[".xml", ".xades"]), data: xades::verify(bytes)?.content }]
        }
        _ => vec![],
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::core::{
        signing::{self, Kind},
        testing,
    };

    #[test]
    fn detached_signature_needs_its_document() {
        let signed =
            signing::sign("a.txt", b"text", Kind::Detached, Level::B, &testing::seller(), None).unwrap();
        assert_eq!(check(&signed.data, None, None).verdict, Verdict::NeedsOriginal);
        let good = check(&signed.data, Some(b"text"), None);
        assert_eq!(good.verdict, Verdict::Intact);
        assert_eq!(good.signers[0].identity.name, "ТЕСТОВИЙ Продавець Прикладович");
        assert_eq!(check(&signed.data, Some(b"Text"), None).verdict, Verdict::Invalid);
    }

    #[test]
    fn plain_files_are_not_signatures() {
        assert!(detect(testing::PDF).is_none());
        assert!(detect(b"hello").is_none());
        // The start of an ordinary ZIP, as in .docx.
        assert!(detect(b"PK\x03\x04\x14\0\0\0\0\0rest of a document archive").is_none());
        assert!(detect(testing::BUYER_CER).is_none());
    }

    #[test]
    fn damaged_archive_is_reported_not_ignored() {
        let mut data =
            signing::sign("a.txt", b"text", Kind::Asic, Level::B, &testing::seller(), None).unwrap().data;
        assert_eq!(detect(&data), Some(Format::AsicE));
        let middle = data.len() / 2;
        data[middle] ^= 0xff;
        assert!(detect(&data).is_some());
        assert!(!matches!(check(&data, None, None).verdict, Verdict::Intact | Verdict::Trusted));
    }

    #[test]
    fn unpacks_documents() {
        for kind in [Kind::Asic, Kind::Attached] {
            let signed = signing::sign("акт.txt", b"text", kind, Level::B, &testing::seller(), None).unwrap();
            let inner = unpack(&signed.name, &signed.data).unwrap();
            assert_eq!(inner.len(), 1);
            assert_eq!(inner[0].data, b"text");
            assert_eq!(inner[0].name, if kind == Kind::Asic { "akt.txt" } else { "акт.txt" });
        }
    }

    /// The same document with all levels the synthetic provider made.
    type Case = (Format, Level, Vec<u8>, Option<&'static [u8]>);
    fn leveled() -> Vec<Case> {
        let mut found = vec![];
        for kind in [Kind::Pdf, Kind::Detached, Kind::Attached, Kind::Asic] {
            for level in
                kind.levels(testing::PDF).into_iter().filter(|l| kind != Kind::Pdf || *l <= Level::Lt)
            {
                let bytes = testing::leveled(&format!("{kind:?}-{level:?}").to_lowercase());
                found.push((kind.format(), level, bytes, (kind == Kind::Detached).then_some(testing::TEXT)));
            }
        }
        found
    }

    #[test]
    fn recognizes_and_confirms_every_level() {
        let store = testing::local_store();
        for (format, level, bytes, original) in leveled() {
            let what = format!("{format:?} {level:?}");
            let check = check(&bytes, original, Some(&store));
            assert_eq!(check.format, format, "{what}");
            let [signer] = &check.signers[..] else { panic!("{what}: {:?}", check.signers) };
            assert_eq!(signer.level, Some(level), "{what}");
            assert_eq!(signer.identity.name, "ТЕСТОВИЙ Підписувач", "{what}");
            let long = level >= Level::Lt;
            assert_eq!(check.confirmed, long.then_some(level), "{what}: {:?}", check.notes);
            assert_eq!(check.verdict, if long { Verdict::Trusted } else { Verdict::Intact }, "{what}");
            assert_eq!(check.needs_network, !long, "{what}");
            let kinds: Vec<_> = signer.stamps.iter().map(|s| s.kind).collect();
            let expected: &[_] = match level {
                Level::B => &[],
                Level::Xl => &[StampKind::Signature, StampKind::Evidence],
                Level::Lta => &[StampKind::Signature, StampKind::Archive],
                _ => &[StampKind::Signature],
            };
            assert_eq!(kinds, expected, "{what}");
            let state = if long { StampState::Confirmed } else { StampState::Intact };
            for stamp in &signer.stamps {
                assert_eq!(stamp.state, state, "{what}");
                assert_eq!(stamp.authority, "ТЕСТОВИЙ Надавач позначок часу", "{what}");
            }
        }
    }

    #[test]
    fn a_level_is_not_confirmed_without_its_own_anchors() {
        for (format, level, bytes, original) in leveled() {
            let check = check(&bytes, original, None);
            assert_eq!((check.verdict, check.confirmed), (Verdict::Intact, None), "{format:?} {level:?}");
        }
    }

    #[test]
    fn damage_never_leaves_the_level_confirmed() {
        let store = testing::local_store();
        for level in ["lt", "xl", "lta"] {
            let good = testing::leveled(&format!("detached-{level}"));
            let mut partly = 0;
            for at in (0..good.len()).step_by(23) {
                let mut bad = good.clone();
                bad[at] ^= 1;
                let check = check(&bad, Some(testing::TEXT), Some(&store));
                let claimed = check.signers.first().and_then(|s| s.level);
                let full = check.confirmed.is_some() && check.confirmed == claimed && check.notes.is_empty();
                // Unsigned leftovers may turn one valid level into another valid one, but
                // the level on the screen must always be the one that was checked.
                if full {
                    let honest = verify_again(&bad, claimed.unwrap(), &store);
                    assert!(honest, "{level}: byte {at} as {claimed:?}");
                }
                partly += usize::from(check.confirmed.is_some() && !full);
            }
            // A broken archive stamp does not hide that the signer is still confirmed.
            assert_eq!(partly > 0, level != "lt", "{level}");
        }
    }

    fn verify_again(cms: &[u8], level: Level, store: &TrustStore) -> bool {
        let package = level::package(testing::TEXT, cms.to_vec()).unwrap();
        match level {
            Level::Lta => store.validate_lta(cms, Some(testing::TEXT), &[]).is_ok(),
            Level::Xl => store.validate_xl(&package).is_ok(),
            _ => store.validate(&package, &[]).is_ok(),
        }
    }

    #[test]
    fn reads_the_document_of_an_attached_signature_with_evidence() {
        for level in ["b", "t", "lt", "xl", "lta"] {
            let inner = unpack("contract.txt.p7s", &testing::leveled(&format!("attached-{level}"))).unwrap();
            assert_eq!((inner[0].name.as_str(), inner[0].data.as_slice()), ("contract.txt", testing::TEXT));
        }
    }
}
