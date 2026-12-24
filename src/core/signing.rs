//! Creating signatures. Every result is verified before it is returned.
use super::{
    Error, Result, files,
    level::{self, Level},
    library::Role,
};
use ua_kep::{
    Format, Provider, PureRust,
    asice::{
        Package,
        trust::{Transport, TrustStore},
    },
    pades,
};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Kind {
    /// Signature inside the PDF, the file stays readable everywhere.
    Pdf,
    /// Separate `.p7s` next to the document.
    Detached,
    /// `.p7s` with the document inside.
    Attached,
    /// ASiC-E archive with the document and its signature.
    Asic,
}

impl Kind {
    pub fn title(self) -> &'static str {
        match self {
            Kind::Pdf => "Підпис усередині PDF",
            Kind::Detached => "Окремий файл підпису .p7s",
            Kind::Attached => "Файл .p7s із документом усередині",
            Kind::Asic => "Архів ASiC-E",
        }
    }
    /// Formats offered for a document, the most convenient first.
    pub fn available(bytes: &[u8]) -> Vec<Kind> {
        let mut kinds = vec![Kind::Detached, Kind::Asic, Kind::Attached];
        if bytes.starts_with(b"%PDF-") {
            kinds.insert(0, Kind::Pdf);
        }
        kinds
    }
    /// Format of the result.
    pub fn format(self) -> Format {
        match self {
            Kind::Pdf => Format::Pades,
            Kind::Detached => Format::DetachedCms,
            Kind::Attached => Format::AttachedCms,
            Kind::Asic => Format::AsicE,
        }
    }
    /// Levels that really can be made for this document.
    pub fn levels(self, bytes: &[u8]) -> Vec<Level> {
        match self {
            // Another signature in a PDF can only be a basic one.
            Kind::Pdf if Format::detect(bytes) == Format::Pades => vec![Level::B],
            Kind::Pdf => vec![Level::B, Level::T, Level::Lt],
            _ => Level::OFFERED.to_vec(),
        }
    }
}

pub struct Signed {
    pub name: String,
    pub data: Vec<u8>,
    pub role: Role,
}

/// Trust anchors and the way to the providers, needed for every level above the basic one.
pub type Online<'a> = (&'a TrustStore, &'a dyn Transport);

/// Sign a document. If the level cannot be reached the signature is not made at all:
/// a silent step down to a weaker one would mislead. Blocking.
pub fn sign(
    name: &str,
    data: &[u8],
    kind: Kind,
    level: Level,
    signer: &PureRust,
    online: Option<Online>,
) -> Result<Signed> {
    if data.len() as u64 > files::MAX_FILE {
        return Err(Error::TooLarge);
    }
    if !kind.levels(data).contains(&level) {
        return Err(Error::Unavailable("Для цього документа такий рівень підпису недоступний"));
    }
    let need = || online.ok_or(Error::Unavailable("Для цього рівня потрібні сертифікати ЦЗО та інтернет"));
    let (name, data, role) = match kind {
        Kind::Pdf => {
            let target = match level {
                Level::T => Some(pades::Level::T),
                Level::Lt => Some(pades::Level::Lt),
                _ => None,
            };
            let signed = match target {
                Some(target) => {
                    let (store, transport) = need()?;
                    let signed = pades::sign_with_level(data, signer, target, store, transport)?;
                    if pades::level(&signed)? != target {
                        return Err(Error::SelfCheck);
                    }
                    signed
                }
                None => pades::sign_additional(data, signer)?,
            };
            pades::verify_all(&signed)?;
            (pdf_name(name), signed, Role::Signed)
        }
        Kind::Detached => {
            let signature = detached(data, level, signer, need)?;
            ua_kep::asice::verify_detached(data, &signature)?;
            (format!("{name}.p7s"), signature, Role::Signature)
        }
        Kind::Attached if level == Level::B => {
            let signed = signer.sign_attached(data)?;
            if PureRust::verify_embedded(&signed, None)?.content != data {
                return Err(Error::SelfCheck);
            }
            (format!("{name}.p7s"), signed, Role::Signed)
        }
        Kind::Attached => {
            let signature = detached(data, level, signer, need)?;
            let signed = level::attach(&signature, data)?;
            if level::detach(&signed).is_none_or(|(d, s)| d != data || s != signature) {
                return Err(Error::SelfCheck);
            }
            if level >= Level::Lt {
                need()?.0.validate_attached(&signed, &[])?;
            }
            (format!("{name}.p7s"), signed, Role::Signed)
        }
        Kind::Asic => {
            let inner = files::ascii_name(name);
            let mut package = Package::sign(&inner, mime(&inner), data.to_vec(), signer)?;
            if level != Level::B {
                let (store, transport) = need()?;
                package = level::raise(package, level, signer, store, transport)?;
            }
            let bytes = package.to_bytes()?;
            if Package::read(&bytes)?.document() != data {
                return Err(Error::SelfCheck);
            }
            (format!("{name}.asice"), bytes, Role::Signed)
        }
    };
    Ok(Signed { name, data, role })
}

fn detached<'a>(
    data: &[u8],
    level: Level,
    signer: &PureRust,
    need: impl Fn() -> Result<Online<'a>>,
) -> Result<Vec<u8>> {
    let signature = signer.sign_detached(data)?;
    if level == Level::B {
        return Ok(signature);
    }
    let (store, transport) = need()?;
    let package = level::package(data, signature)?;
    Ok(level::raise(package, level, signer, store, transport)?.signature().to_vec())
}

/// Whether [`co_sign`] can add one more signature to this file.
pub fn can_co_sign(format: Format) -> bool {
    matches!(format, Format::Pades | Format::DetachedCms | Format::AttachedCms)
}

/// Add a signature to a file that is already signed. Earlier signatures stay valid.
pub fn co_sign(signed: &[u8], original: Option<&[u8]>, signer: &PureRust) -> Result<Vec<u8>> {
    match Format::detect(signed) {
        Format::Pades => {
            let before = pades::verify_all(signed)?.len();
            let result = pades::sign_additional(signed, signer)?;
            if pades::verify_all(&result)?.len() != before + 1 {
                return Err(Error::SelfCheck);
            }
            Ok(result)
        }
        format @ (Format::DetachedCms | Format::AttachedCms) => {
            let original = original.filter(|_| format == Format::DetachedCms);
            let before = match PureRust::check_signatures(signed, original) {
                Ok(set) => set,
                Err(ua_kep::Error::Unsupported | ua_kep::Error::Der(_)) => {
                    return Err(Error::Unavailable(
                        "До підпису з позначкою часу не можна додати ще один. Створіть окремий файл підпису",
                    ));
                }
                Err(e) => return Err(e.into()),
            };
            if before.signatures.iter().any(|s| s.certificate == *signer.certificate()) {
                return Err(Error::Unavailable("Цей ключ уже підписав документ"));
            }
            Ok(signer.co_sign(signed, original)?)
        }
        _ => Err(Error::Unavailable("До цього формату не можна додати ще один підпис")),
    }
}

fn pdf_name(name: &str) -> String {
    let stem = name
        .len()
        .checked_sub(4)
        .filter(|at| name.is_char_boundary(*at) && name[*at..].eq_ignore_ascii_case(".pdf"))
        .map_or(name, |at| &name[..at]);
    format!("{stem} (підписано).pdf")
}

pub fn mime(name: &str) -> &'static str {
    match name.rsplit('.').next().unwrap_or_default().to_ascii_lowercase().as_str() {
        "pdf" => "application/pdf",
        "xml" => "text/xml",
        "json" => "application/json",
        "txt" | "csv" => "text/plain",
        "jpg" | "jpeg" => "image/jpeg",
        "png" => "image/png",
        "docx" => "application/vnd.openxmlformats-officedocument.wordprocessingml.document",
        "xlsx" => "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",
        _ => "application/octet-stream",
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::core::{
        testing,
        verify::{self, Verdict},
    };

    #[test]
    fn two_parties_sign_in_every_format_that_allows_it() {
        for kind in [Kind::Pdf, Kind::Detached, Kind::Attached] {
            let first = sign("Договір.pdf", testing::PDF, kind, Level::B, &testing::seller(), None).unwrap();
            let original = (kind == Kind::Detached).then_some(testing::PDF);
            let both = co_sign(&first.data, original, &testing::buyer()).unwrap();
            let check = verify::check(&both, original, None);
            assert_eq!(check.verdict, Verdict::Intact, "{kind:?}");
            assert_eq!(check.signers.len(), 2, "{kind:?}");
            assert!(check.signers.iter().all(|s| s.valid));
        }
    }

    #[test]
    fn file_names() {
        let name =
            |kind| sign("Договір.PDF", testing::PDF, kind, Level::B, &testing::seller(), None).unwrap().name;
        assert_eq!(name(Kind::Pdf), "Договір (підписано).pdf");
        assert_eq!(name(Kind::Detached), "Договір.PDF.p7s");
        assert_eq!(name(Kind::Asic), "Договір.PDF.asice");
    }

    #[test]
    fn same_key_does_not_sign_twice() {
        let first = sign("a", b"text", Kind::Detached, Level::B, &testing::seller(), None).unwrap();
        assert!(matches!(
            co_sign(&first.data, Some(b"text"), &testing::seller()),
            Err(Error::Unavailable(_))
        ));
    }

    #[test]
    fn a_changed_document_cannot_be_co_signed() {
        let first = sign("a", b"text", Kind::Detached, Level::B, &testing::seller(), None).unwrap();
        assert!(co_sign(&first.data, Some(b"other"), &testing::buyer()).is_err());
        let mut pdf =
            sign("a.pdf", testing::PDF, Kind::Pdf, Level::B, &testing::seller(), None).unwrap().data;
        pdf[100] ^= 1;
        assert!(co_sign(&pdf, None, &testing::buyer()).is_err());
        assert_ne!(verify::check(&pdf, None, None).verdict, Verdict::Intact);
    }

    /// A provider of trust services made of OpenSSL commands.
    struct Local(std::path::PathBuf);

    const CONFIG: &str = r#"
[req]
distinguished_name=dn
prompt=no
[dn]
CN=x
[root]
basicConstraints=critical,CA:TRUE
keyUsage=critical,keyCertSign,cRLSign,digitalSignature
subjectKeyIdentifier=hash
[signer]
keyUsage=critical,digitalSignature,nonRepudiation
authorityInfoAccess=OCSP;URI:http://ocsp.test/
subjectInfoAccess=1.3.6.1.5.5.7.48.3;URI:http://tsp.test/
[tsa]
keyUsage=critical,digitalSignature
extendedKeyUsage=critical,timeStamping
authorityInfoAccess=OCSP;URI:http://ocsp.test/
[ca]
database=index.txt
[tsp]
default_tsa=tsa_config
[tsa_config]
serial=tsa.srl
signer_digest=sha256
default_policy=1.2.3.4
digests=sha256
accuracy=secs:1
ess_cert_id_alg=sha256
"#;

    impl Local {
        fn new(dir: &std::path::Path) -> Self {
            let this = Self(dir.into());
            std::fs::write(dir.join("c.cnf"), CONFIG).unwrap();
            std::fs::write(dir.join("tsa.srl"), "01\n").unwrap();
            let key = "-newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -config c.cnf -utf8 -sha256";
            this.run(
                &format!("req -x509 {key} -extensions root -days 7300 -keyout root.key -out root.pem"),
                "/O=ТЕСТ/CN=ТЕСТОВИЙ Корінь",
            );
            for (name, serial, subject) in [
                ("signer", 2, "/O=ТОВ Приклад/CN=ТЕСТОВИЙ Підписувач/SN=ТЕСТОВИЙ/GN=Підписувач"),
                ("tsa", 3, "/O=ТЕСТ/CN=ТЕСТОВИЙ Надавач позначок часу"),
            ] {
                this.run(&format!("req -new {key} -keyout {name}.key -out {name}.csr"), subject);
                this.run(&format!("x509 -req -in {name}.csr -CA root.pem -CAkey root.key -set_serial {serial} -sha256 -days 7000 -extfile c.cnf -extensions {name} -out {name}.pem"), "");
            }
            this.run("x509 -in root.pem -outform DER -out root.cer", "");
            this.run("x509 -in signer.pem -outform DER -out signer.cer", "");
            this.run("pkcs8 -topk8 -nocrypt -in signer.key -outform DER -out signer.pk8", "");
            let line = |n: u32| format!("V\t400101000000Z\t\t0{n}\tunknown\t/CN={n}\n");
            std::fs::write(dir.join("index.txt"), line(2) + &line(3)).unwrap();
            std::fs::write(dir.join("index.txt.attr"), "unique_subject = no\n").unwrap();
            this
        }
        fn run(&self, arguments: &str, subject: &str) {
            let mut command = std::process::Command::new("openssl");
            command.current_dir(&self.0).args(arguments.split_whitespace());
            if !subject.is_empty() {
                command.args(["-subj", subject]);
            }
            let output = command.output().unwrap();
            assert!(output.status.success(), "{arguments}: {}", String::from_utf8_lossy(&output.stderr));
        }
        fn read(&self, name: &str) -> Vec<u8> {
            std::fs::read(self.0.join(name)).unwrap()
        }
    }

    impl Transport for Local {
        fn fetch(&self, _: ua_kep::asice::trust::Service, uri: &str, body: &[u8]) -> ua_kep::Result<Vec<u8>> {
            std::fs::write(self.0.join("request"), body).unwrap();
            match uri {
                "http://tsp.test/" => {
                    // Archive stamps must be later than the ones before them.
                    std::thread::sleep(std::time::Duration::from_millis(1100));
                    self.run("ts -reply -config c.cnf -section tsa_config -queryfile request -signer tsa.pem -inkey tsa.key -out response", "")
                }
                "http://ocsp.test/" => self.run("ocsp -index index.txt -CA root.pem -rsigner root.pem -rkey root.key -reqin request -respout response -ndays 7000", ""),
                _ => return Err(ua_kep::Error::Trust("unexpected address")),
            }
            Ok(self.read("response"))
        }
    }

    /// Signs with every level. With `UPDATE_LEVELS=1` the results become the files that
    /// other tests read, so run it alone then.
    #[test]
    #[ignore = "needs OpenSSL 3"]
    fn every_level_with_a_local_provider() {
        let work = tempfile::tempdir().unwrap();
        let local = Local::new(work.path());
        let certificate = ua_kep::Decode::from_der(&local.read("signer.cer")).unwrap();
        let signer = PureRust::signer(certificate, &local.read("signer.pk8")).unwrap();
        let root = ua_kep::Decode::from_der(&local.read("root.cer")).unwrap();
        let store = TrustStore::new(vec![root]).unwrap();
        let kept = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/data/levels");
        let update = std::env::var_os("UPDATE_LEVELS").is_some();
        let out = if update { kept } else { work.path().join("levels") };
        std::fs::create_dir_all(&out).unwrap();
        std::fs::write(out.join("root.cer"), local.read("root.cer")).unwrap();
        for kind in [Kind::Pdf, Kind::Detached, Kind::Attached, Kind::Asic] {
            let data = if kind == Kind::Pdf { testing::PDF } else { testing::TEXT };
            for level in kind.levels(data) {
                let signed = sign("a", data, kind, level, &signer, Some((&store, &local)))
                    .unwrap_or_else(|e| panic!("{kind:?} {level:?}: {e:?}"));
                std::fs::write(out.join(format!("{kind:?}-{level:?}").to_lowercase()), &signed.data).unwrap();
                // Without anchors no level is reached, and no weaker signature appears instead.
                assert_eq!(sign("a", data, kind, level, &signer, None).is_ok(), level == Level::B);
                if level <= Level::T {
                    let original = (kind == Kind::Detached).then_some(data);
                    let check = verify::check_with(&signed.data, original, Some(&store), Some(&local));
                    assert_eq!(check.verdict, Verdict::Trusted, "{kind:?}: {:?}", check.notes);
                    assert_eq!(check.confirmed, Some(level));
                }
            }
        }
    }

    #[test]
    #[ignore = "needs OpenSSL 3"]
    fn a_revoked_certificate_is_not_confirmed_later() {
        let work = tempfile::tempdir().unwrap();
        let local = Local::new(work.path());
        let certificate = ua_kep::Decode::from_der(&local.read("signer.cer")).unwrap();
        let signer = PureRust::signer(certificate, &local.read("signer.pk8")).unwrap();
        let store =
            TrustStore::new(vec![ua_kep::Decode::from_der(&local.read("root.cer")).unwrap()]).unwrap();
        let online: Online = (&store, &local);
        let signed = sign("a", b"text", Kind::Detached, Level::T, &signer, Some(online)).unwrap();
        let index = String::from_utf8(local.read("index.txt")).unwrap();
        let revoked = index.replacen("V\t400101000000Z\t\t", "R\t400101000000Z\t250101000000Z\t", 1);
        std::fs::write(work.path().join("index.txt"), revoked).unwrap();
        let check = verify::check_with(&signed.data, Some(b"text"), Some(&store), Some(&local));
        assert_eq!((check.verdict, check.confirmed), (Verdict::Intact, None));
        assert!(check.notes[0].contains("відкликано"), "{:?}", check.notes);
        assert!(sign("a", b"text", Kind::Detached, Level::Lt, &signer, Some(online)).is_err());
    }

    #[test]
    fn a_signed_pdf_offers_only_the_basic_level() {
        let signed = sign("a.pdf", testing::PDF, Kind::Pdf, Level::B, &testing::seller(), None).unwrap();
        assert_eq!(Kind::Pdf.levels(&signed.data), [Level::B]);
        assert_eq!(Kind::Pdf.levels(testing::PDF).len(), 3);
        assert!(sign("a", b"text", Kind::Detached, Level::C, &testing::seller(), None).is_err());
    }
}
