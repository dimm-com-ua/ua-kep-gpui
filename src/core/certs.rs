//! Reading certificate files and showing who a certificate belongs to.
use super::{Error, Result};
use cms::{cert::CertificateChoices, content_info::ContentInfo, signed_data::SignedData};
use der::Encode;
use jiff::Timestamp;
use ua_kep::{Certificate, Decode};
use x509_cert::name::Name;

/// Names from a certificate. They are claims of the issuer until trust is confirmed.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Identity {
    pub name: String,
    pub organization: Option<String>,
    pub title: Option<String>,
    /// Tax number or another personal code from the certificate.
    pub code: Option<String>,
    pub issuer: String,
    pub serial: String,
    pub valid_from: Option<Timestamp>,
    pub valid_to: Option<Timestamp>,
}

impl Identity {
    pub fn is_expired(&self) -> bool {
        self.valid_to.is_some_and(|t| t < Timestamp::now())
    }
}

pub fn to_der(certificate: &Certificate) -> Result<Vec<u8>> {
    Ok(certificate.to_der().map_err(ua_kep::Error::from)?)
}

fn attribute(name: &Name, oid: &str) -> Option<String> {
    let attributes = name.0.iter().flat_map(|rdn| rdn.0.iter());
    attributes.filter(|a| a.oid.to_string() == oid).find_map(|a| {
        use der::{Tag, Tagged};
        let bytes = a.value.value();
        let text = match a.value.tag() {
            Tag::BmpString => {
                let units = bytes.as_chunks().0.iter().map(|b| u16::from_be_bytes(*b));
                char::decode_utf16(units).map(|c| c.unwrap_or('\u{fffd}')).collect()
            }
            Tag::Utf8String | Tag::PrintableString | Tag::Ia5String | Tag::TeletexString => {
                String::from_utf8_lossy(bytes).into_owned()
            }
            _ => return None,
        };
        // Control and direction marks could disguise the name on screen.
        let hidden = |c: char| {
            c.is_control()
                || matches!(c, '\u{200b}'..='\u{200f}' | '\u{202a}'..='\u{202e}' | '\u{2060}'..='\u{2069}')
        };
        let text: String = text.chars().filter(|c| !hidden(*c)).collect();
        Some(text.trim().to_owned()).filter(|t| !t.is_empty())
    })
}

pub fn identity(certificate: &Certificate) -> Identity {
    let tbs = &certificate.tbs_certificate;
    let time = |t: x509_cert::time::Time| {
        Timestamp::from_second(t.to_unix_duration().as_secs().try_into().ok()?).ok()
    };
    let title = |name: &Name| attribute(name, "2.5.4.3").or(attribute(name, "2.5.4.10"));
    Identity {
        name: title(&tbs.subject).unwrap_or_else(|| "Без імені".into()),
        organization: attribute(&tbs.subject, "2.5.4.10"),
        title: attribute(&tbs.subject, "2.5.4.12"),
        code: attribute(&tbs.subject, "2.5.4.5"),
        issuer: title(&tbs.issuer).unwrap_or_else(|| "Невідомий надавач".into()),
        serial: tbs.serial_number.as_bytes().iter().map(|b| format!("{b:02X}")).collect(),
        valid_from: time(tbs.validity.not_before),
        valid_to: time(tbs.validity.not_after),
    }
}

pub fn identity_of_der(der: &[u8]) -> Option<Identity> {
    Certificate::from_der(der).ok().map(|c| identity(&c))
}

/// Read `.cer`, `.crt`, `.pem` or `.p7b`, whatever the file is called.
pub fn read_file(bytes: &[u8]) -> Result<Vec<Certificate>> {
    let found = if bytes.starts_with(b"-----BEGIN CERTIFICATE") {
        Certificate::load_pem_chain(bytes).ok()
    } else if let Ok(certificate) = Certificate::from_der(bytes) {
        Some(vec![certificate])
    } else {
        bundle(bytes)
    };
    found.filter(|c| !c.is_empty()).ok_or(Error::NoCertificates)
}

fn bundle(bytes: &[u8]) -> Option<Vec<Certificate>> {
    let info = if bytes.starts_with(b"-----BEGIN ") {
        // ContentInfo has two accepted labels, the generic reader checks neither.
        let (_, der) = der::Document::from_pem(std::str::from_utf8(bytes).ok()?).ok()?;
        ContentInfo::from_der(der.as_bytes()).ok()?
    } else {
        ContentInfo::from_der(bytes).ok()?
    };
    let signed: SignedData = info.content.decode_as().ok()?;
    let certificates = signed.certificates?.0.into_vec().into_iter();
    Some(
        certificates
            .filter_map(|c| match c {
                CertificateChoices::Certificate(c) => Some(c),
                _ => None,
            })
            .collect(),
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::core::testing;

    #[test]
    fn reads_names() {
        let id = identity(&testing::leaf());
        assert_eq!(id.name, "ТЕСТОВИЙ Продавець Прикладович");
        assert_eq!(id.organization.as_deref(), Some("ТОВ Приклад (тест)"));
        assert_eq!(id.title.as_deref(), Some("Директор"));
        assert_eq!(id.code.as_deref(), Some("TINUA-0000000001"));
        assert!(!id.is_expired());
    }

    #[test]
    fn reads_every_file_kind() {
        assert_eq!(read_file(testing::BUYER_CER).unwrap().len(), 1);
        assert_eq!(read_file(testing::BUYER_PEM).unwrap().len(), 1);
        assert_eq!(read_file(testing::BUNDLE).unwrap().len(), 2);
        assert!(matches!(read_file(b"not a certificate"), Err(Error::NoCertificates)));
        assert!(read_file(testing::P12).is_err());
    }
}
