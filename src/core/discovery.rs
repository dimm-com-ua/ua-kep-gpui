//! Finding out which provider certified a key and getting the certificates of that key.
//!
//! A key file such as Key-6.dat says nothing about its provider. Every provider has a
//! directory that finds certificates by an identifier of the public key, so the providers
//! are asked until one knows the key. They learn that identifier, never the key itself or
//! its password. Answers are not trusted: only certificates that belong to the key and
//! were issued by a provider from the official directory are taken.
use super::{Error, Result, trust};
use std::time::Duration;
use ua_kep::{
    Certificate,
    asice::trust::{Authority, CaDirectory},
    keys::KeyStore,
};

/// Registry codes of the providers most people use. They are asked first, so that in most
/// cases the others are not asked at all.
const COMMON: [&str; 6] = [
    "43005393", // ДПС
    "43395033", // Дія
    "14360570", // ПриватБанк
    "21133352", // monobank
    "41231992", // Вчасно
    "36865753", // Україна
];
/// Providers asked at the same time.
const BATCH: usize = 6;

/// What a provider is asked and whom to ask first.
pub struct Query {
    pub requests: Vec<Vec<u8>>,
    /// Issuers of the certificates inside the key file, for example of an expired one.
    pub issuers: Vec<String>,
}

pub struct Found {
    pub provider: String,
    pub certificates: Vec<Certificate>,
}

pub struct Answer {
    pub found: Option<Found>,
    /// Providers that could not be asked, by name.
    pub silent: Vec<String>,
    /// Providers that offer no search by key.
    pub without_search: Vec<String>,
}

/// Name of a provider for the user.
pub fn provider_name(authority: &Authority) -> String {
    authority.issuer_cns.first().map_or(authority.address.as_str(), |n| n.trim()).to_owned()
}

/// Ask the providers. `matches` tells whether a certificate belongs to the key. Blocking.
pub fn find(directory: &CaDirectory, query: &Query, matches: impl Fn(&Certificate) -> bool) -> Answer {
    let agent = trust::agent(Duration::from_secs(10));
    find_with(directory, query, matches, &|url, request| post(&agent, url, request))
}

type Ask<'a> = &'a (dyn Fn(&str, &[u8]) -> Result<Vec<u8>> + Sync);

fn find_with(
    directory: &CaDirectory,
    query: &Query,
    matches: impl Fn(&Certificate) -> bool,
    ask: Ask,
) -> Answer {
    let mut silent = vec![];
    let without_search = directory.entries().iter().filter(|a| !can_search(a)).map(provider_name).collect();
    for batch in batches(directory, &query.issuers) {
        let answers: Vec<_> = std::thread::scope(|scope| {
            let threads: Vec<_> = batch
                .iter()
                .map(|authority| scope.spawn(move || ask_one(authority, &query.requests, ask)))
                .collect();
            threads.into_iter().map(|t| t.join().unwrap_or(Err(Error::NoCertificates))).collect()
        });
        let mut found = None;
        for (authority, answer) in batch.iter().zip(answers) {
            match answer {
                Ok(certificates) => {
                    let certificates: Vec<_> = certificates
                        .into_iter()
                        .filter(|c| directory.for_certificate(c).is_some() && matches(c))
                        .collect();
                    if found.is_none() && !certificates.is_empty() {
                        found = Some(Found { provider: provider_name(authority), certificates });
                    }
                }
                Err(_) => silent.push(provider_name(authority)),
            }
        }
        if found.is_some() {
            return Answer { found, silent, without_search };
        }
    }
    Answer { found: None, silent, without_search }
}

/// The official list gives no address for some providers.
fn can_search(authority: &Authority) -> bool {
    authority.cmp_address.as_deref().is_some_and(|a| !a.trim().is_empty())
}

/// The likely provider alone, then the common ones, then all the others.
fn batches<'a>(directory: &'a CaDirectory, issuers: &[String]) -> Vec<Vec<&'a Authority>> {
    let mut left: Vec<&Authority> = directory.entries().iter().filter(|a| can_search(a)).collect();
    let mut take = |wanted: &dyn Fn(&Authority) -> bool| {
        let (taken, rest): (Vec<_>, Vec<_>) = left.drain(..).partition(|a| wanted(a));
        left = rest;
        taken
    };
    let known = take(&|a| a.issuer_cns.iter().any(|cn| issuers.iter().any(|i| i.trim() == cn.trim())));
    let common = take(&|a| a.edrpou.as_deref().is_some_and(|code| COMMON.contains(&code)));
    let others = take(&|_| true);
    let mut batches: Vec<Vec<_>> = vec![known, common];
    batches.extend(others.chunks(BATCH).map(<[_]>::to_vec));
    batches.retain(|b| !b.is_empty());
    batches
}

fn ask_one(authority: &Authority, requests: &[Vec<u8>], ask: Ask) -> Result<Vec<Certificate>> {
    let url = endpoint(authority.cmp_address.as_deref().unwrap_or_default())
        .ok_or(Error::Unavailable("Невідома адреса надавача"))?;
    let mut certificates = vec![];
    for request in requests {
        let response = ask(&url, request)?;
        match KeyStore::cmp_certificates(&response) {
            Ok(found) => certificates.extend(found),
            // The provider answered that it does not know the key.
            Err(ua_kep::Error::MissingCertificate) => {}
            Err(e) => return Err(e.into()),
        }
    }
    Ok(certificates)
}

/// The directory lists a host or a host with a path.
fn endpoint(address: &str) -> Option<String> {
    let address = address.trim();
    let address = address.strip_prefix("https://").or(address.strip_prefix("http://")).unwrap_or(address);
    let (host, path) = address.split_once('/').unwrap_or((address, "services/cmp/"));
    let allowed = |s: &str, extra: &[u8]| s.bytes().all(|b| b.is_ascii_alphanumeric() || extra.contains(&b));
    let valid = host.contains('.')
        && allowed(host, b".-")
        && allowed(path, b"/_.-~")
        && !path.split('/').any(|part| part == "..");
    valid.then(|| format!("https://{host}/{path}"))
}

fn post(agent: &ureq::Agent, url: &str, request: &[u8]) -> Result<Vec<u8>> {
    let failed = |e: ureq::Error| Error::Download(e.to_string());
    let mut response =
        agent.post(url).header("Content-Type", "application/octet-stream").send(request).map_err(failed)?;
    if response.status() != 200 {
        return Err(Error::Download(response.status().to_string()));
    }
    response.body_mut().with_config().limit(512 * 1024).read_to_vec().map_err(failed)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::core::testing;
    use der::{Any, Encode, asn1::OctetString};
    use std::sync::Mutex;

    const DATA: der::asn1::ObjectIdentifier = der::asn1::ObjectIdentifier::new_unwrap("1.2.840.113549.1.7.1");

    /// What a provider sends: a status and, on success, a bundle of certificates.
    fn reply(bundle: Option<&[u8]>) -> Vec<u8> {
        let mut payload = vec![13, 0, 0, 0, if bundle.is_some() { 1 } else { 9 }, 0, 0, 0];
        payload.extend(bundle.unwrap_or_default());
        let content = Any::encode_from(&OctetString::new(payload).unwrap()).unwrap();
        cms::content_info::ContentInfo { content_type: DATA, content }.to_der().unwrap()
    }

    fn directory(seller_issuer: &str) -> CaDirectory {
        let mut entries: Vec<String> = (0..10)
            .map(|i| {
                format!(r#"{{"address":"p{i}.example","cmpAddress":"p{i}.example","issuerCNs":["P{i}"]}}"#)
            })
            .collect();
        entries.push(format!(
            r#"{{"address":"tax.example","cmpAddress":"tax.example/cmp","codeEDRPOU":"43005393","issuerCNs":["ДПС"]}},
               {{"address":"home.example","cmpAddress":"home.example","issuerCNs":["{seller_issuer}"]}},
               {{"address":"offline.example","issuerCNs":["Без пошуку"]}},
               {{"address":"empty.example","cmpAddress":"","issuerCNs":["Порожня адреса"]}}"#
        ));
        CaDirectory::from_json(format!("[{}]", entries.join(",")).as_bytes()).unwrap()
    }

    const ISSUER: &str = "ТЕСТОВИЙ Продавець Прикладович";

    fn query(issuers: &[&str]) -> Query {
        Query { requests: vec![vec![1]], issuers: issuers.iter().map(|s| s.to_string()).collect() }
    }

    #[test]
    fn finds_the_provider_and_only_the_certificates_of_the_key() {
        let ask = |url: &str, _: &[u8]| match url {
            // The bundle holds a certificate of somebody else too.
            "https://home.example/services/cmp/" => Ok(reply(Some(testing::BUNDLE))),
            "https://p1.example/services/cmp/" => Err(Error::Download("timeout".into())),
            _ => Ok(reply(None)),
        };
        let answer = find_with(&directory(ISSUER), &query(&[]), |c| *c == testing::leaf(), &ask);
        let found = answer.found.unwrap();
        assert_eq!(found.provider, ISSUER);
        assert_eq!(found.certificates, [testing::leaf()]);
        assert_eq!(answer.silent, ["P1"]);
        assert_eq!(answer.without_search, ["Без пошуку", "Порожня адреса"]);
    }

    #[test]
    fn the_provider_named_in_the_key_is_the_only_one_asked() {
        let asked = Mutex::new(vec![]);
        let ask = |url: &str, _: &[u8]| {
            asked.lock().unwrap().push(url.to_owned());
            Ok(reply(Some(testing::BUNDLE)))
        };
        let answer = find_with(&directory(ISSUER), &query(&[ISSUER]), |c| *c == testing::leaf(), &ask);
        assert!(answer.found.is_some());
        assert_eq!(*asked.lock().unwrap(), ["https://home.example/services/cmp/"]);
    }

    #[test]
    fn foreign_answers_are_not_taken() {
        let ask = |_: &str, _: &[u8]| Ok(reply(Some(testing::BUNDLE)));
        // Nobody in the directory issued this certificate.
        let answer = find_with(&directory("Інший"), &query(&[]), |_| true, &ask);
        assert!(answer.found.is_none() && answer.silent.is_empty());
        // The certificate belongs to another key.
        assert!(find_with(&directory(ISSUER), &query(&[]), |_| false, &ask).found.is_none());
        let broken = |_: &str, _: &[u8]| Ok(b"<html>".to_vec());
        assert_eq!(find_with(&directory(ISSUER), &query(&[]), |_| true, &broken).silent.len(), 12);
    }

    #[test]
    fn addresses() {
        assert_eq!(endpoint("ca.tax.gov.ua").unwrap(), "https://ca.tax.gov.ua/services/cmp/");
        assert_eq!(
            endpoint("cmp.e-life.com.ua/api/PKI/CMP").unwrap(),
            "https://cmp.e-life.com.ua/api/PKI/CMP"
        );
        assert_eq!(endpoint("http://ca.gp.gov.ua/cmp").unwrap(), "https://ca.gp.gov.ua/cmp");
        for bad in ["", "localhost", "a.b@c.d", "a.b:80", "a.b/../x", "a.b/x?y"] {
            assert!(endpoint(bad).is_none(), "{bad}");
        }
    }

    /// Asks real providers about their own published service certificates.
    #[test]
    #[ignore = "needs the network"]
    fn real_providers_answer() {
        use x509_cert::ext::pkix::SubjectKeyIdentifier;
        let dir = tempfile::tempdir().unwrap();
        let store = trust::download(dir.path()).unwrap();
        for (code, name) in [("43005393", "ДПС"), ("43395033", "Дія"), ("41231992", "Вчасно")] {
            let authority = store.directory().by_edrpou(code).unwrap();
            let found = store.local_certificates().iter().any(|certificate| {
                let subject = crate::core::certs::identity(certificate).name;
                let Ok(Some((_, id))) = certificate.tbs_certificate.get::<SubjectKeyIdentifier>() else {
                    return false;
                };
                let id = id.0.as_bytes();
                let ours = subject.starts_with("CMP-сервер") && subject.contains(name);
                if id.len() != 32 || !ours {
                    return false;
                }
                let mut body = [0u8; 120];
                (body[0], body[8], body[108], body[112]) = (13, 2, 1, 1);
                body[12..44].copy_from_slice(id);
                body[44..76].copy_from_slice(id);
                let content = Any::encode_from(&OctetString::new(body.to_vec()).unwrap()).unwrap();
                let request =
                    cms::content_info::ContentInfo { content_type: DATA, content }.to_der().unwrap();
                let agent = trust::agent(Duration::from_secs(15));
                let answer = ask_one(authority, &[request], &|url, body| post(&agent, url, body));
                answer.is_ok_and(|certificates| certificates.contains(certificate))
            });
            assert!(found, "{}", provider_name(authority));
        }
    }
}
