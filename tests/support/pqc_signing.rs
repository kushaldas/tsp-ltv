//! Signing helpers for offline generation and cheap ML-DSA-44 regressions.
use super::support::fixture;
use base64::Engine;
use der::{
    asn1::{BitString, OctetString},
    Decode, Encode,
};
use kryptering::{PqAlgorithm as P, SignatureAlgorithm as S, Signer};
use x509_cert::{ext::Extension, Certificate};

pub fn signer(name: &str, alg: S) -> kryptering::SoftwareSigner {
    let pem = String::from_utf8(fixture(name, "key.pem")).unwrap();
    let der = base64::engine::general_purpose::STANDARD
        .decode(
            pem.lines()
                .filter(|l| !l.starts_with("---"))
                .collect::<String>(),
        )
        .unwrap();
    // The pinned OpenSSL fixtures encode seed/raw key and expanded key in a
    // SEQUENCE inside PKCS#8. Extract the first OCTET STRING for Kryptering.
    use tsp_ltv::der_utils::parse_tlv_with_rest as tlv;
    let (_, body, _) = tlv(&der).unwrap();
    let (_, _, rest) = tlv(body).unwrap(); // version
    let (_, _, rest) = tlv(rest).unwrap(); // AlgorithmIdentifier
    let (_, private, _) = tlv(rest).unwrap();
    let raw = if private.first() == Some(&0x30) {
        let (_, sequence, _) = tlv(private).unwrap();
        let (_, raw, _) = tlv(sequence).unwrap();
        raw
    } else {
        &der
    };
    let pq = match alg {
        S::MlDsa(v) => P::MlDsa(v),
        S::SlhDsa(v) => P::SlhDsa(v),
        _ => unreachable!(),
    };
    let key =
        kryptering::SoftwareKey::from_post_quantum_der(pq, Some(raw), &fixture(name, "pubkey.der"))
            .unwrap();
    kryptering::SoftwareSigner::new(alg, key).unwrap()
}
pub fn cert(
    name: &str,
    subject: &str,
    issuer: &Certificate,
    ca: bool,
    signer: &dyn Signer,
) -> Certificate {
    let mut cert = Certificate::from_der(&fixture(name, "cert.der")).unwrap();
    cert.tbs_certificate.subject = subject.parse().unwrap();
    cert.tbs_certificate.issuer = issuer.tbs_certificate.subject.clone();
    cert.tbs_certificate.signature = issuer
        .tbs_certificate
        .subject_public_key_info
        .algorithm
        .clone();
    cert.signature_algorithm = cert.tbs_certificate.signature.clone();
    cert.tbs_certificate.validity = x509_cert::time::Validity {
        not_before: der::asn1::GeneralizedTime::from_date_time(
            der::DateTime::new(2026, 1, 1, 0, 0, 0).unwrap(),
        )
        .into(),
        not_after: der::asn1::GeneralizedTime::from_date_time(
            der::DateTime::new(2036, 1, 1, 0, 0, 0).unwrap(),
        )
        .into(),
    };
    cert.tbs_certificate.extensions = Some(vec![
        Extension {
            extn_id: "2.5.29.19".parse().unwrap(),
            critical: true,
            extn_value: OctetString::new(if ca {
                vec![0x30, 3, 1, 1, 0xff]
            } else {
                vec![0x30, 0]
            })
            .unwrap(),
        },
        Extension {
            extn_id: "2.5.29.15".parse().unwrap(),
            critical: true,
            extn_value: OctetString::new(if ca {
                vec![3, 2, 1, 0x86]
            } else {
                vec![3, 2, 7, 0x80]
            })
            .unwrap(),
        },
    ]);
    cert.signature = BitString::from_bytes(
        &signer
            .sign(&cert.tbs_certificate.to_der().unwrap())
            .unwrap(),
    )
    .unwrap();
    cert
}
