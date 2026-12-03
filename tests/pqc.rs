#![cfg(feature = "post-quantum")]
//! Exercise certificate and CRL verification through the shared verifier.
use base64::Engine;
use der::{
    asn1::{BitString, OctetString},
    Decode, Encode,
};
use kryptering::{
    MlDsaVariant as M, PqAlgorithm as P, SignatureAlgorithm as S, Signer, SlhDsaVariant as H,
};
use tsp_ltv::{
    crypto::verify::{verify_certificate_signature, verify_signature_by_algid},
    trust::TrustStore,
};
use x509_cert::{ext::Extension, Certificate};

fn fixture(name: &str, suffix: &str) -> Vec<u8> {
    std::fs::read(
        std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("tests/fixtures/pqc")
            .join(format!("{name}-{suffix}")),
    )
    .unwrap()
}
fn signer(name: &str, alg: S) -> kryptering::SoftwareSigner {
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
fn cert(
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

#[test]
fn nine_pure_certificate_chains_and_crls() {
    let variants = [
        ("ml-dsa-44", S::MlDsa(M::MlDsa44)),
        ("ml-dsa-65", S::MlDsa(M::MlDsa65)),
        ("ml-dsa-87", S::MlDsa(M::MlDsa87)),
        ("slh-dsa-sha2-128s", S::SlhDsa(H::Sha2_128s)),
        ("slh-dsa-sha2-128f", S::SlhDsa(H::Sha2_128f)),
        ("slh-dsa-sha2-192s", S::SlhDsa(H::Sha2_192s)),
        ("slh-dsa-sha2-192f", S::SlhDsa(H::Sha2_192f)),
        ("slh-dsa-sha2-256s", S::SlhDsa(H::Sha2_256s)),
        ("slh-dsa-sha2-256f", S::SlhDsa(H::Sha2_256f)),
    ];
    let now = der::DateTime::new(2026, 12, 3, 12, 0, 0).unwrap();
    for (name, alg) in variants {
        let signer = signer(name, alg);
        let mut seed = Certificate::from_der(&fixture(name, "cert.der")).unwrap();
        seed.tbs_certificate.subject = "CN=PQC Root".parse().unwrap();
        let root = cert(name, "CN=PQC Root", &seed, true, &signer);
        let intermediate = cert(name, "CN=PQC Intermediate", &root, true, &signer);
        let leaf = cert(name, "CN=PQC Leaf", &intermediate, false, &signer);
        verify_certificate_signature(&root, &root).unwrap();
        let mut store = TrustStore::new();
        store.add_certificate(root.clone()).unwrap();
        store
            .verify_chain(&[leaf.clone(), intermediate.clone()], Some(now))
            .unwrap();
        assert!(TrustStore::new()
            .verify_chain(&[leaf.clone(), intermediate.clone()], Some(now))
            .is_err());
        assert!(store
            .verify_chain(
                &[leaf.clone(), intermediate.clone()],
                Some(der::DateTime::new(2040, 1, 1, 0, 0, 0).unwrap())
            )
            .is_err());
        let mut invalid = leaf.clone();
        invalid.tbs_certificate.subject = "CN=Tampered".parse().unwrap();
        assert!(verify_certificate_signature(&invalid, &intermediate).is_err());
        let mut params = leaf.signature_algorithm.clone();
        params.parameters = Some(der::Any::from_der(&[5, 0]).unwrap());
        let spki = intermediate
            .tbs_certificate
            .subject_public_key_info
            .to_der()
            .unwrap();
        assert!(verify_signature_by_algid(
            &leaf.tbs_certificate.to_der().unwrap(),
            leaf.signature.raw_bytes(),
            &spki,
            &params
        )
        .is_err());
        let mut wrong_spki = intermediate.clone();
        wrong_spki
            .tbs_certificate
            .subject_public_key_info
            .algorithm
            .parameters = params.parameters.clone();
        assert!(verify_certificate_signature(&leaf, &wrong_spki).is_err());
        wrong_spki
            .tbs_certificate
            .subject_public_key_info
            .algorithm
            .parameters = None;
        wrong_spki
            .tbs_certificate
            .subject_public_key_info
            .algorithm
            .oid = "2.16.840.1.101.3.4.3.99".parse().unwrap();
        assert!(verify_certificate_signature(&leaf, &wrong_spki).is_err());
        // A non-CA intermediate remains unacceptable even with a valid PQ signature.
        let non_ca = cert(name, "CN=PQC Intermediate", &root, false, &signer);
        assert!(store
            .verify_chain(&[leaf.clone(), non_ca], Some(now))
            .is_err());
        #[cfg(feature = "ltv")]
        {
            use tsp_ltv::{
                der_utils::{encode_integer_u64, encode_sequence_from_parts, encode_tlv},
                ltv::crl::{check_revocation, parse_crl, verify_crl_signature},
            };
            let alg = root.signature_algorithm.to_der().unwrap();
            let issuer = intermediate.tbs_certificate.subject.to_der().unwrap();
            let entry = encode_sequence_from_parts(&[
                &encode_tlv(2, leaf.tbs_certificate.serial_number.as_bytes()),
                &encode_tlv(0x17, b"261201000000Z"),
            ]);
            let revoked = encode_sequence_from_parts(&[&entry]);
            let tbs = encode_sequence_from_parts(&[
                &encode_integer_u64(1),
                &alg,
                &issuer,
                &encode_tlv(0x17, b"261201000000Z"),
                &encode_tlv(0x17, b"270101000000Z"),
                &revoked,
            ]);
            let signature = signer.sign(&tbs).unwrap();
            let mut bits = vec![0];
            bits.extend_from_slice(&signature);
            let der = encode_sequence_from_parts(&[&tbs, &alg, &encode_tlv(3, &bits)]);
            let mut crl = parse_crl(&der).unwrap();
            verify_crl_signature(&crl, &intermediate).unwrap();
            let status = check_revocation(
                &der,
                &leaf,
                &intermediate,
                Some("2026-12-03T00:00:00Z".parse().unwrap()),
            )
            .unwrap();
            assert!(matches!(
                status,
                tsp_ltv::ltv::status::ValidationStatus::Revoked { .. }
            ));
            crl.signature_bytes[0] ^= 1;
            assert!(verify_crl_signature(&crl, &intermediate).is_err());
        }
        if name == "ml-dsa-44" {
            // Mixed chain: a classical P-256 root issues a PQ intermediate,
            // which in turn issues a PQ leaf. Trust remains anchored in the root.
            let pair = rcgen::KeyPair::generate().unwrap();
            let mut params = rcgen::CertificateParams::new(vec![]).unwrap();
            params.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
            params.key_usages = vec![
                rcgen::KeyUsagePurpose::KeyCertSign,
                rcgen::KeyUsagePurpose::CrlSign,
            ];
            let classical = params.self_signed(&pair).unwrap();
            let classical = Certificate::from_der(classical.der()).unwrap();
            let key = kryptering::SoftwareKey::from_pkcs8_der(
                kryptering::KeyAlgorithm::Ec(kryptering::EcCurve::P256),
                &pair.serialize_der(),
            )
            .unwrap();
            let classical_signer = kryptering::SoftwareSigner::new(
                S::Ecdsa(kryptering::EcCurve::P256, kryptering::HashAlgorithm::Sha256),
                key,
            )
            .unwrap();
            let mut mixed = intermediate.clone();
            mixed.tbs_certificate.issuer = classical.tbs_certificate.subject.clone();
            mixed.tbs_certificate.signature = classical.signature_algorithm.clone();
            mixed.signature_algorithm = classical.signature_algorithm.clone();
            // Certificate ECDSA signatures use ASN.1 DER, not the XML P1363 encoding.
            let signature = classical_signer
                .sign(&mixed.tbs_certificate.to_der().unwrap())
                .unwrap();
            let r = der::asn1::Uint::new(&signature[..32]).unwrap();
            let t = der::asn1::Uint::new(&signature[32..]).unwrap();
            let encoded = tsp_ltv::der_utils::encode_sequence_from_parts(&[
                &r.to_der().unwrap(),
                &t.to_der().unwrap(),
            ]);
            mixed.signature = BitString::from_bytes(&encoded).unwrap();
            let mut mixed_store = TrustStore::new();
            mixed_store.add_certificate(classical).unwrap();
            mixed_store
                .verify_chain(&[leaf.clone(), mixed], Some(now))
                .unwrap();
        }
        eprintln!("{name}: certificate chain and CRL verified");
    }
}
