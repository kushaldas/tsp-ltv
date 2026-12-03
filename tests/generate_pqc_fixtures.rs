#![cfg(feature = "post-quantum")]
//! Offline generator; routine tests only read the committed DER artifacts.
//! Run with: cargo test --release --features post-quantum --test generate_pqc_fixtures -- --ignored --nocapture
use der::{asn1::BitString, Decode, Encode};
use kryptering::{MlDsaVariant as M, SignatureAlgorithm as S, Signer, SlhDsaVariant as H};
use tsp_ltv::der_utils::{encode_integer_u64, encode_sequence_from_parts, encode_tlv};
use x509_cert::Certificate;

#[path = "support/pqc.rs"]
mod support;
use support::fixture;
#[path = "support/pqc_signing.rs"]
mod signing_support;
use signing_support::{cert, signer};

fn save(name: &str, role: &str, der: &[u8]) {
    let directory =
        std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/pqc/generated");
    std::fs::create_dir_all(&directory).unwrap();
    std::fs::write(directory.join(format!("{name}-{role}.der")), der).unwrap();
}

fn generate(name: &str, algorithm: S) {
    let signer = signer(name, algorithm);
    let mut seed = Certificate::from_der(&fixture(name, "cert.der")).unwrap();
    seed.tbs_certificate.subject = "CN=PQC Root".parse().unwrap();
    let root = cert(name, "CN=PQC Root", &seed, true, &signer);
    let intermediate = cert(name, "CN=PQC Intermediate", &root, true, &signer);
    let leaf = cert(name, "CN=PQC Leaf", &intermediate, false, &signer);
    let non_ca = cert(name, "CN=PQC Intermediate", &root, false, &signer);
    for (role, certificate) in [
        ("root", &root),
        ("intermediate", &intermediate),
        ("leaf", &leaf),
        ("non-ca", &non_ca),
    ] {
        save(name, role, &certificate.to_der().unwrap());
    }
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
    let signature = BitString::from_bytes(&signer.sign(&tbs).unwrap()).unwrap();
    save(
        name,
        "crl",
        &encode_sequence_from_parts(&[&tbs, &alg, &signature.to_der().unwrap()]),
    );
    if name == "ml-dsa-44" {
        generate_mixed_chain(&intermediate);
    }
    eprintln!("generated {name}");
}

fn generate_mixed_chain(intermediate: &Certificate) {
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
    let signer = kryptering::SoftwareSigner::new(
        S::Ecdsa(kryptering::EcCurve::P256, kryptering::HashAlgorithm::Sha256),
        key,
    )
    .unwrap();
    let mut mixed = intermediate.clone();
    mixed.tbs_certificate.issuer = classical.tbs_certificate.subject.clone();
    mixed.tbs_certificate.signature = classical.signature_algorithm.clone();
    mixed.signature_algorithm = classical.signature_algorithm.clone();
    // Convert the signer's P1363 output to the ASN.1 DER certificate encoding.
    let signature = signer
        .sign(&mixed.tbs_certificate.to_der().unwrap())
        .unwrap();
    let r = der::asn1::Uint::new(&signature[..32]).unwrap();
    let s = der::asn1::Uint::new(&signature[32..]).unwrap();
    mixed.signature = BitString::from_bytes(&encode_sequence_from_parts(&[
        &r.to_der().unwrap(),
        &s.to_der().unwrap(),
    ]))
    .unwrap();
    save("mixed", "root", &classical.to_der().unwrap());
    save("mixed", "intermediate", &mixed.to_der().unwrap());
}

#[test]
#[ignore = "offline fixture generation; writes tests/fixtures/pqc/generated"]
fn regenerate_pqc_fixtures() {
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
    let threads: Vec<_> = variants
        .into_iter()
        .map(|(name, algorithm)| {
            // ML-DSA-87 seed expansion and signing need more than the default stack.
            std::thread::Builder::new()
                .name(name.into())
                .stack_size(8 * 1024 * 1024)
                .spawn(move || generate(name, algorithm))
                .unwrap()
        })
        .collect();
    for thread in threads {
        thread.join().unwrap();
    }
}
