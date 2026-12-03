//! Load the public PQ fixtures shared by tests and the offline generator.
pub fn fixture(name: &str, suffix: &str) -> Vec<u8> {
    std::fs::read(
        std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("tests/fixtures/pqc")
            .join(format!("{name}-{suffix}")),
    )
    .unwrap()
}
