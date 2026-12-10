use base64::{engine::general_purpose, Engine as _};
use flate2::write::{DeflateEncoder, GzEncoder};
use flate2::Compression;
use serde::Serialize;
use std::io::Write;

pub fn base64_encode(data: &[u8]) -> String {
    general_purpose::STANDARD.encode(data)
}

pub fn base64_decode(data: &str) -> Vec<u8> {
    general_purpose::STANDARD.decode(data).unwrap()
}

pub fn hex_encode(data: &[u8]) -> String {
    hex::encode(data)
}

pub fn hex_decode(data: &str) -> Vec<u8> {
    hex::decode(data).unwrap()
}

pub fn cbor_encode<T: Serialize>(payload: &T) -> Vec<u8> {
    let mut serializer = serde_cbor_2::Serializer::new(Vec::new());
    serializer.self_describe().unwrap();
    payload.serialize(&mut serializer).unwrap();
    serializer.into_inner()
}

pub fn leb_encode_timestamp(timestamp: u128) -> Vec<u8> {
    let mut encoded_time = vec![];
    leb128::write::unsigned(&mut encoded_time, timestamp as u64).unwrap();
    encoded_time
}

pub fn gzip_encode(data: &[u8]) -> Vec<u8> {
    let mut encoder = GzEncoder::new(Vec::new(), Compression::default());
    encoder.write_all(data).unwrap();

    encoder.finish().unwrap()
}

pub fn deflate_encode(data: &[u8]) -> Vec<u8> {
    let mut encoder = DeflateEncoder::new(Vec::new(), Compression::default());
    encoder.write_all(data).unwrap();

    encoder.finish().unwrap()
}

#[cfg(test)]
mod tests {
    use super::*;
    use ic_certification::{empty, fork, labeled, leaf, pruned};

    // The tests of the other crates encode certificates, trees and expression paths with
    // `cbor_encode`. These tests pin the bytes that it writes, which are the ones that
    // serde_cbor 0.11 writes, so that a change of CBOR encoder can't change them.

    #[test]
    fn cbor_encode_writes_expr_paths() {
        assert_eq!(
            hex_encode(&cbor_encode(&vec!["http_expr", "assets", "img.jpg", "<$>"])),
            concat!(
                "d9d9f7", // self-described CBOR
                "84",
                "69687474705f65787072", // "http_expr"
                "66617373657473",       // "assets"
                "67696d672e6a7067",     // "img.jpg"
                "633c243e",             // "<$>"
            )
        );
    }

    #[test]
    fn cbor_encode_writes_hash_trees() {
        let tree = fork(
            fork(labeled("a", empty()), labeled("b", leaf(b"c"))),
            pruned([0x11; 32]),
        );

        assert_eq!(
            hex_encode(&cbor_encode(&tree)),
            [
                "d9d9f7", // self-described CBOR
                "8301",
                "8301",
                "830241618100",     // labeled "a": empty
                "8302416282034163", // labeled "b": leaf "c"
                &format!("82045820{}", "11".repeat(32)),
            ]
            .concat()
        );
    }
}
