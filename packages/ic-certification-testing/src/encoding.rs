use crate::error::{CertificationTestError, CertificationTestResult};
use serde::Serialize;

pub(crate) fn serialize_to_cbor<T: Serialize>(payload: &T) -> Vec<u8> {
    let mut serializer = serde_cbor_2::Serializer::new(Vec::new());
    serializer.self_describe().unwrap();
    payload.serialize(&mut serializer).unwrap();
    serializer.into_inner()
}

pub(crate) fn leb_encode_timestamp(timestamp: u128) -> CertificationTestResult<Vec<u8>> {
    let mut encoded_time = vec![];

    leb128::write::unsigned(&mut encoded_time, timestamp as u64)
        .map_err(|_| CertificationTestError::TimestampLebEncodingFailed)?;

    Ok(encoded_time)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::CertificateBuilder;
    use ic_types::CanisterId;

    // These tests pin the bytes that `serialize_to_cbor` writes, which are the ones that
    // serde_cbor 0.11 writes, so that a change of CBOR encoder can't change them.

    fn to_hex(bytes: &[u8]) -> String {
        bytes.iter().map(|b| format!("{b:02x}")).collect()
    }

    #[test]
    fn serialize_to_cbor_writes_canister_ranges() {
        let canister_ranges = vec![
            (CanisterId::from_u64(0), CanisterId::from_u64(10)),
            (
                CanisterId::from_u64(u64::MAX - 1),
                CanisterId::from_u64(u64::MAX),
            ),
        ];

        assert_eq!(
            to_hex(&serialize_to_cbor(&canister_ranges)),
            concat!(
                "d9d9f7", // self-described CBOR
                "82",
                "82",
                "4a00000000000000000101",
                "4a000000000000000a0101",
                "82",
                "4afffffffffffffffe0101",
                "4affffffffffffffff0101",
            )
        );
    }

    #[test]
    fn serialize_to_cbor_writes_certificates() {
        // Without a delegation, and with a fixed signature, nothing in the certificate is random
        let certificate = CertificateBuilder::new("rwlgt-iiaaa-aaaaa-aaaaa-cai", &[1, 2, 3])
            .unwrap()
            .with_time(1651142233000005031)
            .with_invalid_signature()
            .build()
            .unwrap();

        assert_eq!(
            to_hex(&certificate.cbor_encoded_certificate),
            concat!(
                "d9d9f7", // self-described CBOR
                "a2",
                "6474726565", // "tree"
                "8301",
                "83024863616e6973746572", // "canister"
                "83024a00000000000000000101",
                "83024e6365727469666965645f64617461", // "certified_data"
                "820343010203",
                "83024474696d65", // "time"
                "820349a79bf1fccda382f516",
                "697369676e6174757265", // "signature"
                "5830",
                "696e76616c696420736967202d2d2d2d2d70616464696e6720746f20676574",
                "20746f2034382062797465732d2d2d2d2d",
            )
        );
    }
}
