use crate::{HttpResponse, CERTIFICATE_HEADER_NAME};
use base64::{engine::general_purpose::STANDARD as BASE64, Engine};
use ic_certification::HashTree;
use serde::Serialize;

/// Adds the [`IC-Certificate` header](https://internetcomputer.org/docs/references/http-gateway-protocol-spec/#the-certificate-header)
/// to a given [`HttpResponse`]. This header is used by the HTTP Gateway to verify the authenticity of query call responses made to the
/// `http_request` method of the target canister.
///
/// # Arguments
///
/// * `data_certificate` - A certificate used by the HTTP Gateway to verify a response.
///   Retrieved using `ic_cdk::api::data_certificate`. This value is not validated by this function
///   and is expected to be a valid certificate. The function will not fail if the certificate is invalid,
///   but verification of the certificate by the HTTP Gateway will fail.
/// * `response` - The [`HttpResponse`] to add the certificate header to.
///   Created using [`HttpResponse::builder()`](crate::HttpResponse::builder).
/// * `witness` - A pruned merkle tree revealing the relevant certification for the current response.
///   Created using [`HttpCertificationTree::witness()`](crate::HttpCertificationTree::witness).
///   The witness is not validated to be correct for the given response, and the function will not fail
///   if the witness is invalid. The HTTP Gateway will fail to verify the response if the witness is invalid.
/// * `expr_path` - An expression path for the current response informing the HTTP Gateway where the
///   relevant certification is present in the merkle tree. Created using
///   [`HttpCertificationPath::to_expr_path()`](crate::HttpCertificationPath::to_expr_path). The expression path
///   is not validated to be correct for the given response, and the function will not fail if the expression path is invalid.
///
/// # Examples
///
/// ```
/// use ic_http_certification::{HttpCertification, HttpRequest, HttpResponse, DefaultCelBuilder, DefaultResponseCertification, HttpCertificationTree, HttpCertificationTreeEntry, HttpCertificationPath, CERTIFICATE_EXPRESSION_HEADER_NAME, CERTIFICATE_HEADER_NAME, utils::add_v2_certificate_header};
///
/// let cel_expr = DefaultCelBuilder::full_certification().build();
///
/// let request = HttpRequest::get("/index.html?foo=a&bar=b&baz=c").build();
///
/// let mut response = HttpResponse::builder()
///     .with_headers(vec![(CERTIFICATE_EXPRESSION_HEADER_NAME.to_string(), cel_expr.to_string())])
///     .build();
///
/// let request_url = "/example.json";
/// let path = HttpCertificationPath::exact(request_url);
/// let expr_path = path.to_expr_path();
///
/// let certification = HttpCertification::full(&cel_expr, &request, &response, None).unwrap();
/// let entry = HttpCertificationTreeEntry::new(&path, &certification);
///
/// let mut http_certification_tree = HttpCertificationTree::default();
/// http_certification_tree.insert(&entry);
///
/// // this should normally be retrieved using `ic_cdk::api::data_certificate()`.
/// let data_certificate = vec![1, 2, 3];
///
/// let witness = http_certification_tree.witness(&entry, request_url).unwrap();
/// add_v2_certificate_header(
///     &data_certificate,
///     &mut response,
///     &witness,
///     &expr_path
/// );
///
/// assert_eq!(
///     response.headers(),
///     vec![
///         (CERTIFICATE_EXPRESSION_HEADER_NAME.to_string(), cel_expr.to_string()),
///         (
///             CERTIFICATE_HEADER_NAME.to_string(),
///             "certificate=:AQID:, tree=:2dn3gwJJaHR0cF9leHBygwJMZXhhbXBsZS5qc29ugwJDPCQ+gwJYIFJ2k+R/YYbgGPADidRdRwDurH06HXACVHlTIVrv1q4WgwJYIGvHTtoVXrGXb4aD1BvH+OW26d0CtLUdA43LP+42N6xpgwJYIM7zUx3VibIaHEUF14Kx813l3Xlilg43Y5uGaABAA/i9ggNA:, expr_path=:2dn3g2lodHRwX2V4cHJsZXhhbXBsZS5qc29uYzwkPg==:, version=2".to_string(),
///         ),
///     ]
/// );
/// ```
pub fn add_v2_certificate_header(
    data_certificate: &[u8],
    response: &mut HttpResponse,
    witness: &HashTree,
    expr_path: &[String],
) {
    let witness = cbor_encode(witness);
    let expr_path = cbor_encode(&expr_path);

    response.add_header((
        CERTIFICATE_HEADER_NAME.to_string(),
        format!(
            "certificate=:{}:, tree=:{}:, expr_path=:{}:, version=2",
            BASE64.encode(data_certificate),
            BASE64.encode(witness),
            BASE64.encode(expr_path)
        ),
    ));
}

fn cbor_encode(value: &impl Serialize) -> Vec<u8> {
    let mut serializer = serde_cbor_2::Serializer::new(Vec::new());
    serializer
        .self_describe()
        .expect("Failed to self describe CBOR");
    value
        .serialize(&mut serializer)
        .expect("Failed to serialize value");
    serializer.into_inner()
}

/// Serializes a value as self-describing CBOR and returns its base64 (standard alphabet) encoding.
///
/// This is useful for encoding `expr_path` and witness trees in the IC-Certificate header format.
pub fn cbor_encode_to_base64(value: &impl Serialize) -> String {
    BASE64.encode(cbor_encode(value))
}

/// Builds the value portion of the `IC-Certificate` response header.
///
/// Returns the full header value string in the format:
/// `certificate=:…:, tree=:…:, expr_path=:…:, version=2`
///
/// Unlike [`add_v2_certificate_header`], this function returns the header value as a [`String`]
/// rather than mutating an [`HttpResponse`]. The `expr_path_b64` argument is expected to already
/// be a base64-encoded self-describing CBOR value (e.g. produced by [`cbor_encode_to_base64`]).
pub fn build_v2_certificate_header_value(
    data_certificate: &[u8],
    witness: &HashTree,
    expr_path_b64: &str,
) -> String {
    let witness = cbor_encode(witness);
    format!(
        "certificate=:{}:, tree=:{}:, expr_path=:{}:, version=2",
        BASE64.encode(data_certificate),
        BASE64.encode(witness),
        expr_path_b64,
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::HttpCertificationPath;
    use ic_certification::{empty, fork, labeled, leaf, pruned};
    use serde::ser::{SerializeMap, SerializeSeq, Serializer};
    use std::collections::BTreeMap;

    // The `IC-Certificate` header carries the witness and the expression path as CBOR. These
    // tests pin the bytes that `cbor_encode` writes, which are the ones that serde_cbor 0.11
    // writes, so that a change of CBOR encoder can't change them. `cbor_encode_to_base64` takes
    // any `Serialize`, so they cover the whole serde data model.

    /// Asserts that `value` is written as the self-described CBOR tag (55799, `d9d9f7`) followed
    /// by the CBOR in `hex`, by `cbor_encode` and, in base64, by `cbor_encode_to_base64`
    #[track_caller]
    fn assert_encoded_as(value: &impl Serialize, hex: &str) {
        let expected = format!("d9d9f7{hex}");
        assert_eq!(hex::encode(cbor_encode(value)), expected);
        assert_eq!(
            cbor_encode_to_base64(value),
            BASE64.encode(hex::decode(&expected).unwrap())
        );
    }

    /// A witness with every kind of node, and the CBOR it's written as
    fn witness_with_every_kind_of_node() -> (HashTree, String) {
        let witness = fork(
            fork(
                labeled("a", empty()),
                labeled(vec![0x00, 0xff], leaf(b"hello")),
            ),
            fork(pruned([0x11; 32]), leaf(b"")),
        );
        let hex = [
            "8301",                                  // fork
            "8301",                                  //   fork
            "830241618100",                          //     labeled "a": empty
            "83024200ff82034568656c6c6f",            //     labeled 00ff: leaf "hello"
            "8301",                                  //   fork
            &format!("82045820{}", "11".repeat(32)), //     pruned 1111…
            "820340",                                //     leaf ""
        ]
        .concat();

        (witness, hex)
    }

    #[test]
    fn cbor_encode_writes_hash_trees() {
        let (witness, hex) = witness_with_every_kind_of_node();
        assert_encoded_as(&witness, &hex);

        // Byte strings with lengths on either side of 24, 256 and 65536, where the length starts
        // to take 1, 2 and 4 extra bytes
        for (len, header) in [
            (0, "40"),
            (23, "57"),
            (24, "5818"),
            (255, "58ff"),
            (256, "590100"),
            (65535, "59ffff"),
            (65536, "5a00010000"),
        ] {
            let hex = format!("8203{header}{}", "42".repeat(len));
            assert_encoded_as(&leaf(vec![0x42; len]), &hex);
        }
    }

    #[test]
    fn cbor_encode_writes_expr_paths() {
        // ["http_expr", "example.json", "<$>"]
        assert_encoded_as(
            &HttpCertificationPath::exact("/example.json").to_expr_path(),
            "8369687474705f657870726c6578616d706c652e6a736f6e633c243e",
        );
        // ["http_expr", "<*>"]
        assert_encoded_as(
            &HttpCertificationPath::wildcard("").to_expr_path(),
            "8269687474705f65787072633c2a3e",
        );
        // ["http_expr", "ünï", "😀", "", "<$>"]: lengths count UTF-8 bytes
        assert_encoded_as(
            &HttpCertificationPath::exact("/ünï/😀/").to_expr_path(),
            "8569687474705f6578707265c3bc6ec3af64f09f988060633c243e",
        );

        // Text strings with lengths on either side of 24, 256 and 65536, where the length starts
        // to take 1, 2 and 4 extra bytes
        for (len, header) in [
            (0, "60"),
            (23, "77"),
            (24, "7818"),
            (255, "78ff"),
            (256, "790100"),
            (65535, "79ffff"),
            (65536, "7a00010000"),
        ] {
            let hex = format!("81{header}{}", "61".repeat(len));
            assert_encoded_as(&vec!["a".repeat(len)], &hex);
        }

        // Arrays with lengths on either side of 24, 256 and 65536, where the length starts
        // to take 1, 2 and 4 extra bytes
        for (len, header) in [
            (0, "80"),
            (23, "97"),
            (24, "9818"),
            (255, "98ff"),
            (256, "990100"),
            (65535, "99ffff"),
            (65536, "9a00010000"),
        ] {
            let hex = format!("{header}{}", "60".repeat(len));
            assert_encoded_as(&vec![String::new(); len], &hex);
        }
    }

    #[test]
    fn cbor_encode_writes_integers() {
        for (value, hex) in [
            (0u64, "00"),
            (23, "17"),
            (24, "1818"),
            (255, "18ff"),
            (256, "190100"),
            (65535, "19ffff"),
            (65536, "1a00010000"),
            (u32::MAX.into(), "1affffffff"),
            (u64::from(u32::MAX) + 1, "1b0000000100000000"),
            (u64::MAX, "1bffffffffffffffff"),
        ] {
            assert_encoded_as(&value, hex);
        }

        for (value, hex) in [
            (-1i64, "20"),
            (-24, "37"),
            (-25, "3818"),
            (-256, "38ff"),
            (-257, "390100"),
            (-65536, "39ffff"),
            (-65537, "3a00010000"),
            (-(1 << 32), "3affffffff"),
            (-(1 << 32) - 1, "3b0000000100000000"),
            (i64::MIN, "3b7fffffffffffffff"),
        ] {
            assert_encoded_as(&value, hex);
        }

        // Narrower and wider types are written as the same values would be
        assert_encoded_as(&u8::MAX, "18ff");
        assert_encoded_as(&i8::MIN, "387f");
        assert_encoded_as(&u16::MAX, "19ffff");
        assert_encoded_as(&i16::MIN, "397fff");
        assert_encoded_as(&u32::MAX, "1affffffff");
        assert_encoded_as(&i32::MIN, "3a7fffffff");
        assert_encoded_as(&u128::from(u64::MAX), "1bffffffffffffffff");
        assert_encoded_as(&(-1 - i128::from(u64::MAX)), "3bffffffffffffffff");
    }

    #[test]
    #[should_panic(expected = "Failed to serialize value")]
    fn cbor_encode_panics_on_integers_that_cbor_cant_hold() {
        cbor_encode(&(u128::from(u64::MAX) + 1));
    }

    #[test]
    fn cbor_encode_writes_floats() {
        // Each float is written in the shortest of half, single and double precision that holds
        // it exactly, and NaNs and infinities in half precision. Half precision is the only part
        // of the encoder that depends on another crate (`half`).
        for (value, hex) in [
            (0.0f32, "f90000"),
            (-0.0, "f98000"),
            (1.0, "f93c00"),
            (1.5, "f93e00"),
            (-2.0, "f9c000"),
            (1.0 + 2f32.powi(-10), "f93c01"), // the next half after 1
            (1.0 + 2f32.powi(-11), "fa3f801000"), // halfway between 1 and that
            (65504.0, "f97bff"),              // the largest half
            (65520.0, "fa477ff000"),          // rounds to infinity as a half
            (2f32.powi(-14), "f90400"),       // the smallest normal half
            (2f32.powi(-24), "f90001"),       // the smallest subnormal half
            (2f32.powi(-25), "fa33000000"),   // rounds to 0 as a half
            (0.1, "fa3dcccccd"),
            (f32::MAX, "fa7f7fffff"),
            (f32::MIN_POSITIVE, "fa00800000"),
            (f32::from_bits(1), "fa00000001"), // the smallest subnormal single
            (f32::INFINITY, "f97c00"),
            (f32::NEG_INFINITY, "f9fc00"),
            (f32::NAN, "f97e00"),
            (-f32::NAN, "f97e00"),
            (f32::from_bits(0x7f80_0001), "f97e00"), // a signaling NaN
        ] {
            assert_encoded_as(&value, hex);
        }

        for (value, hex) in [
            (1.5f64, "f93e00"),
            (100000.0, "fa47c35000"),
            (0.1, "fb3fb999999999999a"),
            (f64::MAX, "fb7fefffffffffffff"),
            (f64::MIN_POSITIVE, "fb0010000000000000"),
            (f64::from_bits(1), "fb0000000000000001"),
            (f64::INFINITY, "f97c00"),
            (f64::NEG_INFINITY, "f9fc00"),
            (f64::NAN, "f97e00"),
        ] {
            assert_encoded_as(&value, hex);
        }
    }

    /// Serializes as `[1, {"a": 2}]`, without telling the serializer the lengths up front
    struct OfUnknownLength;

    impl Serialize for OfUnknownLength {
        fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
            struct Map;

            impl Serialize for Map {
                fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
                    let mut map = serializer.serialize_map(None)?;
                    map.serialize_entry("a", &2u8)?;
                    map.end()
                }
            }

            let mut seq = serializer.serialize_seq(None)?;
            seq.serialize_element(&1u8)?;
            seq.serialize_element(&Map)?;
            seq.end()
        }
    }

    #[test]
    fn cbor_encode_writes_the_rest_of_the_serde_data_model() {
        #[derive(Serialize)]
        struct Unit;

        #[derive(Serialize)]
        struct Newtype(u8);

        #[derive(Serialize)]
        struct Tuple(u8, bool);

        #[derive(Serialize)]
        struct Struct {
            a: u8,
            bc: Option<bool>,
        }

        #[derive(Serialize)]
        enum Enum {
            Unit,
            Newtype(u8),
            Tuple(u8, bool),
            Struct { a: u8 },
        }

        assert_encoded_as(&false, "f4");
        assert_encoded_as(&true, "f5");
        assert_encoded_as(&(), "f6");
        assert_encoded_as(&None::<u8>, "f6");
        assert_encoded_as(&Some(1u8), "01");
        assert_encoded_as(&'a', "6161");
        assert_encoded_as(&'ü', "62c3bc");
        assert_encoded_as(&'😀', "64f09f9880");
        assert_encoded_as(&(1u8, "a"), "82016161");
        assert_encoded_as(&BTreeMap::from([("a", 1u8), ("b", 2)]), "a2616101616202");
        assert_encoded_as(&OfUnknownLength, "9f01bf616102ffff");
        assert_encoded_as(&Unit, "f6");
        assert_encoded_as(&Newtype(1), "01");
        assert_encoded_as(&Tuple(1, true), "8201f5");
        assert_encoded_as(&Struct { a: 1, bc: None }, "a2616101626263f6");
        // Variants are written by name, those with data as a map from the name to the data
        assert_encoded_as(&Enum::Unit, "64556e6974");
        assert_encoded_as(&Enum::Newtype(1), "a1674e65777479706501");
        assert_encoded_as(&Enum::Tuple(1, true), "a1655475706c658201f5");
        assert_encoded_as(&Enum::Struct { a: 1 }, "a166537472756374a1616101");
    }

    #[test]
    fn certificate_header_values_are_pinned() {
        let (witness, _) = witness_with_every_kind_of_node();
        let expr_path = HttpCertificationPath::exact("/example.json").to_expr_path();
        let expected = concat!(
            "certificate=:AQID:, ",
            "tree=:2dn3gwGDAYMCQWGBAIMCQgD/ggNFaGVsbG+DAYIEWCAREREREREREREREREREREREREREREREREREREREREREYIDQA==:, ",
            "expr_path=:2dn3g2lodHRwX2V4cHJsZXhhbXBsZS5qc29uYzwkPg==:, ",
            "version=2",
        );

        assert_eq!(
            build_v2_certificate_header_value(
                &[1, 2, 3],
                &witness,
                &cbor_encode_to_base64(&expr_path)
            ),
            expected
        );

        let mut response = HttpResponse::builder().build();
        add_v2_certificate_header(&[1, 2, 3], &mut response, &witness, &expr_path);
        assert_eq!(
            response.headers(),
            vec![(CERTIFICATE_HEADER_NAME.to_string(), expected.to_string())]
        );
    }
}
