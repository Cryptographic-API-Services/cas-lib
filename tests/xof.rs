//! Extendable-output functions (`cas_lib::xof`): known-answer tests from NIST
//! (CAVP SHAKE files, ACVP cSHAKE and Ascon-XOF/CXOF), RFC 9861 (TurboSHAKE,
//! KT128, KT256) and the Ascon reference implementation, plus the API
//! contract. See `tests/data/xof/README.md` for where each file comes from.

use cas_lib::error::CasError;
use cas_lib::xof::cas_xof::*;
use serde_json::Value;
use std::fs;

const DATA: &str = "tests/data/xof";

fn decode_hex(hex: &str) -> Vec<u8> {
    assert_eq!(hex.len() % 2, 0, "hex input must have an even length");
    hex.as_bytes()
        .chunks(2)
        .map(|chunk| u8::from_str_radix(std::str::from_utf8(chunk).unwrap(), 16).unwrap())
        .collect()
}

fn load_json(name: &str) -> Value {
    serde_json::from_str(&fs::read_to_string(format!("{DATA}/{name}")).unwrap()).unwrap()
}

fn tests(file: &Value) -> &Vec<Value> {
    file["tests"].as_array().unwrap()
}

fn hex(obj: &Value, key: &str) -> Vec<u8> {
    decode_hex(obj[key].as_str().unwrap_or_else(|| panic!("missing `{key}`")))
}

/// Bits to the number of bytes to request, and the number of whole bytes of
/// the expected output to compare (an XOF output is a prefix of any longer
/// one, so a whole-byte prefix of a bit-length output is exact).
fn bit_len(obj: &Value, key: &str) -> (usize, usize) {
    let bits = obj[key].as_u64().unwrap() as usize;
    (bits.div_ceil(8), bits / 8)
}

// ---------------------------------------------------------------------------
// SHAKE: NIST CAVP ShortMsg, LongMsg and VariableOut
// ---------------------------------------------------------------------------

/// `(message, output)` pairs from a CAVP SHAKE `.rsp` file. The output length
/// is the length of `Output`, which is whole bytes in every case.
fn shake_cases(file: &str) -> Vec<(Vec<u8>, Vec<u8>)> {
    let contents = fs::read_to_string(format!("{DATA}/{file}")).unwrap();
    let (mut len_bits, mut msg) = (None, None);
    let mut cases = Vec::new();
    for line in contents.lines().map(str::trim) {
        if let Some(value) = line.strip_prefix("Len = ") {
            len_bits = Some(value.parse::<usize>().unwrap());
        } else if let Some(value) = line.strip_prefix("Msg = ") {
            msg = Some(value.to_string());
        } else if let Some(value) = line.strip_prefix("Output = ") {
            let msg = msg.take().unwrap();
            // ShortMsg / LongMsg give `Len`; VariableOut's messages are all 128 bits.
            let message = match len_bits.take() {
                Some(0) => Vec::new(),
                Some(bits) => {
                    assert_eq!(bits % 8, 0);
                    decode_hex(&msg)
                }
                None => decode_hex(&msg),
            };
            cases.push((message, decode_hex(value)));
        }
    }
    assert!(!cases.is_empty(), "{file}: no vectors");
    cases
}

fn assert_shake<X: CASXof>(file: &str) {
    for (message, output) in shake_cases(file) {
        assert_eq!(X::hash(message, output.len()).unwrap(), output, "{file}");
    }
}

#[test]
fn shake128_cavp() {
    assert_shake::<CASShake128>("SHAKE128ShortMsg.rsp");
    assert_shake::<CASShake128>("SHAKE128LongMsg.rsp");
    assert_shake::<CASShake128>("SHAKE128VariableOut.rsp");
}

#[test]
fn shake256_cavp() {
    assert_shake::<CASShake256>("SHAKE256ShortMsg.rsp");
    assert_shake::<CASShake256>("SHAKE256LongMsg.rsp");
    assert_shake::<CASShake256>("SHAKE256VariableOut.rsp");
}

// ---------------------------------------------------------------------------
// cSHAKE: NIST ACVP
// ---------------------------------------------------------------------------

fn assert_cshake<X: CASCustomizableXof>(
    file: &str,
    with_function_name: fn(Vec<u8>, Vec<u8>, Vec<u8>, usize) -> cas_lib::error::CasResult<Vec<u8>>,
) {
    let file_json = load_json(file);
    let cases = tests(&file_json);
    assert!(cases.len() >= 13, "{file}");
    let mut with_name = 0;
    for case in cases {
        let tc = &case["tcId"];
        let message = if case["len"] == 0 { Vec::new() } else { hex(case, "msg") };
        // `hexCustomization: false`: the function name and customization are text.
        assert_eq!(case["hexCustomization"], false);
        let function_name = case["functionName"].as_str().unwrap().as_bytes().to_vec();
        let customization = case["customization"].as_str().unwrap().as_bytes().to_vec();
        let (request, compare) = bit_len(case, "outLen");
        let expected = hex(case, "md");

        let output = with_function_name(message.clone(), function_name.clone(), customization.clone(), request).unwrap();
        assert_eq!(output[..compare], expected[..compare], "{file} tcId {tc}");
        if function_name.is_empty() {
            let output = X::hash_customized(message, customization, request).unwrap();
            assert_eq!(output[..compare], expected[..compare], "{file} tcId {tc} (hash_customized)");
        } else {
            with_name += 1;
        }
    }
    assert!(with_name > 0, "{file}: no function-name cases");
}

#[test]
fn cshake128_acvp() {
    assert_cshake::<CASCShake128>("cshake128-acvp.json", CASCShake128::hash_with_function_name);
}

#[test]
fn cshake256_acvp() {
    assert_cshake::<CASCShake256>("cshake256-acvp.json", CASCShake256::hash_with_function_name);
}

/// NIST SP 800-185: cSHAKE with an empty function name and customization
/// string is SHAKE.
#[test]
fn cshake_without_customization_is_shake() {
    let data = b"cSHAKE is SHAKE without N and S".to_vec();
    assert_eq!(CASCShake128::hash(data.clone(), 64).unwrap(), CASShake128::hash(data.clone(), 64).unwrap());
    assert_eq!(CASCShake256::hash(data.clone(), 64).unwrap(), CASShake256::hash(data.clone(), 64).unwrap());
    assert_eq!(
        CASCShake128::hash_with_function_name(data.clone(), Vec::new(), Vec::new(), 64).unwrap(),
        CASShake128::hash(data.clone(), 64).unwrap()
    );
    assert_eq!(CASCShake256::hash_customized(data.clone(), Vec::new(), 64).unwrap(), CASShake256::hash(data, 64).unwrap());
}

// ---------------------------------------------------------------------------
// TurboSHAKE, KT128 and KT256: RFC 9861 section 5
// ---------------------------------------------------------------------------

/// `ptn(n)`: n bytes of the pattern 00 01 .. FA, repeated (RFC 9861).
fn ptn(n: usize) -> Vec<u8> {
    (0..n).map(|i| (i % 251) as u8).collect()
}

fn rfc_input(spec: &Value) -> Vec<u8> {
    match spec.get("ptn") {
        Some(n) => ptn(n.as_u64().unwrap() as usize),
        None => decode_hex(spec["hex"].as_str().unwrap()),
    }
}

#[test]
fn rfc9861_vectors() {
    let file = load_json("rfc9861.json");
    let mut seen = std::collections::BTreeMap::new();
    for case in tests(&file) {
        let function = case["function"].as_str().unwrap();
        let message = rfc_input(&case["msg"]);
        let output_len = case["outputLen"].as_u64().unwrap() as usize;
        let output = match function {
            "TurboSHAKE128" => CASTurboShake128::hash(message, output_len),
            "TurboSHAKE256" => CASTurboShake256::hash(message, output_len),
            "KT128" => CASKt128::hash_customized(message, rfc_input(&case["customization"]), output_len),
            "KT256" => CASKt256::hash_customized(message, rfc_input(&case["customization"]), output_len),
            other => panic!("unknown function {other}"),
        }
        .unwrap();
        // Some vectors give only the last bytes of a long output.
        let tail = case.get("lastBytes").map_or(output_len, |n| n.as_u64().unwrap() as usize);
        assert_eq!(output[output_len - tail..], hex(case, "expected"), "{case}");
        *seen.entry(function).or_insert(0) += 1;
    }
    assert_eq!(seen.into_iter().collect::<Vec<_>>(), [("KT128", 18), ("KT256", 18), ("TurboSHAKE128", 10), ("TurboSHAKE256", 9)]);
}

/// KT128 / KT256 with an empty customization string is the plain `hash`.
#[test]
fn kt_without_customization_is_hash() {
    let data = ptn(10_000);
    assert_eq!(CASKt128::hash_customized(data.clone(), Vec::new(), 48).unwrap(), CASKt128::hash(data.clone(), 48).unwrap());
    assert_eq!(CASKt256::hash_customized(data.clone(), Vec::new(), 48).unwrap(), CASKt256::hash(data, 48).unwrap());
}

// ---------------------------------------------------------------------------
// Ascon-XOF128 and Ascon-CXOF128: NIST ACVP and the reference KATs
// ---------------------------------------------------------------------------

/// Blocks of an ascon-c `LWC_*_KAT` file as `name -> bytes` maps (`Count`
/// left out).
fn lwc_blocks(file: &str) -> Vec<std::collections::HashMap<String, Vec<u8>>> {
    let text = fs::read_to_string(format!("{DATA}/{file}")).unwrap().replace("\r\n", "\n");
    text.split("\n\n")
        .filter(|block| !block.trim().is_empty())
        .map(|block| {
            block
                .lines()
                .filter_map(|line| line.split_once(" ="))
                .filter(|(name, _)| *name != "Count") // decimal, not hex
                .map(|(name, value)| (name.to_string(), decode_hex(value.trim())))
                .collect()
        })
        .collect()
}

#[test]
fn ascon_xof128_reference_kat() {
    let blocks = lwc_blocks("LWC_XOF_KAT_128_512-first-65.txt");
    assert_eq!(blocks.len(), 65);
    for (i, block) in blocks.iter().enumerate() {
        assert_eq!(block["Msg"].len(), i, "messages are 0, 1, 2, ... bytes");
        assert_eq!(CASAsconXof128::hash(block["Msg"].clone(), 64).unwrap(), block["MD"], "Count {}", i + 1);
    }
}

#[test]
fn ascon_cxof128_reference_kat() {
    let blocks = lwc_blocks("LWC_CXOF_KAT_128_512-subset.txt");
    assert_eq!(blocks.len(), 81);
    for block in &blocks {
        let output = CASAsconCxof128::hash_customized(block["Msg"].clone(), block["Z"].clone(), 64).unwrap();
        assert_eq!(output, block["MD"], "Msg {} bytes, Z {} bytes", block["Msg"].len(), block["Z"].len());
    }
}

#[test]
fn ascon_xof128_acvp() {
    let file = load_json("ascon-xof128-acvp.json");
    assert_eq!(tests(&file).len(), 13);
    for case in tests(&file) {
        let message = if case["len"] == 0 { Vec::new() } else { hex(case, "msg") };
        let (request, compare) = bit_len(case, "outLen");
        let output = CASAsconXof128::hash(message, request).unwrap();
        assert_eq!(output[..compare], hex(case, "md")[..compare], "tcId {}", case["tcId"]);
    }
}

#[test]
fn ascon_cxof128_acvp() {
    let file = load_json("ascon-cxof128-acvp.json");
    assert_eq!(tests(&file).len(), 2);
    for case in tests(&file) {
        let message = if case["len"] == 0 { Vec::new() } else { hex(case, "msg") };
        let customization = if case["csLen"] == 0 { Vec::new() } else { hex(case, "cs") };
        let (request, compare) = bit_len(case, "outLen");
        let output = CASAsconCxof128::hash_customized(message, customization, request).unwrap();
        assert_eq!(output[..compare], hex(case, "md")[..compare], "tcId {}", case["tcId"]);
    }
}

#[test]
fn ascon_cxof128_customization_is_capped_at_256_bytes() {
    assert!(CASAsconCxof128::hash_customized(b"x".to_vec(), vec![7; 256], 32).is_ok());
    assert_eq!(
        CASAsconCxof128::hash_customized(b"x".to_vec(), vec![7; 257], 32),
        Err(CasError::InvalidParameters)
    );
}

// ---------------------------------------------------------------------------
// API contract, for every XOF
// ---------------------------------------------------------------------------

macro_rules! for_each_xof {
    ($($name:ident => |$x:ident| $body:block)*) => {
        $(mod $name {
            use super::*;
            #[test] fn shake128() { type $x = CASShake128; $body }
            #[test] fn shake256() { type $x = CASShake256; $body }
            #[test] fn cshake128() { type $x = CASCShake128; $body }
            #[test] fn cshake256() { type $x = CASCShake256; $body }
            #[test] fn turbo_shake128() { type $x = CASTurboShake128; $body }
            #[test] fn turbo_shake256() { type $x = CASTurboShake256; $body }
            #[test] fn kt128() { type $x = CASKt128; $body }
            #[test] fn kt256() { type $x = CASKt256; $body }
            #[test] fn ascon_xof128() { type $x = CASAsconXof128; $body }
            #[test] fn ascon_cxof128() { type $x = CASAsconCxof128; $body }
        })*
    };
}

for_each_xof! {
    output_length_is_what_was_asked => |X| {
        for len in [1, 16, 32, 64, 200, 4096] {
            assert_eq!(X::hash(b"length".to_vec(), len).unwrap().len(), len);
        }
        assert_eq!(X::hash(b"length".to_vec(), X::MAX_OUTPUT_LEN).unwrap().len(), 1 << 20);
    }

    zero_and_oversized_lengths_are_rejected => |X| {
        assert_eq!(X::hash(b"x".to_vec(), 0), Err(CasError::InvalidParameters));
        assert_eq!(X::hash(b"x".to_vec(), X::MAX_OUTPUT_LEN + 1), Err(CasError::InvalidParameters));
        assert_eq!(X::hash(b"x".to_vec(), usize::MAX), Err(CasError::InvalidParameters));
    }

    shorter_output_is_a_prefix => |X| {
        let long = X::hash(b"prefix".to_vec(), 300).unwrap();
        assert_eq!(X::hash(b"prefix".to_vec(), 17).unwrap(), long[..17]);
        assert_eq!(X::hash(b"prefix".to_vec(), 168).unwrap(), long[..168]);
    }

    different_inputs_give_different_output => |X| {
        assert_ne!(X::hash(b"a".to_vec(), 32).unwrap(), X::hash(b"b".to_vec(), 32).unwrap());
        assert_ne!(X::hash(Vec::new(), 32).unwrap(), X::hash(vec![0], 32).unwrap());
    }
}

macro_rules! for_each_customizable_xof {
    ($($name:ident => |$x:ident| $body:block)*) => {
        $(mod $name {
            use super::*;
            #[test] fn cshake128() { type $x = CASCShake128; $body }
            #[test] fn cshake256() { type $x = CASCShake256; $body }
            #[test] fn kt128() { type $x = CASKt128; $body }
            #[test] fn kt256() { type $x = CASKt256; $body }
            #[test] fn ascon_cxof128() { type $x = CASAsconCxof128; $body }
        })*
    };
}

for_each_customizable_xof! {
    customization_separates_outputs => |X| {
        let data = b"same input".to_vec();
        let a = X::hash_customized(data.clone(), b"my-app/v1 key id".to_vec(), 32).unwrap();
        let b = X::hash_customized(data.clone(), b"my-app/v1 mask".to_vec(), 32).unwrap();
        assert_ne!(a, b);
        assert_ne!(a, X::hash(data, 32).unwrap());
    }

    customized_lengths_are_checked => |X| {
        assert_eq!(X::hash_customized(b"x".to_vec(), b"c".to_vec(), 0), Err(CasError::InvalidParameters));
        assert_eq!(
            X::hash_customized(b"x".to_vec(), b"c".to_vec(), X::MAX_OUTPUT_LEN + 1),
            Err(CasError::InvalidParameters)
        );
    }
}

#[test]
fn cshake_function_name_lengths_are_checked() {
    assert_eq!(CASCShake128::hash_with_function_name(b"x".to_vec(), b"KMAC".to_vec(), Vec::new(), 0), Err(CasError::InvalidParameters));
    assert_eq!(
        CASCShake256::hash_with_function_name(b"x".to_vec(), b"KMAC".to_vec(), Vec::new(), (1 << 20) + 1),
        Err(CasError::InvalidParameters)
    );
}
