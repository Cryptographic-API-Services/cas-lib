//! STREAM (`cas_lib::symmetric::stream`, #156): round trips across chunk
//! boundaries, rejection of reordered, duplicated, dropped, truncated and
//! tampered chunks, the API's errors, and the wire format, checked by opening
//! each chunk with the plain AEAD under `prefix || BE32(index) || last flag`.

use cas_lib::error::CasError;
use cas_lib::random::os_random::random_bytes;
use cas_lib::symmetric::stream::*;

const CIPHERS: [CASStreamCipher; 3] =
    [CASStreamCipher::Aes256Gcm, CASStreamCipher::ChaCha20Poly1305, CASStreamCipher::XChaCha20Poly1305];
const CHUNK: usize = 64;

fn key() -> Vec<u8> {
    random_bytes(CASStreamCipher::KEY_LEN).unwrap()
}

/// Encrypts `data` into `(header, chunks)`.
fn encrypt(cipher: CASStreamCipher, key: &[u8], data: &[u8], chunk_size: usize) -> (Vec<u8>, Vec<Vec<u8>>) {
    let (mut encryptor, header) = CASStreamEncryptor::new(cipher, key.to_vec(), chunk_size).unwrap();
    let mut chunks = Vec::new();
    let mut rest = data;
    // Full chunks go through `encrypt_next` while more data follows them.
    while rest.len() > chunk_size {
        let (head, tail) = rest.split_at(chunk_size);
        chunks.push(encryptor.encrypt_next(head.to_vec()).unwrap());
        rest = tail;
    }
    chunks.push(encryptor.encrypt_last(rest.to_vec()).unwrap());
    (header, chunks)
}

/// Decrypts `chunks`, treating the last one as the final chunk.
fn decrypt(cipher: CASStreamCipher, key: &[u8], header: &[u8], chunks: &[Vec<u8>], chunk_size: usize) -> Result<Vec<u8>, CasError> {
    let mut decryptor = CASStreamDecryptor::new(cipher, key.to_vec(), header.to_vec(), chunk_size)?;
    let (last, rest) = chunks.split_last().expect("a stream has at least one chunk");
    let mut out = Vec::new();
    for chunk in rest {
        out.extend(decryptor.decrypt_next(chunk.clone())?);
    }
    out.extend(decryptor.decrypt_last(last.clone())?);
    Ok(out)
}

/// Splits a serialized stream the way the module docs describe: header, then
/// `chunk_size + 16` bytes at a time, the chunk at the end being the last.
fn split_serialized(cipher: CASStreamCipher, stream: &[u8], chunk_size: usize) -> (Vec<u8>, Vec<Vec<u8>>) {
    let (header, body) = stream.split_at(cipher.header_len());
    let chunks = if body.is_empty() { vec![Vec::new()] } else { body.chunks(chunk_size + STREAM_TAG_LEN).map(<[u8]>::to_vec).collect() };
    (header.to_vec(), chunks)
}

#[test]
fn round_trips_across_chunk_boundaries() {
    for cipher in CIPHERS {
        let key = key();
        for len in [0, 1, CHUNK - 1, CHUNK, CHUNK + 1, 3 * CHUNK, 3 * CHUNK + 17] {
            let data = random_bytes(len).unwrap();
            let (header, chunks) = encrypt(cipher, &key, &data, CHUNK);
            assert_eq!(header.len(), cipher.header_len());
            assert_eq!(chunks.len(), len.div_ceil(CHUNK).max(1), "{cipher:?} {len}");
            for chunk in &chunks[..chunks.len() - 1] {
                assert_eq!(chunk.len(), CHUNK + STREAM_TAG_LEN);
            }
            assert_eq!(decrypt(cipher, &key, &header, &chunks, CHUNK).unwrap(), data, "{cipher:?} {len}");

            // Serialized as one byte string and split the documented way.
            let stream = [header.clone(), chunks.concat()].concat();
            let (header, chunks) = split_serialized(cipher, &stream, CHUNK);
            assert_eq!(decrypt(cipher, &key, &header, &chunks, CHUNK).unwrap(), data, "{cipher:?} {len} serialized");
        }
    }
}

#[test]
fn every_stream_gets_a_fresh_header() {
    for cipher in CIPHERS {
        // Under the same key, as a random prefix must be.
        let key = key();
        let (_, a) = CASStreamEncryptor::new(cipher, key.clone(), CHUNK).unwrap();
        let (_, b) = CASStreamEncryptor::new(cipher, key, CHUNK).unwrap();
        assert_ne!(a, b);
    }
}

#[test]
fn reordered_duplicated_dropped_and_truncated_streams_fail() {
    for cipher in CIPHERS {
        let key = key();
        let data = random_bytes(4 * CHUNK + 10).unwrap(); // 5 chunks
        let (header, chunks) = encrypt(cipher, &key, &data, CHUNK);
        assert_eq!(chunks.len(), 5);
        let fails = |chunks: Vec<Vec<u8>>| decrypt(cipher, &key, &header, &chunks, CHUNK).is_err();

        let mut reordered = chunks.clone();
        reordered.swap(1, 2);
        assert!(fails(reordered), "{cipher:?}: reordered");

        let mut duplicated = chunks.clone();
        duplicated.insert(2, chunks[1].clone());
        assert!(fails(duplicated), "{cipher:?}: duplicated");

        let mut dropped = chunks.clone();
        dropped.remove(2);
        assert!(fails(dropped), "{cipher:?}: dropped");

        // Cut after a full chunk: the new final chunk isn't marked last.
        assert!(fails(chunks[..4].to_vec()), "{cipher:?}: truncated");
        assert!(fails(chunks[..1].to_vec()), "{cipher:?}: truncated to one chunk");

        // The real last chunk can't be opened as a middle one.
        let mut decryptor = CASStreamDecryptor::new(cipher, key.clone(), header.clone(), CHUNK).unwrap();
        for chunk in &chunks[..4] {
            decryptor.decrypt_next(chunk.clone()).unwrap();
        }
        let mut padded = chunks[4].clone();
        padded.resize(CHUNK + STREAM_TAG_LEN, 0);
        assert_eq!(decryptor.decrypt_next(padded), Err(CasError::DecryptionFailed));

        // Tampering, a wrong key or a wrong header.
        for index in [0, 2, 4] {
            let mut tampered = chunks.clone();
            tampered[index][3] ^= 0x01;
            assert!(fails(tampered), "{cipher:?}: tampered chunk {index}");
        }
        assert!(decrypt(cipher, &self::key(), &header, &chunks, CHUNK).is_err());
        let mut other_header = header.clone();
        other_header[0] ^= 0x01;
        assert!(decrypt(cipher, &key, &other_header, &chunks, CHUNK).is_err());
    }
}

#[test]
fn a_failed_decryptor_stays_failed() {
    for cipher in CIPHERS {
        let key = key();
        let (header, chunks) = encrypt(cipher, &key, &random_bytes(3 * CHUNK).unwrap(), CHUNK);
        let mut decryptor = CASStreamDecryptor::new(cipher, key, header, CHUNK).unwrap();
        let mut tampered = chunks[0].clone();
        tampered[0] ^= 0x01;
        assert_eq!(decryptor.decrypt_next(tampered), Err(CasError::DecryptionFailed));
        // The genuine chunk is refused now too.
        assert_eq!(decryptor.decrypt_next(chunks[0].clone()), Err(CasError::DecryptionFailed));
        assert_eq!(decryptor.decrypt_last(chunks[2].clone()), Err(CasError::DecryptionFailed));
    }
}

#[test]
fn lengths_and_parameters_are_checked() {
    for cipher in CIPHERS {
        let key = key();
        for bad in [Vec::new(), key[..31].to_vec(), [key.clone(), vec![0]].concat()] {
            assert!(matches!(CASStreamEncryptor::new(cipher, bad.clone(), CHUNK), Err(CasError::InvalidKey)));
            // Random headers throughout: CodeQL flags literal bytes reaching a nonce.
            let header = random_bytes(cipher.header_len()).unwrap();
            assert!(matches!(CASStreamDecryptor::new(cipher, bad, header, CHUNK), Err(CasError::InvalidKey)));
        }
        for size in [0, MAX_CHUNK_SIZE + 1] {
            assert!(matches!(CASStreamEncryptor::new(cipher, key.clone(), size), Err(CasError::InvalidParameters)));
        }
        let (mut encryptor, header) = CASStreamEncryptor::new(cipher, key.clone(), CHUNK).unwrap();
        for header_len in [0, cipher.header_len() - 1, cipher.header_len() + 1] {
            let wrong = random_bytes(header_len).unwrap();
            assert!(matches!(CASStreamDecryptor::new(cipher, key.clone(), wrong, CHUNK), Err(CasError::InvalidNonce)));
        }
        assert_eq!(encryptor.encrypt_next(vec![1; CHUNK - 1]), Err(CasError::InvalidInput));
        assert_eq!(encryptor.encrypt_next(vec![1; CHUNK + 1]), Err(CasError::InvalidInput));
        let first = encryptor.encrypt_next(vec![1; CHUNK]).unwrap();
        assert_eq!(encryptor.encrypt_last(vec![1; CHUNK + 1]), Err(CasError::InvalidInput));

        let mut decryptor = CASStreamDecryptor::new(cipher, key.clone(), header.clone(), CHUNK).unwrap();
        assert_eq!(decryptor.decrypt_next(first[..CHUNK].to_vec()), Err(CasError::InvalidInput));
        let decryptor = CASStreamDecryptor::new(cipher, key.clone(), header.clone(), CHUNK).unwrap();
        assert_eq!(decryptor.decrypt_last(vec![0; STREAM_TAG_LEN - 1]), Err(CasError::InvalidInput));
        let decryptor = CASStreamDecryptor::new(cipher, key, header, CHUNK).unwrap();
        assert_eq!(decryptor.decrypt_last(vec![0; CHUNK + STREAM_TAG_LEN + 1]), Err(CasError::InvalidInput));
    }
}

/// Each chunk is the plain AEAD under `header || BE32(index) || flag`, flag
/// 1 for the last chunk and 0 otherwise.
#[test]
fn wire_format_is_stream_be32() {
    use aes_gcm::aead::{Aead, KeyInit};
    for cipher in CIPHERS {
        let key = key();
        let data = random_bytes(2 * CHUNK + 5).unwrap();
        let (header, chunks) = encrypt(cipher, &key, &data, CHUNK);
        let mut opened = Vec::new();
        for (index, chunk) in chunks.iter().enumerate() {
            let last = index + 1 == chunks.len();
            let nonce = [header.clone(), (index as u32).to_be_bytes().to_vec(), vec![u8::from(last)]].concat();
            let plaintext = match cipher {
                CASStreamCipher::Aes256Gcm => aes_gcm::Aes256Gcm::new_from_slice(&key)
                    .unwrap()
                    .decrypt(nonce.as_slice().try_into().unwrap(), chunk.as_slice()),
                CASStreamCipher::ChaCha20Poly1305 => chacha20poly1305::ChaCha20Poly1305::new_from_slice(&key)
                    .unwrap()
                    .decrypt(nonce.as_slice().try_into().unwrap(), chunk.as_slice()),
                CASStreamCipher::XChaCha20Poly1305 => chacha20poly1305::XChaCha20Poly1305::new_from_slice(&key)
                    .unwrap()
                    .decrypt(nonce.as_slice().try_into().unwrap(), chunk.as_slice()),
            }
            .unwrap_or_else(|_| panic!("{cipher:?}: chunk {index} isn't STREAM-BE32"));
            opened.extend(plaintext);
        }
        assert_eq!(opened, data);
    }
}
