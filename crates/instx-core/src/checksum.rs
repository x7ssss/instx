use std::fs::File;
use std::io::{BufReader, Read};
use std::path::Path;
use std::sync::atomic::{AtomicBool, Ordering};

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256, Sha512};

use crate::error::{InstxError, Result};

const HASH_CHUNK_BYTES: usize = 64 * 1024;

/// Supported cryptographic hash algorithms for image and read-back verification.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum HashAlgorithm {
    Sha256,
    Sha512,
}

impl HashAlgorithm {
    /// Returns the canonical lowercase algorithm name.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Sha256 => "sha256",
            Self::Sha512 => "sha512",
        }
    }

    /// Expected hexadecimal digest length in characters.
    pub fn hex_len(self) -> usize {
        match self {
            Self::Sha256 => 64,
            Self::Sha512 => 128,
        }
    }
}

impl std::fmt::Display for HashAlgorithm {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Outcome of verifying an image or stream against an expected digest.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VerifyResult {
    pub algorithm: HashAlgorithm,
    pub expected: String,
    pub actual: String,
    pub bytes_hashed: u64,
}

/// Parses an expected digest specification such as:
/// - 64-char hex string (auto-detected as SHA-256)
/// - 128-char hex string (auto-detected as SHA-512)
/// - `sha256:<hex>` or `sha512:<hex>`
pub fn parse_expected_digest(spec: &str) -> Result<(HashAlgorithm, String)> {
    let trimmed = spec.trim();
    let (explicit_algo, raw_hex) = if let Some((prefix, rest)) = trimmed.split_once(':') {
        let algo = match prefix.trim().to_ascii_lowercase().as_str() {
            "sha256" | "sha-256" => HashAlgorithm::Sha256,
            "sha512" | "sha-512" => HashAlgorithm::Sha512,
            other => {
                return Err(InstxError::InvalidChecksum {
                    detail: format!("unsupported hash algorithm prefix '{other}'"),
                });
            }
        };
        (Some(algo), rest.trim())
    } else {
        (None, trimmed)
    };

    if !raw_hex.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(InstxError::InvalidChecksum {
            detail: "checksum contains non-hexadecimal characters".to_owned(),
        });
    }

    let algo = match (explicit_algo, raw_hex.len()) {
        (Some(a), len) if len == a.hex_len() => a,
        (Some(a), len) => {
            return Err(InstxError::InvalidChecksum {
                detail: format!(
                    "{} digest must be {} hex characters, got {len}",
                    a.as_str(),
                    a.hex_len()
                ),
            });
        }
        (None, 64) => HashAlgorithm::Sha256,
        (None, 128) => HashAlgorithm::Sha512,
        (None, len) => {
            return Err(InstxError::InvalidChecksum {
                detail: format!("expected 64 (SHA-256) or 128 (SHA-512) hex characters, got {len}"),
            });
        }
    };

    Ok((algo, raw_hex.to_ascii_lowercase()))
}

/// Streams `reader` and returns `(lowercase_hex_digest, bytes_hashed)`.
pub fn digest_reader<R: Read>(reader: &mut R, algo: HashAlgorithm) -> Result<(String, u64)> {
    digest_reader_with_cancel(reader, algo, None)
}

fn digest_reader_with_cancel<R: Read>(
    reader: &mut R,
    algo: HashAlgorithm,
    cancel: Option<&AtomicBool>,
) -> Result<(String, u64)> {
    let mut buf = [0u8; HASH_CHUNK_BYTES];
    let mut total_bytes = 0u64;

    let check = || {
        if cancel.is_some_and(|flag| flag.load(Ordering::Acquire)) {
            Err(InstxError::OperationCancelled)
        } else {
            Ok(())
        }
    };

    let hex = match algo {
        HashAlgorithm::Sha256 => {
            let mut hasher = Sha256::new();
            loop {
                check()?;
                let n = reader.read(&mut buf)?;
                if n == 0 {
                    break;
                }
                hasher.update(&buf[..n]);
                total_bytes = total_bytes.saturating_add(n as u64);
            }
            encode_lower_hex(&hasher.finalize())
        }
        HashAlgorithm::Sha512 => {
            let mut hasher = Sha512::new();
            loop {
                check()?;
                let n = reader.read(&mut buf)?;
                if n == 0 {
                    break;
                }
                hasher.update(&buf[..n]);
                total_bytes = total_bytes.saturating_add(n as u64);
            }
            encode_lower_hex(&hasher.finalize())
        }
    };

    Ok((hex, total_bytes))
}

/// Computes the SHA-256 hex digest of a stream.
pub fn sha256_reader<R: Read>(reader: &mut R) -> Result<String> {
    Ok(digest_reader(reader, HashAlgorithm::Sha256)?.0)
}

/// Computes the SHA-512 hex digest of a stream.
pub fn sha512_reader<R: Read>(reader: &mut R) -> Result<String> {
    Ok(digest_reader(reader, HashAlgorithm::Sha512)?.0)
}

/// Streams and hashes an image file on disk.
pub fn digest_file(path: &Path, algo: HashAlgorithm) -> Result<(String, u64)> {
    let file = File::open(path)?;
    let mut reader = BufReader::with_capacity(HASH_CHUNK_BYTES, file);
    digest_reader(&mut reader, algo)
}

/// Verifies a stream against an expected SHA-256 or SHA-512 hex specification.
pub fn verify_reader<R: Read>(reader: &mut R, expected_spec: &str) -> Result<VerifyResult> {
    verify_reader_with_cancel(reader, expected_spec, None)
}

fn verify_reader_with_cancel<R: Read>(
    reader: &mut R,
    expected_spec: &str,
    cancel: Option<&AtomicBool>,
) -> Result<VerifyResult> {
    let (algorithm, expected) = parse_expected_digest(expected_spec)?;
    let (actual, bytes_hashed) = digest_reader_with_cancel(reader, algorithm, cancel)?;

    if !constant_time_hex_eq(expected.as_bytes(), actual.as_bytes()) {
        return Err(InstxError::ChecksumMismatch {
            algorithm: algorithm.as_str(),
            expected,
            actual,
        });
    }

    Ok(VerifyResult {
        algorithm,
        expected,
        actual,
        bytes_hashed,
    })
}

/// Verifies a file on disk against an expected SHA-256 or SHA-512 hex specification.
pub fn verify_file(path: &Path, expected_spec: &str) -> Result<VerifyResult> {
    let file = File::open(path)?;
    let mut reader = BufReader::with_capacity(HASH_CHUNK_BYTES, file);
    verify_reader_with_cancel(&mut reader, expected_spec, None)
}

/// Verifies a file on disk while polling `cancel` between chunks.
pub fn verify_file_cancellable(
    path: &Path,
    expected_spec: &str,
    cancel: &AtomicBool,
) -> Result<VerifyResult> {
    let file = File::open(path)?;
    let mut reader = BufReader::with_capacity(HASH_CHUNK_BYTES, file);
    verify_reader_with_cancel(&mut reader, expected_spec, Some(cancel))
}

/// Encodes digest bytes into lowercase hexadecimal.
pub fn encode_lower_hex(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0f) as usize] as char);
    }
    out
}

fn constant_time_hex_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (&x, &y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

#[cfg(test)]
mod tests {
    use std::io::Cursor;

    use super::*;

    const EMPTY_SHA256: &str = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855";
    const ABC_SHA256: &str = "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad";
    const ABC_SHA512: &str = "ddaf35a193617abacc417349ae20413112e6fa4e89a97ea20a9eeee64b55d39a2192992a274fc1a836ba3c23a3feebbd454d4423643ce80e2a9ac94fa54ca49f";

    #[test]
    fn sha256_known_vectors() {
        assert_eq!(sha256_reader(&mut Cursor::new(b"")).unwrap(), EMPTY_SHA256);
        assert_eq!(sha256_reader(&mut Cursor::new(b"abc")).unwrap(), ABC_SHA256);
    }

    #[test]
    fn sha512_known_vectors() {
        assert_eq!(sha512_reader(&mut Cursor::new(b"abc")).unwrap(), ABC_SHA512);
    }

    #[test]
    fn verify_accepts_uppercase_and_prefixed_hashes() {
        let upper = ABC_SHA256.to_ascii_uppercase();
        let res = verify_reader(&mut Cursor::new(b"abc"), &upper).unwrap();
        assert_eq!(res.algorithm, HashAlgorithm::Sha256);
        assert_eq!(res.actual, ABC_SHA256);
        assert_eq!(res.bytes_hashed, 3);

        let prefixed = format!("SHA512:{ABC_SHA512}");
        let res512 = verify_reader(&mut Cursor::new(b"abc"), &prefixed).unwrap();
        assert_eq!(res512.algorithm, HashAlgorithm::Sha512);
        assert_eq!(res512.bytes_hashed, 3);
    }

    #[test]
    fn verify_rejects_mismatch_and_malformed_hashes() {
        let wrong = "0".repeat(64);
        let err = verify_reader(&mut Cursor::new(b"abc"), &wrong).unwrap_err();
        assert!(matches!(err, InstxError::ChecksumMismatch { .. }));

        let bad_len = verify_reader(&mut Cursor::new(b"abc"), "abcd").unwrap_err();
        assert!(matches!(bad_len, InstxError::InvalidChecksum { .. }));

        let bad_hex = verify_reader(&mut Cursor::new(b"abc"), &"z".repeat(64)).unwrap_err();
        assert!(matches!(bad_hex, InstxError::InvalidChecksum { .. }));
    }

    #[test]
    fn streaming_across_multiple_chunks() {
        let payload = vec![0xA5u8; 200_000];
        let digest = sha256_reader(&mut Cursor::new(&payload)).unwrap();
        let verified = verify_reader(&mut Cursor::new(&payload), &digest).unwrap();
        assert_eq!(verified.bytes_hashed, 200_000);
    }
}
