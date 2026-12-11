//! Minimal `age-encryption.org/v1` X25519 encryption and decryption using `ring` and `x25519-dalek`.

use crate::control_plane::{Error, Result};
use base64::{engine::general_purpose::STANDARD_NO_PAD, Engine as _};
use bech32::{primitives::decode::CheckedHrpstring, Bech32, Hrp};
use ring::{
    aead::{Aad, LessSafeKey, Nonce, UnboundKey, CHACHA20_POLY1305},
    hkdf::{KeyType, Salt, HKDF_SHA256},
    hmac,
    rand::{SecureRandom, SystemRandom},
};
use std::io::{BufRead, Read, Write};
use x25519_dalek::{PublicKey, StaticSecret};
use zeroize::Zeroizing;

const VERSION_LINE: &[u8] = b"age-encryption.org/v1\n";
const RECIPIENT_HRP: Hrp = Hrp::parse_unchecked("age");
const IDENTITY_HRP: Hrp = Hrp::parse_unchecked("AGE-SECRET-KEY-");
const X25519_LABEL: &[u8] = b"age-encryption.org/v1/X25519";
const HEADER_INFO: &[u8] = b"header";
const PAYLOAD_INFO: &[u8] = b"payload";
const CHUNK_SIZE: usize = 65_536;
const TAG_SIZE: usize = 16;
const CT_CHUNK_SIZE: usize = CHUNK_SIZE + TAG_SIZE;
const MAX_HEADER_BYTES: usize = 1024 * 1024;
const STANZA_LINE_WRAP: usize = 64;

struct Len32;

impl KeyType for Len32 {
    fn len(&self) -> usize {
        32
    }
}

/// An `age` X25519 recipient public key (`age1...`).
#[derive(Clone)]
pub struct Recipient(PublicKey);

impl Recipient {
    /// Parses a lowercase Bech32 `age1...` recipient string.
    pub fn parse(value: &str) -> Result<Self> {
        if value != value.to_ascii_lowercase() {
            return Err(Error::contract("invalid age recipient"));
        }
        let parsed = CheckedHrpstring::new::<Bech32>(value)
            .map_err(|_| Error::contract("invalid age recipient"))?;
        parsed
            .validate_segwit_padding()
            .map_err(|_| Error::contract("invalid age recipient"))?;
        if parsed.hrp() != RECIPIENT_HRP {
            return Err(Error::contract("invalid age recipient"));
        }
        let bytes: Vec<u8> = parsed.byte_iter().collect();
        let raw: [u8; 32] = bytes
            .try_into()
            .map_err(|_| Error::contract("invalid age recipient"))?;
        Ok(Self(PublicKey::from(raw)))
    }
}

/// An `age` X25519 secret identity (`AGE-SECRET-KEY-1...`).
#[derive(Clone)]
pub struct Identity(StaticSecret);

impl Identity {
    /// Parses an uppercase Bech32 `AGE-SECRET-KEY-1...` identity string.
    pub fn parse(value: &str) -> Result<Self> {
        if value != value.to_ascii_uppercase() {
            return Err(Error::contract("invalid age identity"));
        }
        let parsed = CheckedHrpstring::new::<Bech32>(value)
            .map_err(|_| Error::contract("invalid age identity"))?;
        parsed
            .validate_segwit_padding()
            .map_err(|_| Error::contract("invalid age identity"))?;
        if !parsed
            .hrp()
            .as_str()
            .eq_ignore_ascii_case(IDENTITY_HRP.as_str())
        {
            return Err(Error::contract("invalid age identity"));
        }
        let bytes = Zeroizing::new(parsed.byte_iter().collect::<Vec<u8>>());
        let raw: Zeroizing<[u8; 32]> = Zeroizing::new(
            bytes
                .as_slice()
                .try_into()
                .map_err(|_| Error::contract("invalid age identity"))?,
        );
        Ok(Self(StaticSecret::from(*raw)))
    }

    fn public_key(&self) -> PublicKey {
        PublicKey::from(&self.0)
    }

    #[cfg(test)]
    pub(crate) fn generate() -> Self {
        let mut raw = Zeroizing::new([0u8; 32]);
        random_bytes(&mut *raw).expect("system RNG available");
        Self(StaticSecret::from(*raw))
    }

    #[cfg(test)]
    pub(crate) fn to_public_string(&self) -> String {
        bech32::encode_lower::<Bech32>(RECIPIENT_HRP, self.public_key().as_bytes())
            .expect("valid X25519 recipient length")
    }

    #[cfg(test)]
    pub(crate) fn to_secret_string(&self) -> Zeroizing<String> {
        let raw = Zeroizing::new(self.0.to_bytes());
        Zeroizing::new(
            bech32::encode_upper::<Bech32>(IDENTITY_HRP, &*raw)
                .expect("valid X25519 identity length"),
        )
    }
}

fn random_bytes(target: &mut [u8]) -> Result<()> {
    SystemRandom::new()
        .fill(target)
        .map_err(|_| Error::contract("system random source failed"))
}

fn hkdf_sha256_32(ikm: &[u8], salt: &[u8], info: &[u8]) -> Result<Zeroizing<[u8; 32]>> {
    let salt = Salt::new(HKDF_SHA256, salt);
    let prk = salt.extract(ikm);
    let info_slices = [info];
    let okm = prk
        .expand(&info_slices, Len32)
        .map_err(|_| Error::contract("HKDF expansion failed"))?;
    let mut out = Zeroizing::new([0u8; 32]);
    okm.fill(&mut *out)
        .map_err(|_| Error::contract("HKDF fill failed"))?;
    Ok(out)
}

fn aead_seal(key: &[u8; 32], nonce: &[u8; 12], plaintext: &[u8]) -> Result<Vec<u8>> {
    let unbound = UnboundKey::new(&CHACHA20_POLY1305, key)
        .map_err(|_| Error::contract("invalid AEAD key"))?;
    let key = LessSafeKey::new(unbound);
    let mut buffer = plaintext.to_vec();
    key.seal_in_place_append_tag(
        Nonce::assume_unique_for_key(*nonce),
        Aad::empty(),
        &mut buffer,
    )
    .map_err(|_| Error::contract("AEAD seal failed"))?;
    Ok(buffer)
}

fn aead_open(key: &[u8; 32], nonce: &[u8; 12], ciphertext: &[u8]) -> Option<Vec<u8>> {
    let unbound = UnboundKey::new(&CHACHA20_POLY1305, key).ok()?;
    let key = LessSafeKey::new(unbound);
    let mut buffer = ciphertext.to_vec();
    let plaintext = key
        .open_in_place(
            Nonce::assume_unique_for_key(*nonce),
            Aad::empty(),
            &mut buffer,
        )
        .ok()?;
    Some(plaintext.to_vec())
}

fn hmac_sha256(key: &[u8; 32], data: &[u8]) -> [u8; 32] {
    let key = hmac::Key::new(hmac::HMAC_SHA256, key);
    let tag = hmac::sign(&key, data);
    tag.as_ref().try_into().expect("HMAC-SHA256 is 32 bytes")
}

fn verify_hmac_sha256(key: &[u8; 32], data: &[u8], expected: &[u8; 32]) -> Result<()> {
    let key = hmac::Key::new(hmac::HMAC_SHA256, key);
    hmac::verify(&key, data, expected).map_err(|_| Error::contract("invalid age header MAC"))
}

fn stream_nonce(counter: u64, is_final: bool) -> [u8; 12] {
    let mut nonce = [0u8; 12];
    nonce[3..11].copy_from_slice(&counter.to_be_bytes());
    nonce[11] = u8::from(is_final);
    nonce
}

fn read_chunk_with_lookahead(
    reader: &mut impl Read,
    carry: &mut Option<u8>,
    max_chunk: usize,
) -> Result<(Vec<u8>, bool)> {
    let mut buffer = Vec::with_capacity(max_chunk + 1);
    if let Some(byte) = carry.take() {
        buffer.push(byte);
    }
    while buffer.len() <= max_chunk {
        let mut scratch = vec![0u8; max_chunk + 1 - buffer.len()];
        let n = reader.read(&mut scratch)?;
        if n == 0 {
            return Ok((buffer, true));
        }
        buffer.extend_from_slice(&scratch[..n]);
    }
    let next = buffer.pop().expect("buffer has max_chunk + 1 bytes");
    *carry = Some(next);
    Ok((buffer, false))
}

/// Encrypts `input` for `recipients` in `age-encryption.org/v1` format into `output`.
pub fn encrypt(
    recipients: &[Recipient],
    input: &mut impl Read,
    output: &mut impl Write,
) -> Result<()> {
    if recipients.is_empty() {
        return Err(Error::contract("at least one age recipient is required"));
    }
    let mut file_key = Zeroizing::new([0u8; 16]);
    random_bytes(&mut *file_key)?;

    let mut header = Vec::from(VERSION_LINE);
    for recipient in recipients {
        let mut esk_bytes = Zeroizing::new([0u8; 32]);
        random_bytes(&mut *esk_bytes)?;
        let esk = StaticSecret::from(*esk_bytes);
        let epk = PublicKey::from(&esk);
        let shared = esk.diffie_hellman(&recipient.0);
        if !shared.was_contributory() {
            return Err(Error::contract("non-contributory X25519 recipient key"));
        }
        let mut salt = [0u8; 64];
        salt[..32].copy_from_slice(epk.as_bytes());
        salt[32..].copy_from_slice(recipient.0.as_bytes());
        let wrap_key = hkdf_sha256_32(shared.as_bytes(), &salt, X25519_LABEL)?;
        let wrapped = aead_seal(&wrap_key, &[0u8; 12], &*file_key)?;
        header.extend_from_slice(b"-> X25519 ");
        header.extend_from_slice(STANDARD_NO_PAD.encode(epk.as_bytes()).as_bytes());
        header.push(b'\n');
        header.extend_from_slice(STANDARD_NO_PAD.encode(&wrapped).as_bytes());
        header.push(b'\n');
    }

    header.extend_from_slice(b"---");
    let hmac_key = hkdf_sha256_32(&*file_key, &[], HEADER_INFO)?;
    let mac = hmac_sha256(&hmac_key, &header);
    header.push(b' ');
    header.extend_from_slice(STANDARD_NO_PAD.encode(mac).as_bytes());
    header.push(b'\n');
    output.write_all(&header)?;

    let mut nonce_prefix = [0u8; 16];
    random_bytes(&mut nonce_prefix)?;
    output.write_all(&nonce_prefix)?;

    let payload_key = hkdf_sha256_32(&*file_key, &nonce_prefix, PAYLOAD_INFO)?;
    let mut carry = None;
    let mut counter: u64 = 0;
    loop {
        let (chunk, is_final) = read_chunk_with_lookahead(input, &mut carry, CHUNK_SIZE)?;
        let nonce = stream_nonce(counter, is_final);
        let sealed = aead_seal(&payload_key, &nonce, &chunk)?;
        output.write_all(&sealed)?;
        if is_final {
            break;
        }
        counter = counter
            .checked_add(1)
            .ok_or_else(|| Error::contract("age payload exceeds maximum chunk count"))?;
    }
    Ok(())
}

struct Stanza {
    args: Vec<String>,
    body: Vec<u8>,
}

fn read_header_line(input: &mut impl BufRead, total_bytes: &mut usize) -> Result<Vec<u8>> {
    let mut line = Vec::new();
    let n = input.read_until(b'\n', &mut line)?;
    *total_bytes += n;
    if n == 0 || *total_bytes > MAX_HEADER_BYTES || !line.ends_with(b"\n") {
        return Err(Error::contract("invalid age header"));
    }
    Ok(line)
}

fn valid_stanza_token(token: &str) -> bool {
    !token.is_empty() && token.bytes().all(|byte| (0x21..=0x7e).contains(&byte))
}

fn valid_base64_line(line: &str) -> bool {
    line.bytes()
        .all(|byte| byte.is_ascii_alphanumeric() || byte == b'+' || byte == b'/')
}

fn parse_header(input: &mut impl BufRead) -> Result<(Vec<Stanza>, Vec<u8>, [u8; 32])> {
    let mut total_bytes = 0usize;
    let first = read_header_line(input, &mut total_bytes)?;
    if first != VERSION_LINE {
        return Err(Error::contract("unknown age format"));
    }
    let mut mac_input = first;
    let mut stanzas = Vec::new();
    let expected_mac = loop {
        let line = read_header_line(input, &mut total_bytes)?;
        if line.starts_with(b"--- ") {
            if stanzas.is_empty() {
                return Err(Error::contract("invalid age header"));
            }
            let footer = std::str::from_utf8(&line[..line.len() - 1])
                .map_err(|_| Error::contract("invalid age header"))?;
            let mac_b64 = footer
                .strip_prefix("--- ")
                .ok_or_else(|| Error::contract("invalid age header"))?;
            let mac_vec = STANDARD_NO_PAD
                .decode(mac_b64)
                .map_err(|_| Error::contract("invalid age header"))?;
            let mac: [u8; 32] = mac_vec
                .try_into()
                .map_err(|_| Error::contract("invalid age header"))?;
            mac_input.extend_from_slice(b"---");
            break mac;
        }
        if !line.starts_with(b"-> ") {
            return Err(Error::contract("invalid age header"));
        }
        mac_input.extend_from_slice(&line);
        let header_str = std::str::from_utf8(&line[3..line.len() - 1])
            .map_err(|_| Error::contract("invalid age header"))?;
        let args: Vec<String> = header_str.split(' ').map(str::to_owned).collect();
        if args.is_empty() || !args.iter().all(|arg| valid_stanza_token(arg)) {
            return Err(Error::contract("invalid age header"));
        }

        let mut body_b64 = String::new();
        loop {
            let body_line = read_header_line(input, &mut total_bytes)?;
            mac_input.extend_from_slice(&body_line);
            let stripped = std::str::from_utf8(&body_line[..body_line.len() - 1])
                .map_err(|_| Error::contract("invalid age header"))?;
            if stripped.len() > STANZA_LINE_WRAP || !valid_base64_line(stripped) {
                return Err(Error::contract("invalid age header"));
            }
            body_b64.push_str(stripped);
            if stripped.len() < STANZA_LINE_WRAP {
                break;
            }
        }
        let body = STANDARD_NO_PAD
            .decode(&body_b64)
            .map_err(|_| Error::contract("invalid age header"))?;
        stanzas.push(Stanza { args, body });
    };
    Ok((stanzas, mac_input, expected_mac))
}

fn unwrap_file_key(stanzas: &[Stanza], identities: &[Identity]) -> Result<Zeroizing<[u8; 16]>> {
    for stanza in stanzas {
        if stanza.args.len() != 2 || stanza.args[0] != "X25519" {
            continue;
        }
        let Ok(epk_vec) = STANDARD_NO_PAD.decode(&stanza.args[1]) else {
            return Err(Error::contract("invalid age X25519 stanza"));
        };
        let Ok(epk_bytes) = <[u8; 32]>::try_from(epk_vec) else {
            return Err(Error::contract("invalid age X25519 stanza"));
        };
        if stanza.body.len() != 32 {
            return Err(Error::contract("invalid age X25519 stanza"));
        }
        let epk = PublicKey::from(epk_bytes);
        for identity in identities {
            let shared = identity.0.diffie_hellman(&epk);
            if !shared.was_contributory() {
                continue;
            }
            let mut salt = [0u8; 64];
            salt[..32].copy_from_slice(&epk_bytes);
            salt[32..].copy_from_slice(identity.public_key().as_bytes());
            let wrap_key = hkdf_sha256_32(shared.as_bytes(), &salt, X25519_LABEL)?;
            if let Some(plaintext) = aead_open(&wrap_key, &[0u8; 12], &stanza.body) {
                if let Ok(raw) = <[u8; 16]>::try_from(plaintext) {
                    return Ok(Zeroizing::new(raw));
                }
            }
        }
    }
    Err(Error::contract("no identity matched any of the recipients"))
}

/// Decrypts an `age-encryption.org/v1` archive using `identities` into `output`.
pub fn decrypt(
    identities: &[Identity],
    input: &mut impl BufRead,
    output: &mut impl Write,
) -> Result<()> {
    if identities.is_empty() {
        return Err(Error::contract("at least one age identity is required"));
    }
    let (stanzas, mac_input, expected_mac) = parse_header(input)?;
    let file_key = unwrap_file_key(&stanzas, identities)?;
    let hmac_key = hkdf_sha256_32(&*file_key, &[], HEADER_INFO)?;
    verify_hmac_sha256(&hmac_key, &mac_input, &expected_mac)?;

    let mut nonce_prefix = [0u8; 16];
    input
        .read_exact(&mut nonce_prefix)
        .map_err(|_| Error::contract("truncated age payload"))?;
    let payload_key = hkdf_sha256_32(&*file_key, &nonce_prefix, PAYLOAD_INFO)?;

    let mut carry = None;
    let mut counter: u64 = 0;
    loop {
        let (chunk, is_final) = read_chunk_with_lookahead(input, &mut carry, CT_CHUNK_SIZE)?;
        if chunk.len() < TAG_SIZE {
            return Err(Error::contract("truncated age payload"));
        }
        if is_final && counter > 0 && chunk.len() == TAG_SIZE {
            return Err(Error::contract("unexpected empty final chunk"));
        }
        let nonce = stream_nonce(counter, is_final);
        let plaintext = aead_open(&payload_key, &nonce, &chunk)
            .ok_or_else(|| Error::contract("failed to decrypt age payload"))?;
        output.write_all(&plaintext)?;
        if is_final {
            break;
        }
        counter = counter
            .checked_add(1)
            .ok_or_else(|| Error::contract("age payload exceeds maximum chunk count"))?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Cursor;

    fn round_trip(payload: &[u8]) {
        let identity = Identity::generate();
        let recipient = Recipient::parse(&identity.to_public_string()).unwrap();
        let parsed_identity = Identity::parse(&identity.to_secret_string()).unwrap();
        let mut sealed = Vec::new();
        encrypt(&[recipient], &mut Cursor::new(payload), &mut sealed).unwrap();
        assert!(sealed.starts_with(b"age-encryption.org/v1\n"));
        let mut recovered = Vec::new();
        decrypt(
            &[parsed_identity],
            &mut Cursor::new(&sealed),
            &mut recovered,
        )
        .unwrap();
        assert_eq!(recovered, payload);
    }

    #[test]
    fn round_trip_covers_empty_single_boundary_and_multichunk() {
        for size in [0usize, 19, CHUNK_SIZE, CHUNK_SIZE + 1, 200_000] {
            let payload: Vec<u8> = (0..size).map(|i| (i % 251) as u8).collect();
            round_trip(&payload);
        }
    }

    #[test]
    fn multiple_recipients_allow_second_identity_to_decrypt() {
        let first = Identity::generate();
        let second = Identity::generate();
        let r1 = Recipient::parse(&first.to_public_string()).unwrap();
        let r2 = Recipient::parse(&second.to_public_string()).unwrap();
        let mut sealed = Vec::new();
        encrypt(&[r1, r2], &mut Cursor::new(b"shared-secret"), &mut sealed).unwrap();
        let mut recovered = Vec::new();
        decrypt(&[second], &mut Cursor::new(&sealed), &mut recovered).unwrap();
        assert_eq!(recovered, b"shared-secret");
    }

    #[test]
    fn wrong_identity_and_tampering_are_rejected() {
        let identity = Identity::generate();
        let wrong = Identity::generate();
        let recipient = Recipient::parse(&identity.to_public_string()).unwrap();
        let mut sealed = Vec::new();
        encrypt(&[recipient], &mut Cursor::new(b"important"), &mut sealed).unwrap();

        let err = decrypt(&[wrong], &mut Cursor::new(&sealed), &mut Vec::new()).unwrap_err();
        assert!(err.to_string().contains("no identity matched"), "{err}");

        let mut tampered = sealed.clone();
        let last = tampered.len() - 1;
        tampered[last] ^= 0x01;
        assert!(decrypt(
            std::slice::from_ref(&identity),
            &mut Cursor::new(&tampered),
            &mut Vec::new()
        )
        .is_err());

        let mut truncated = sealed[..sealed.len() - 5].to_vec();
        assert!(decrypt(
            std::slice::from_ref(&identity),
            &mut Cursor::new(&truncated),
            &mut Vec::new()
        )
        .is_err());
        truncated.clear();
        assert!(decrypt(
            std::slice::from_ref(&identity),
            &mut Cursor::new(&truncated),
            &mut Vec::new()
        )
        .is_err());

        let mac_pos = sealed.windows(4).position(|w| w == b"--- ").unwrap() + 5;
        let mut bad_mac = sealed;
        bad_mac[mac_pos] = if bad_mac[mac_pos] == b'A' { b'B' } else { b'A' };
        let err = decrypt(&[identity], &mut Cursor::new(&bad_mac), &mut Vec::new()).unwrap_err();
        assert!(err.to_string().contains("MAC"), "{err}");
    }

    #[test]
    fn rejects_unexpected_empty_final_chunk_after_full_chunk() {
        let identity = Identity::generate();
        let recipient = Recipient::parse(&identity.to_public_string()).unwrap();
        let mut sealed = Vec::new();
        let payload = vec![7u8; CHUNK_SIZE];
        encrypt(&[recipient], &mut Cursor::new(&payload), &mut sealed).unwrap();
        // Append an extra 16 bytes so parser sees chunk 0 as non-final and chunk 1 as empty final.
        sealed.extend_from_slice(&[0u8; TAG_SIZE]);
        assert!(decrypt(&[identity], &mut Cursor::new(&sealed), &mut Vec::new()).is_err());
    }

    #[test]
    fn rejects_invalid_bech32_keys() {
        let id = Identity::generate();
        let pub_s = id.to_public_string();
        assert!(Recipient::parse(&pub_s.to_ascii_uppercase()).is_err());
        assert!(Recipient::parse(&id.to_secret_string()).is_err());
        let mut bad_pub = pub_s.into_bytes();
        let last = bad_pub.len() - 1;
        bad_pub[last] = if bad_pub[last] == b'q' { b'p' } else { b'q' };
        assert!(Recipient::parse(&String::from_utf8(bad_pub).unwrap()).is_err());

        let sec_s = id.to_secret_string();
        assert!(Identity::parse(&sec_s.to_ascii_lowercase()).is_err());
        assert!(Identity::parse(&id.to_public_string()).is_err());
    }

    #[test]
    fn decrypts_vector_encrypted_by_go_age_v1_3_2() {
        use base64::engine::general_purpose::STANDARD;
        let identity = Identity::parse(
            "AGE-SECRET-KEY-1R7G7V8J5PZHXRESCP9GP8TMW2A3QJAKNL02P8L7SX92PMEAAEQHQ5EH0U8",
        )
        .unwrap();
        let ciphertext = STANDARD
            .decode(
                "YWdlLWVuY3J5cHRpb24ub3JnL3YxCi0+IFgyNTUxOSAydm9CZ3RzVHpDVkZ3RERhQ1pJdGh0Sk4vd3RIOWtEZ1J3U0Jjc0FBMDFrClFNcUN5Skl6K1ByMHZKeW1zQmxLMURyYlF3MUMxZWZuSjNBdE12bFFWU3cKLS0tIGl1UlU2UDZXbS9aTnpZOElIbEpRQzFRRUs1S0xkdEFyOVF2Q0xESHRKdDQKIJMcMQKhVg82H1W8S5uoMXanOFbtD5TyfPylZPJgyHRmtzHMQqMql6bxTY3hlCWbMh3P4za8QPTJrPimMoJubPy3bpiY",
            )
            .unwrap();
        let mut recovered = Vec::new();
        decrypt(&[identity], &mut Cursor::new(&ciphertext), &mut recovered).unwrap();
        assert_eq!(recovered, b"kcontrol-go-age-v1.3.2-interop-vector");
    }
}
