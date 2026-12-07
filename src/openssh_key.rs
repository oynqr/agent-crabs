use crate::armor;
use crate::composite::mldsa44_ed25519::Mldsa44Ed25519Seed;
use crate::composite::mldsa87_p384::{self, Mldsa87P384Secret};
use crate::composite::{self};
use crate::key::{self, PublicKey};
use crate::wire::{FormatError, Reader};

const ARMOR_LABEL: &str = "OPENSSH PRIVATE KEY";
const MAGIC: &[u8] = b"openssh-key-v1\0";
const NONE: &str = "none";
const UNENCRYPTED_BLOCK_SIZE: usize = 8;

const NOT_OPENSSH: FormatError = FormatError("the file isn't an OpenSSH private key");
const ENCRYPTED: FormatError =
    FormatError("the private key is encrypted. Remove the passphrase with ssh-keygen -p first");
const NOT_ONE_KEY: FormatError = FormatError("the file must have exactly one key");
const CHECK_MISMATCH: FormatError = FormatError("the private key check values aren't equal");
const PUBLIC_MISMATCH: FormatError =
    FormatError("the public key doesn't agree with the private key");
const BAD_PADDING: FormatError = FormatError("the private key padding isn't correct");
const UNSUPPORTED: FormatError = FormatError("this private key type isn't supported");
const BAD_PRIVATE_KEY: FormatError = FormatError("the private key isn't valid");

#[derive(Debug)]
pub enum PrivateKey {
    MlDsa44Ed25519(Mldsa44Ed25519Seed),
    MlDsa87P384(Mldsa87P384Secret),
    SkEd25519 {
        application: Box<str>,
        flags: u8,
        key_handle: Box<[u8]>,
    },
}

#[derive(Debug)]
pub struct PrivateKeyFile {
    pub public_key: PublicKey,
    pub private_key: PrivateKey,
    pub comment: String,
}

pub fn parse(text: &str) -> Result<PrivateKeyFile, FormatError> {
    let data = armor::decode(text, ARMOR_LABEL)?;
    let mut reader = Reader::new(&data);
    if reader.bytes(MAGIC.len()).ok() != Some(MAGIC) {
        return Err(NOT_OPENSSH);
    }
    let cipher = reader.str()?;
    let kdf = reader.str()?;
    let kdf_options = reader.string()?;
    if cipher != NONE || kdf != NONE || !kdf_options.is_empty() {
        return Err(ENCRYPTED);
    }
    if reader.u32()? != 1 {
        return Err(NOT_ONE_KEY);
    }
    let public_key = PublicKey::from_blob(reader.string()?)?;
    let private_section = reader.string()?;
    reader.finish()?;
    if private_section.len() % UNENCRYPTED_BLOCK_SIZE != 0 {
        return Err(BAD_PADDING);
    }

    let mut reader = Reader::new(private_section);
    if reader.u32()? != reader.u32()? {
        return Err(CHECK_MISMATCH);
    }
    let private_key = read_private_key(&mut reader, &public_key)?;
    let comment = String::from_utf8_lossy(reader.text_bytes()?).into_owned();
    check_padding(reader.remaining())?;
    Ok(PrivateKeyFile {
        public_key,
        private_key,
        comment,
    })
}

fn read_private_key(
    reader: &mut Reader<'_>,
    public_key: &PublicKey,
) -> Result<PrivateKey, FormatError> {
    let algorithm = reader.str()?;
    if algorithm != public_key.algorithm() {
        return Err(PUBLIC_MISMATCH);
    }
    match public_key {
        PublicKey::MlDsa44Ed25519(expected) => {
            let public =
                reader.fixed_string::<{ composite::mldsa44_ed25519::PUBLIC_KEY_LENGTH }>()?;
            let seed = Mldsa44Ed25519Seed::from_bytes(reader.fixed_string()?);
            if public != expected.as_bytes() || seed.public_key() != *expected {
                return Err(PUBLIC_MISMATCH);
            }
            Ok(PrivateKey::MlDsa44Ed25519(seed))
        }
        PublicKey::MlDsa87P384(expected) => {
            let public = reader.fixed_string::<{ mldsa87_p384::PUBLIC_KEY_LENGTH }>()?;
            if public != expected.as_bytes() {
                return Err(PUBLIC_MISMATCH);
            }
            let secret =
                Mldsa87P384Secret::from_openssh(reader.string()?).map_err(|_| BAD_PRIVATE_KEY)?;
            if secret.public_key() != *expected {
                return Err(PUBLIC_MISMATCH);
            }
            Ok(PrivateKey::MlDsa87P384(secret))
        }
        PublicKey::SkEd25519 { key, application } => {
            let private_public = reader.fixed_string::<{ key::ED25519_PUBLIC_KEY_LENGTH }>()?;
            let private_application = reader.str()?;
            let flags = reader.u8()?;
            let key_handle = reader.string()?.into();
            reader.string()?;
            if private_public != key || private_application != &**application {
                return Err(PUBLIC_MISMATCH);
            }
            Ok(PrivateKey::SkEd25519 {
                application: application.clone(),
                flags,
                key_handle,
            })
        }
        PublicKey::Ed25519(_) | PublicKey::Certificate(_) => Err(UNSUPPORTED),
    }
}

fn check_padding(padding: &[u8]) -> Result<(), FormatError> {
    let expected = (1..=u8::MAX).take(padding.len());
    if padding.len() < UNENCRYPTED_BLOCK_SIZE && padding.iter().copied().eq(expected) {
        Ok(())
    } else {
        Err(BAD_PADDING)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::wire::Writer;

    struct Builder {
        cipher: &'static str,
        check: [u32; 2],
        keys: u32,
        padding_offset: u8,
    }

    impl Default for Builder {
        fn default() -> Self {
            Self {
                cipher: NONE,
                check: [0x1234_5678, 0x1234_5678],
                keys: 1,
                padding_offset: 0,
            }
        }
    }

    impl Builder {
        fn build(&self, public_key: &PublicKey, private_fields: &[u8], comment: &str) -> String {
            let mut private = Vec::new();
            private.put_u32(self.check[0]);
            private.put_u32(self.check[1]);
            private.put_str(public_key.algorithm());
            private.put_bytes(private_fields);
            private.put_str(comment);
            let mut padding = 1;
            while private.len() % UNENCRYPTED_BLOCK_SIZE != 0 {
                private.push(padding + self.padding_offset);
                padding += 1;
            }
            let mut data = Vec::new();
            data.put_bytes(MAGIC);
            data.put_str(self.cipher);
            data.put_str(NONE);
            data.put_string(&[]);
            data.put_u32(self.keys);
            data.put_string(&public_key.to_blob());
            data.put_string(&private);
            armor::encode(&data, ARMOR_LABEL)
        }
    }

    fn composite_fields(seed: &Mldsa44Ed25519Seed) -> Vec<u8> {
        let mut fields = Vec::new();
        fields.put_string(seed.public_key().as_bytes());
        fields.put_string(seed.as_bytes());
        fields
    }

    fn sk_fields(key: &[u8; 32], application: &str) -> Vec<u8> {
        let mut fields = Vec::new();
        fields.put_string(key);
        fields.put_str(application);
        fields.put_u8(1);
        fields.put_string(b"handle");
        fields.put_string(&[]);
        fields
    }

    #[test]
    fn composite_key_is_parsed() {
        let seed = Mldsa44Ed25519Seed::generate().unwrap();
        let public_key = PublicKey::MlDsa44Ed25519(seed.public_key());
        let text = Builder::default().build(&public_key, &composite_fields(&seed), "user@host");
        let file = parse(&text).unwrap();
        assert_eq!(file.public_key, public_key);
        assert_eq!(file.comment, "user@host");
        let PrivateKey::MlDsa44Ed25519(parsed) = file.private_key else {
            panic!("the key is not a composite key");
        };
        assert_eq!(parsed.as_bytes(), seed.as_bytes());
    }

    fn mldsa87_p384_fields(
        public_key: &mldsa87_p384::Mldsa87P384PublicKey,
        secret: &Mldsa87P384Secret,
    ) -> Vec<u8> {
        let (seed, scalar) = secret
            .as_bytes()
            .split_at(mldsa87_p384::MLDSA87_SEED_LENGTH);
        let mut private = seed.to_vec();
        private.put_mpint(scalar);
        let mut fields = Vec::new();
        fields.put_string(public_key.as_bytes());
        fields.put_string(&private);
        fields
    }

    #[test]
    fn mldsa87_p384_key_is_parsed() {
        let secret = Mldsa87P384Secret::generate().unwrap();
        let public_key = PublicKey::MlDsa87P384(secret.public_key());
        let text = Builder::default().build(
            &public_key,
            &mldsa87_p384_fields(&secret.public_key(), &secret),
            "user@host",
        );
        let file = parse(&text).unwrap();
        assert_eq!(file.public_key, public_key);
        assert_eq!(file.comment, "user@host");
        let PrivateKey::MlDsa87P384(parsed) = file.private_key else {
            panic!("the key is not an ML-DSA-87 and P-384 key");
        };
        assert_eq!(parsed.as_bytes(), secret.as_bytes());
    }

    #[test]
    fn mldsa87_p384_key_of_another_public_key_is_refused() {
        let secret = Mldsa87P384Secret::generate().unwrap();
        let other_key = Mldsa87P384Secret::generate().unwrap().public_key();
        let fields = mldsa87_p384_fields(&other_key, &secret);
        let text = Builder::default().build(&PublicKey::MlDsa87P384(other_key), &fields, "");
        assert_eq!(parse(&text).err(), Some(PUBLIC_MISMATCH));
    }

    #[test]
    fn sk_key_is_parsed() {
        let public_key = PublicKey::SkEd25519 {
            key: [3; 32],
            application: "ssh:".into(),
        };
        let text = Builder::default().build(&public_key, &sk_fields(&[3; 32], "ssh:"), "");
        let file = parse(&text).unwrap();
        assert_eq!(file.public_key, public_key);
        let PrivateKey::SkEd25519 {
            application,
            flags,
            key_handle,
        } = file.private_key
        else {
            panic!("the key is not an sk key");
        };
        assert_eq!(&*application, "ssh:");
        assert_eq!(flags, 1);
        assert_eq!(&*key_handle, b"handle");
    }

    #[test]
    fn encrypted_key_is_an_error() {
        let seed = Mldsa44Ed25519Seed::generate().unwrap();
        let public_key = PublicKey::MlDsa44Ed25519(seed.public_key());
        let builder = Builder {
            cipher: "aes256-ctr",
            ..Builder::default()
        };
        let text = builder.build(&public_key, &composite_fields(&seed), "");
        assert_eq!(parse(&text).unwrap_err(), ENCRYPTED);
    }

    #[test]
    fn check_mismatch_is_an_error() {
        let seed = Mldsa44Ed25519Seed::generate().unwrap();
        let public_key = PublicKey::MlDsa44Ed25519(seed.public_key());
        let builder = Builder {
            check: [1, 2],
            ..Builder::default()
        };
        let text = builder.build(&public_key, &composite_fields(&seed), "");
        assert_eq!(parse(&text).unwrap_err(), CHECK_MISMATCH);
    }

    #[test]
    fn two_keys_are_an_error() {
        let seed = Mldsa44Ed25519Seed::generate().unwrap();
        let public_key = PublicKey::MlDsa44Ed25519(seed.public_key());
        let builder = Builder {
            keys: 2,
            ..Builder::default()
        };
        let text = builder.build(&public_key, &composite_fields(&seed), "");
        assert_eq!(parse(&text).unwrap_err(), NOT_ONE_KEY);
    }

    #[test]
    fn bad_padding_is_an_error() {
        let seed = Mldsa44Ed25519Seed::generate().unwrap();
        let public_key = PublicKey::MlDsa44Ed25519(seed.public_key());
        let builder = Builder {
            padding_offset: 1,
            ..Builder::default()
        };
        let text = builder.build(&public_key, &composite_fields(&seed), "c");
        assert_eq!(parse(&text).unwrap_err(), BAD_PADDING);
    }

    #[test]
    fn seed_of_another_key_is_an_error() {
        let seed = Mldsa44Ed25519Seed::generate().unwrap();
        let other = Mldsa44Ed25519Seed::generate().unwrap();
        let public_key = PublicKey::MlDsa44Ed25519(seed.public_key());
        let mut fields = Vec::new();
        fields.put_string(seed.public_key().as_bytes());
        fields.put_string(other.as_bytes());
        let text = Builder::default().build(&public_key, &fields, "");
        assert_eq!(parse(&text).unwrap_err(), PUBLIC_MISMATCH);
    }

    #[test]
    fn sk_application_mismatch_is_an_error() {
        let public_key = PublicKey::SkEd25519 {
            key: [3; 32],
            application: "ssh:".into(),
        };
        let text = Builder::default().build(&public_key, &sk_fields(&[3; 32], "ssh:other"), "");
        assert_eq!(parse(&text).unwrap_err(), PUBLIC_MISMATCH);
    }

    #[test]
    fn ed25519_private_key_is_not_supported() {
        let public_key = PublicKey::Ed25519([5; 32]);
        let mut fields = Vec::new();
        fields.put_string(&[5; 32]);
        fields.put_string(&[0; 64]);
        let text = Builder::default().build(&public_key, &fields, "");
        assert_eq!(parse(&text).unwrap_err(), UNSUPPORTED);
    }

    #[test]
    fn other_armor_is_an_error() {
        assert!(parse("-----BEGIN RSA PRIVATE KEY-----\n-----END RSA PRIVATE KEY-----\n").is_err());
    }
}
