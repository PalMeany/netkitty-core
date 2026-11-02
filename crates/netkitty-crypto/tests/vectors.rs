//! Reproduces `docs/crypto-vectors.json`. Every input comes from that file, so any other
//! implementation can run the same checks. Set `NETKITTY_WRITE_VECTORS=1` to regenerate
//! the outputs after a deliberate change to `crypto.md`.

use std::path::PathBuf;

use netkitty_crypto::{
    AccountKey, CryptoError, KdfParams, MasterKey, RecoveryCode, SecretKey, StretchedKey, VaultKey,
    X25519Keypair, account_key_aad, b64, derive_master_key, internals, item_aad, open, pad,
    pad_tombstone, recovery_wrap_aad, stretch_password, unpad, vault_key_aad, vault_meta_aad,
    x25519_aad,
};
use serde_json::{Map, Value, json};
use uuid::Uuid;

fn vectors_path() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../docs/crypto-vectors.json")
}

fn hex32(value: &Value) -> [u8; 32] {
    hex::decode(value.as_str().unwrap())
        .unwrap()
        .try_into()
        .unwrap()
}

fn text(value: &Value) -> &str {
    value.as_str().unwrap()
}

fn uuid(value: &Value) -> Uuid {
    text(value).parse().unwrap()
}

fn kdf_from(vector: &Value, secret_key: bool) -> KdfParams {
    KdfParams {
        alg: "argon2id".to_owned(),
        m_kib: vector["m_kib"].as_u64().unwrap() as u32,
        t: vector["t"].as_u64().unwrap() as u32,
        p: vector["p"].as_u64().unwrap() as u32,
        salt: hex::decode(text(&vector["salt_hex"])).unwrap(),
        secret_key,
    }
}

/// Computes the `expected` section of a vector from its inputs.
fn compute_kdf(vector: &Value) -> Value {
    let kdf = kdf_from(vector, false);
    let stretched =
        stretch_password(text(&vector["password"]), text(&vector["email"]), &kdf).unwrap();
    json!({
        "argon2_salt_hex": hex::encode(kdf.argon2_salt(text(&vector["email"]))),
        "stretched_key_hex": hex::encode(stretched.expose_secret()),
    })
}

fn compute_master(vector: &Value) -> Value {
    let stretched = StretchedKey::from_bytes(hex32(&vector["stretched_key_hex"]));
    let secret = vector
        .get("secret_key_hex")
        .map(|value| SecretKey::from_bytes(hex32(value)));
    let master = derive_master_key(&stretched, secret.as_ref()).unwrap();
    let mut out = Map::new();
    out.insert(
        "master_key_hex".to_owned(),
        hex::encode(master.expose_secret()).into(),
    );
    out.insert(
        "auth_key_hex".to_owned(),
        hex::encode(master.auth_key().unwrap().expose_secret()).into(),
    );
    out.insert(
        "auth_key_b64".to_owned(),
        master.auth_key().unwrap().to_b64().as_str().into(),
    );
    out.insert(
        "wrap_key_hex".to_owned(),
        hex::encode(master.wrap_key().unwrap().expose_secret()).into(),
    );
    if let Some(secret) = &secret {
        out.insert(
            "secret_key_display".to_owned(),
            secret.to_display_string().as_str().into(),
        );
    }
    Value::Object(out)
}

fn compute_recovery(vector: &Value) -> Value {
    let code = RecoveryCode::from_bytes(hex32(&vector["recovery_code_hex"]));
    let auth = code.recovery_auth().unwrap();
    json!({
        "display": code.to_display_string().as_str(),
        "recovery_key_hex": hex::encode(code.recovery_key().unwrap().expose_secret()),
        "recovery_auth_hex": hex::encode(auth.expose_secret()),
        "recovery_auth_b64": auth.to_b64().as_str(),
        "recovery_auth_sha256_hex": hex::encode(auth.sha256()),
    })
}

fn compute_aad(ids: &Value) -> Value {
    let account = uuid(&ids["account_id"]);
    let vault = uuid(&ids["vault_id"]);
    let item = uuid(&ids["item_id"]);
    json!({
        "account_key": account_key_aad(&account),
        "recovery_wrap": recovery_wrap_aad(&account),
        "x25519": x25519_aad(&account),
        "vault_key": vault_key_aad(&account, &vault),
        "vault_meta": vault_meta_aad(&vault),
        "item": item_aad(&vault, &item),
    })
}

fn compute_envelope(vector: &Value) -> Value {
    let key = hex32(&vector["key_hex"]);
    let nonce: [u8; 24] = hex::decode(text(&vector["nonce_hex"]))
        .unwrap()
        .try_into()
        .unwrap();
    let plaintext = hex::decode(text(&vector["plaintext_hex"])).unwrap();
    let sealed =
        internals::seal_with_nonce(&key, &nonce, text(&vector["aad"]), &plaintext).unwrap();
    json!({ "envelope_hex": hex::encode(&sealed), "envelope_b64": b64::encode(&sealed) })
}

fn compute_padding(vector: &Value) -> Value {
    let len = vector["plaintext_len"].as_u64().unwrap() as usize;
    let fill = u8::try_from(vector["fill_byte"].as_u64().unwrap()).unwrap();
    let plaintext = vec![fill; len];
    let tombstone = vector["tombstone"].as_bool().unwrap_or(false);
    let padded = if tombstone {
        pad_tombstone(&plaintext)
    } else {
        pad(&plaintext)
    };
    json!({
        "padded_len": padded.len(),
        "marker_offset": len,
        "padded_sha256_hex": hex::encode(sha256(&padded)),
    })
}

fn compute_x25519(vector: &Value) -> Value {
    let pair = X25519Keypair::from_private_bytes(hex32(&vector["private_key_hex"]));
    json!({ "public_key_hex": hex::encode(pair.public_bytes()) })
}

fn sha256(bytes: &[u8]) -> [u8; 32] {
    // Reuse the crate's own SHA-256 dependency through a dev-only path.
    use sha2::Digest;
    sha2::Sha256::digest(bytes).into()
}

type Computer = fn(&Value) -> Value;

const SECTIONS: &[(&str, Computer)] = &[
    ("kdf", compute_kdf),
    ("security_modes", compute_master),
    ("recovery", compute_recovery),
    ("envelope", compute_envelope),
    ("padding", compute_padding),
    ("x25519", compute_x25519),
];

#[test]
fn reproduces_published_vectors() {
    let path = vectors_path();
    let mut document: Value =
        serde_json::from_str(&std::fs::read_to_string(&path).unwrap()).unwrap();
    let regenerate = std::env::var_os("NETKITTY_WRITE_VECTORS").is_some();
    let mut checked = 0usize;

    for (section, compute) in SECTIONS {
        for vector in document[*section].as_array_mut().unwrap() {
            let name = vector["name"].as_str().unwrap().to_owned();
            let expected = compute(vector);
            if regenerate {
                vector["expected"] = expected;
            } else {
                assert_eq!(vector["expected"], expected, "{section}: {name}");
            }
            checked += 1;
        }
    }
    let aad = compute_aad(&document["aad"]["ids"]);
    if regenerate {
        document["aad"]["expected"] = aad;
    } else {
        assert_eq!(document["aad"]["expected"], aad);
    }

    if regenerate {
        let mut out = serde_json::to_string_pretty(&document).unwrap();
        out.push('\n');
        std::fs::write(&path, out).unwrap();
    }
    assert!(checked >= 12, "only {checked} vectors found");
}

/// The published envelopes must also decrypt through the public API, and the chain from
/// `wrap_key` down to an item must hold together.
#[test]
fn published_envelopes_open_and_hierarchy_chain_holds() {
    let document: Value =
        serde_json::from_str(&std::fs::read_to_string(vectors_path()).unwrap()).unwrap();
    for vector in document["envelope"].as_array().unwrap() {
        let key = hex32(&vector["key_hex"]);
        let sealed = b64::decode(text(&vector["expected"]["envelope_b64"])).unwrap();
        let plaintext = open(&key, text(&vector["aad"]), &sealed).unwrap();
        assert_eq!(
            hex::encode(plaintext.as_slice()),
            text(&vector["plaintext_hex"])
        );
    }

    let chain = &document["hierarchy"];
    let ids = &document["aad"]["ids"];
    let account = uuid(&ids["account_id"]);
    let vault = uuid(&ids["vault_id"]);
    let item = uuid(&ids["item_id"]);
    let wrap = MasterKey::from_bytes(hex32(&chain["master_key_hex"]))
        .wrap_key()
        .unwrap();
    let account_key = wrap
        .unwrap_account_key(
            &account,
            &b64::decode(text(&chain["wrapped_account_key"])).unwrap(),
        )
        .unwrap();
    let vault_key = account_key
        .unwrap_vault_key(
            &account,
            &vault,
            &b64::decode(text(&chain["wrapped_vault_key"])).unwrap(),
        )
        .unwrap();
    let opened = vault_key
        .open_item(
            &vault,
            &item,
            &b64::decode(text(&chain["item_envelope"])).unwrap(),
        )
        .unwrap();
    assert_eq!(
        std::str::from_utf8(&opened).unwrap(),
        text(&chain["item_plaintext"])
    );
    let meta = vault_key
        .open_meta(&vault, &b64::decode(text(&chain["meta_envelope"])).unwrap())
        .unwrap();
    assert_eq!(
        std::str::from_utf8(&meta).unwrap(),
        text(&chain["meta_plaintext"])
    );

    let recovery = RecoveryCode::from_bytes(hex32(&chain["recovery_code_hex"]));
    let recovered = recovery
        .recovery_key()
        .unwrap()
        .unwrap_account_key(
            &account,
            &b64::decode(text(&chain["recovery_wrapped_account_key"])).unwrap(),
        )
        .unwrap();
    assert_eq!(recovered.expose_secret(), account_key.expose_secret());
    let pair = account_key
        .unwrap_x25519(
            &account,
            &b64::decode(text(&chain["wrapped_private_key"])).unwrap(),
        )
        .unwrap();
    assert_eq!(
        hex::encode(pair.public_bytes()),
        text(&chain["public_key_hex"])
    );
}

/// Writes the fixed `hierarchy` section with fixed nonces. Run once by hand with
/// `NETKITTY_WRITE_VECTORS=1 cargo test -p netkitty-crypto --test vectors -- --ignored`.
#[test]
#[ignore = "only regenerates docs/crypto-vectors.json"]
fn write_hierarchy_section() {
    let path = vectors_path();
    let mut document: Value =
        serde_json::from_str(&std::fs::read_to_string(&path).unwrap()).unwrap();
    let ids = document["aad"]["ids"].clone();
    let account = uuid(&ids["account_id"]);
    let vault = uuid(&ids["vault_id"]);
    let item = uuid(&ids["item_id"]);
    let chain = document["hierarchy"].as_object_mut().unwrap();

    let master = MasterKey::from_bytes(hex32(&chain["master_key_hex"]));
    let wrap = master.wrap_key().unwrap();
    let account_key = AccountKey::from_bytes(hex32(&chain["account_key_hex"]));
    let vault_key = VaultKey::from_bytes(hex32(&chain["vault_key_hex"]));
    let recovery = RecoveryCode::from_bytes(hex32(&chain["recovery_code_hex"]));
    let pair = X25519Keypair::from_private_bytes(hex32(&chain["x25519_private_key_hex"]));
    let nonce = |fill: u8| [fill; 24];
    let seal = |key: &[u8; 32], fill, aad: String, plaintext: &[u8]| {
        b64::encode(internals::seal_with_nonce(key, &nonce(fill), &aad, plaintext).unwrap())
    };

    let wrapped_account_key = seal(
        wrap.expose_secret(),
        0x01,
        account_key_aad(&account),
        account_key.expose_secret(),
    );
    let recovery_wrapped = seal(
        recovery.recovery_key().unwrap().expose_secret(),
        0x02,
        recovery_wrap_aad(&account),
        account_key.expose_secret(),
    );
    let wrapped_vault_key = seal(
        account_key.expose_secret(),
        0x03,
        vault_key_aad(&account, &vault),
        vault_key.expose_secret(),
    );
    let wrapped_private_key = seal(
        account_key.expose_secret(),
        0x04,
        x25519_aad(&account),
        &hex32(&chain["x25519_private_key_hex"]),
    );
    let item_plaintext = chain["item_plaintext"].as_str().unwrap().to_owned();
    let meta_plaintext = chain["meta_plaintext"].as_str().unwrap().to_owned();
    let item_envelope = seal(
        vault_key.expose_secret(),
        0x05,
        item_aad(&vault, &item),
        &pad(item_plaintext.as_bytes()),
    );
    let meta_envelope = seal(
        vault_key.expose_secret(),
        0x06,
        vault_meta_aad(&vault),
        meta_plaintext.as_bytes(),
    );

    chain.insert("wrapped_account_key".to_owned(), wrapped_account_key.into());
    chain.insert(
        "recovery_wrapped_account_key".to_owned(),
        recovery_wrapped.into(),
    );
    chain.insert("wrapped_vault_key".to_owned(), wrapped_vault_key.into());
    chain.insert("wrapped_private_key".to_owned(), wrapped_private_key.into());
    chain.insert("item_envelope".to_owned(), item_envelope.into());
    chain.insert("meta_envelope".to_owned(), meta_envelope.into());
    chain.insert(
        "public_key_hex".to_owned(),
        hex::encode(pair.public_bytes()).into(),
    );

    let mut out = serde_json::to_string_pretty(&document).unwrap();
    out.push('\n');
    std::fs::write(&path, out).unwrap();
}

#[test]
fn malformed_padding_vectors_are_rejected() {
    let document: Value =
        serde_json::from_str(&std::fs::read_to_string(vectors_path()).unwrap()).unwrap();
    for vector in document["padding_invalid"].as_array().unwrap() {
        let padded = hex::decode(text(&vector["padded_hex"])).unwrap();
        assert_eq!(
            unpad(&padded),
            Err(CryptoError::BadPadding),
            "{}",
            vector["name"]
        );
    }
}
