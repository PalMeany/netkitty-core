//! Runs in Node through wasm-bindgen-test. See `scripts/test-wasm.sh`.

#![cfg(target_arch = "wasm32")]

use std::cell::RefCell;
use std::rc::Rc;
use std::sync::Arc;

use js_sys::{Array, JSON, Reflect, Uint8Array};
use netkitty_crypto::{b64, internals};
use netkitty_sync::LiveTransport;
use netkitty_sync::ServerUrl;
use netkitty_sync::testing::FakeServer;
use netkitty_wasm::*;
use serde_json::{Value, json};
use wasm_bindgen::prelude::Closure;
use wasm_bindgen::{JsCast, JsValue};
use wasm_bindgen_test::*;

const NEW_PASSPHRASE: &str = "an entirely different passphrase";
const PASSWORD: &str = "correct horse battery staple";

fn js(value: Value) -> JsValue {
    JSON::parse(&value.to_string()).unwrap()
}

fn json_of(value: &JsValue) -> Value {
    let text: String = JSON::stringify(value).unwrap().into();
    serde_json::from_str(&text).unwrap()
}

fn code_of(error: &JsValue) -> String {
    Reflect::get(error, &"code".into())
        .unwrap()
        .as_string()
        .unwrap()
}

fn vectors() -> Value {
    serde_json::from_str(include_str!("../../../docs/crypto-vectors.json")).unwrap()
}

fn hex_bytes(text: &Value) -> Vec<u8> {
    let text = text.as_str().unwrap();
    (0..text.len())
        .step_by(2)
        .map(|index| u8::from_str_radix(&text[index..index + 2], 16).unwrap())
        .collect()
}

fn hex_of(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}

#[wasm_bindgen_test]
fn kdf_vectors_reproduce_in_wasm() {
    let document = vectors();
    let vector = &document["kdf"][1];
    let salt = hex_bytes(&vector["salt_hex"]);
    let kdf = netkitty_crypto::KdfParams {
        alg: "argon2id".to_owned(),
        m_kib: vector["m_kib"].as_u64().unwrap() as u32,
        t: vector["t"].as_u64().unwrap() as u32,
        p: vector["p"].as_u64().unwrap() as u32,
        salt,
        secret_key: false,
    };
    let stretched = netkitty_crypto::stretch_password(
        vector["password"].as_str().unwrap(),
        vector["email"].as_str().unwrap(),
        &kdf,
    )
    .unwrap();
    assert_eq!(
        hex_of(stretched.expose_secret()),
        vector["expected"]["stretched_key_hex"].as_str().unwrap()
    );
}

#[wasm_bindgen_test]
fn auth_key_and_envelope_vectors_reproduce_through_the_js_surface() {
    let document = vectors();
    let mode = &document["security_modes"][0];
    let master = hex_bytes(&mode["expected"]["master_key_hex"]);
    assert_eq!(
        auth_key_from_master(&master).unwrap(),
        mode["expected"]["auth_key_b64"].as_str().unwrap()
    );

    for vector in document["envelope"].as_array().unwrap() {
        let sealed = b64::decode(vector["expected"]["envelope_b64"].as_str().unwrap()).unwrap();
        let key = hex_bytes(&vector["key_hex"]);
        let aad = vector["aad"].as_str().unwrap();
        let opened = open_envelope(&key, aad, &sealed).unwrap().to_vec();
        assert_eq!(hex_of(&opened), vector["plaintext_hex"].as_str().unwrap());
        let nonce: [u8; 24] = hex_bytes(&vector["nonce_hex"]).try_into().unwrap();
        let key: [u8; 32] = key.try_into().unwrap();
        assert_eq!(
            internals::seal_with_nonce(&key, &nonce, aad, &opened).unwrap(),
            sealed
        );
    }

    let code = &document["recovery"][0];
    assert_eq!(
        recovery_auth(code["expected"]["display"].as_str().unwrap()).unwrap(),
        code["expected"]["recovery_auth_b64"].as_str().unwrap()
    );
}

#[wasm_bindgen_test]
fn random_sources_work_in_wasm() {
    assert_ne!(
        generate_recovery_code().unwrap(),
        generate_recovery_code().unwrap()
    );
    let key = generate_secret_key().unwrap();
    assert!(key.starts_with("NK1-") && is_valid_secret_key(&key));
    let sealed = seal_envelope(&[7; 32], "aad", b"hello").unwrap();
    assert_eq!(sealed.to_vec()[0], 1);
    assert_eq!(
        open_envelope(&[7; 32], "aad", &sealed.to_vec())
            .unwrap()
            .to_vec(),
        b"hello"
    );
    let error = open_envelope(&[7; 32], "other", &sealed.to_vec()).unwrap_err();
    assert_eq!(code_of(&error), "decrypt_failed");
}

#[wasm_bindgen_test]
fn kdf_bounds_are_enforced_at_the_surface() {
    let good = default_kdf(false).unwrap();
    validate_kdf(good).unwrap();
    let weak = js(json!({
        "alg": "argon2id", "m_kib": 8, "t": 1, "p": 1,
        "salt": "AAAAAAAAAAAAAAAAAAAAAA", "secret_key": false,
    }));
    assert_eq!(
        code_of(&validate_kdf(weak.clone()).unwrap_err()),
        "kdf_rejected"
    );
    assert_eq!(
        code_of(&derive_auth_key(PASSWORD.to_owned(), "user@example.com", weak, None).unwrap_err()),
        "kdf_rejected"
    );
    let flagged = js(json!({
        "alg": "argon2id", "m_kib": 65536, "t": 3, "p": 1,
        "salt": "AAAAAAAAAAAAAAAAAAAAAA", "secret_key": true,
    }));
    assert_eq!(
        code_of(
            &derive_auth_key(PASSWORD.to_owned(), "user@example.com", flagged, None).unwrap_err()
        ),
        "secret_key_required"
    );
}

#[wasm_bindgen_test]
fn padding_and_passwords() {
    assert_eq!(pad_plaintext(b"abc").to_vec().len(), 5888);
    assert_eq!(
        unpad_plaintext(&pad_plaintext(b"abc").to_vec())
            .unwrap()
            .to_vec(),
        b"abc"
    );
    assert_eq!(
        code_of(&unpad_plaintext(&[0u8; 256]).unwrap_err()),
        "bad_padding"
    );
    assert_eq!(
        code_of(&check_password_strength("short".to_owned()).unwrap_err()),
        "weak_password"
    );
    for weak in ["1234567890", "password123", "qwertyuiop", "Password1!"] {
        assert_eq!(
            code_of(&check_password_strength(weak.to_owned()).unwrap_err()),
            "weak_password"
        );
    }
    check_password_strength("correct horse battery staple".to_owned()).unwrap();
}

#[wasm_bindgen_test]
fn model_round_trips_and_visibility() {
    let document = json!({
        "schema": 2, "kind": "teleporter",
        "hlc": { "wall_ms": 5, "counter": 1, "device": "d" },
        "deleted": false, "data": { "to": "mars" }, "future": [1, 2],
    });
    assert_eq!(
        json_of(&round_trip_item(js(document.clone())).unwrap()),
        document
    );
    assert_eq!(item_visibility(js(document)).unwrap(), "hidden");

    let host = json!({
        "schema": 2, "kind": "host", "deleted": false,
        "hlc": { "wall_ms": 5, "counter": 1, "device": "d" },
        "data": { "label": "x", "address": "y" },
    });
    assert_eq!(item_visibility(js(host)).unwrap(), "read_only");

    let filled = validate_item_data("host", js(json!({ "label": "x", "address": "y" }))).unwrap();
    assert_eq!(json_of(&filled)["port"], 22);
    assert!(validate_item_data("host", js(json!({ "label": "x" }))).is_err());
}

#[wasm_bindgen_test]
fn hlc_helpers_follow_the_spec() {
    let later = js(json!({ "wall_ms": 100, "counter": 0, "device": "a" }));
    let earlier = js(json!({ "wall_ms": 99, "counter": 9, "device": "z" }));
    assert_eq!(compare_hlc(later.clone(), earlier).unwrap(), 1);
    let next = json_of(&next_hlc("b", later, 50.0).unwrap());
    assert_eq!(next, json!({ "wall_ms": 100, "counter": 1, "device": "b" }));
}

#[wasm_bindgen_test]
fn server_urls() {
    assert_eq!(default_server_url(), "https://api.netkitty.dev");
    assert_eq!(
        normalize_server_url("https://sync.example.com/").unwrap(),
        "https://sync.example.com"
    );
    assert_eq!(
        code_of(&normalize_server_url("http://sync.example.com").unwrap_err()),
        "invalid_server_url"
    );
}

fn client(fake: &FakeServer, name: &str) -> NetKittyClient {
    NetKittyClient::with_transports(
        ServerUrl::parse("https://fake.test").unwrap(),
        Arc::new(fake.clone()),
        Arc::new(fake.live()),
        name.to_owned(),
    )
}

fn labels(items: &Array) -> Vec<String> {
    items
        .iter()
        .map(|item| json_of(&item)["data"]["label"].as_str().unwrap().to_owned())
        .collect()
}

#[wasm_bindgen_test]
async fn full_flow_two_clients_edit_delete_lock() {
    let fake = FakeServer::new();
    let email = "web@example.com";
    let first = client(&fake, "tab one");
    assert_eq!(
        code_of(&first.items(None, None).unwrap_err()),
        "locked",
        "nothing is readable before sign-in"
    );

    let info = json_of(&first.instance().await.unwrap());
    assert_eq!(info["registration"], "open");

    let created = register(
        &first,
        email.to_owned(),
        PASSWORD.to_owned(),
        "password".to_owned(),
        None,
    )
    .await
    .unwrap();
    let created = json_of(&created);
    assert!(created["secretKey"].is_null());
    assert_eq!(created["verificationPending"], false);
    first.sync().await.unwrap();

    let id = first
        .create_item(
            "host".to_owned(),
            js(json!({ "label": "web", "address": "192.0.2.1", "future": "kept" })),
        )
        .unwrap();
    assert_eq!(first.pending_count().unwrap(), 1);
    assert_eq!(json_of(&first.sync().await.unwrap())["pushed"], 1);

    let second = client(&fake, "tab two");
    second
        .login(email.to_owned(), PASSWORD.to_owned(), None, None, None)
        .await
        .unwrap();
    assert_eq!(json_of(&second.sync().await.unwrap())["pulled"], 1);
    let items = second.items(Some("host".to_owned()), None).unwrap();
    assert_eq!(labels(&items), ["web"]);

    // Edits through the JS object keep unknown fields.
    let mut data = json_of(&items.get(0))["data"].clone();
    assert_eq!(data["future"], "kept");
    data["label"] = json!("renamed");
    second.update_item(id.clone(), js(data)).unwrap();
    second.sync().await.unwrap();
    first.sync().await.unwrap();
    let item = json_of(&first.get_item(id.clone(), None).unwrap());
    assert_eq!(item["data"]["label"], "renamed");
    assert_eq!(item["data"]["future"], "kept");

    first.delete_item(id.clone()).unwrap();
    first.sync().await.unwrap();
    second.sync().await.unwrap();
    assert!(second.get_item(id, None).unwrap().is_null());
    assert_eq!(second.items(None, None).unwrap().length(), 0);

    let devices = json_of(&first.devices().await.unwrap());
    assert_eq!(devices.as_array().unwrap().len(), 2);
    assert_eq!(json_of(&first.account().await.unwrap())["email"], email);

    first.lock(Some(true)).unwrap();
    assert!(!first.is_unlocked());
    assert_eq!(code_of(&first.items(None, None).unwrap_err()), "locked");
}

#[wasm_bindgen_test]
async fn secret_key_mode_on_the_web_asks_every_time() {
    let fake = FakeServer::new();
    let email = "secret@example.com";
    let first = client(&fake, "one");
    let created = register(
        &first,
        email.to_owned(),
        PASSWORD.to_owned(),
        "password_and_secret_key".to_owned(),
        None,
    )
    .await
    .unwrap();
    let secret_key = json_of(&created)["secretKey"].as_str().unwrap().to_owned();
    first.sync().await.unwrap();

    let second = client(&fake, "two");
    let error = second
        .login(email.to_owned(), PASSWORD.to_owned(), None, None, None)
        .await
        .unwrap_err();
    assert_eq!(code_of(&error), "secret_key_required");
    second
        .login(
            email.to_owned(),
            PASSWORD.to_owned(),
            Some(secret_key),
            None,
            None,
        )
        .await
        .unwrap();
    second.sync().await.unwrap();
}

#[wasm_bindgen_test]
async fn saved_state_keeps_replay_protection_across_sessions() {
    let fake = FakeServer::new();
    let email = "state@example.com";
    let first = client(&fake, "one");
    register(
        &first,
        email.to_owned(),
        PASSWORD.to_owned(),
        "password".to_owned(),
        None,
    )
    .await
    .unwrap();
    first.sync().await.unwrap();
    let id = first
        .create_item(
            "host".to_owned(),
            js(json!({ "label": "version 1", "address": "h" })),
        )
        .unwrap();
    first.sync().await.unwrap();
    let vault = first.vault_id_for_tests().unwrap();
    let uuid: uuid::Uuid = id.parse().unwrap();
    let old = fake.item(&vault, &uuid).unwrap().payload;
    first
        .update_item(
            id.clone(),
            js(json!({ "label": "version 2", "address": "h" })),
        )
        .unwrap();
    first.sync().await.unwrap();

    let state = first.export_state().unwrap();
    assert!(
        !state.contains("version 2"),
        "the snapshot holds no plaintext"
    );
    first.lock(Some(true)).unwrap();

    let second = client(&fake, "one again");
    second
        .login(
            email.to_owned(),
            PASSWORD.to_owned(),
            None,
            Some(state),
            None,
        )
        .await
        .unwrap();
    fake.tamper_item(&vault, &uuid, false, &old);
    let report = json_of(&second.sync().await.unwrap());
    assert_eq!(report["replaysRefused"], 1);
    assert_eq!(
        json_of(&second.get_item(id, None).unwrap())["data"]["label"],
        "version 2"
    );
}

#[wasm_bindgen_test]
async fn recovery_flow() {
    let fake = FakeServer::new();
    let email = "recover@example.com";
    let first = client(&fake, "one");
    let created = register(
        &first,
        email.to_owned(),
        PASSWORD.to_owned(),
        "password".to_owned(),
        None,
    )
    .await
    .unwrap();
    let code = json_of(&created)["recoveryCode"]
        .as_str()
        .unwrap()
        .to_owned();
    first.sync().await.unwrap();
    first
        .create_item("group".to_owned(), js(json!({ "name": "Prod" })))
        .unwrap();
    first.sync().await.unwrap();

    let second = client(&fake, "two");
    second.begin_recovery(email.to_owned(), code).await.unwrap();
    let issued = json_of(
        &second
            .prepare_recovery("a brand new passphrase".to_owned(), "password".to_owned())
            .unwrap(),
    );
    assert!(issued["recoveryCode"].is_string());
    second.complete_recovery().await.unwrap();
    assert_eq!(
        code_of(&second.complete_recovery().await.unwrap_err()),
        "invalid_input"
    );
    second.sync().await.unwrap();
    assert_eq!(
        second
            .items(Some("group".to_owned()), None)
            .unwrap()
            .length(),
        1
    );
}

#[wasm_bindgen_test]
async fn weak_kdf_from_the_server_stops_login() {
    let fake = FakeServer::new();
    fake.override_prelogin(Some(json!({
        "alg": "argon2id", "m_kib": 8, "t": 1, "p": 1,
        "salt": "AAAAAAAAAAAAAAAAAAAAAA", "secret_key": false,
    })));
    let error = client(&fake, "one")
        .login(
            "a@example.com".to_owned(),
            PASSWORD.to_owned(),
            None,
            None,
            None,
        )
        .await
        .unwrap_err();
    assert_eq!(code_of(&error), "kdf_rejected");
    let _ = Uint8Array::new_with_length(0);
    let _: Option<&js_sys::Error> = error.dyn_ref();
}

#[wasm_bindgen_test]
async fn registering_after_sign_out_makes_a_new_account() {
    let fake = FakeServer::new();
    let web = client(&fake, "one");
    let create = |address: &str| {
        register(
            &web,
            address.to_owned(),
            PASSWORD.to_owned(),
            "password".to_owned(),
            None,
        )
    };
    let first = json_of(&create("first@example.com").await.unwrap());
    web.logout().await.unwrap();
    let second = json_of(&create("second@example.com").await.unwrap());
    assert_ne!(first["accountId"], second["accountId"]);
}

async fn account(fake: &FakeServer, email: &str, mode: &str) -> Value {
    let owner = client(fake, "owner");
    let created = register(
        &owner,
        email.to_owned(),
        PASSWORD.to_owned(),
        mode.to_owned(),
        None,
    )
    .await
    .unwrap();
    json_of(&created)
}

fn text(value: &Value) -> Option<String> {
    value.as_str().map(str::to_owned)
}

/// What registering used to return in one go.
async fn register(
    web: &NetKittyClient,
    email: String,
    password: String,
    mode: String,
    invite_code: Option<String>,
) -> Result<JsValue, JsValue> {
    let shown = web.prepare_registration(email, password, mode, invite_code)?;
    let committed = web.complete_registration().await?;
    let pending = js_sys::Reflect::get(&committed, &"verificationPending".into())?;
    js_sys::Reflect::set(&shown, &"verificationPending".into(), &pending)?;
    Ok(shown)
}

fn may_retry(error: &JsValue) -> bool {
    js_sys::Reflect::get(error, &"mayRetry".into())
        .unwrap()
        .is_truthy()
}

const BOTH_MODES: [&str; 2] = ["password", "password_and_secret_key"];
const NEW: &str = "a brand new passphrase";

#[wasm_bindgen_test]
async fn a_lost_recovery_answer_then_a_refused_retry_leaves_what_was_shown_in_force() {
    for mode in BOTH_MODES {
        let fake = FakeServer::new();
        let email = "lost@example.com";
        let created = account(&fake, email, mode).await;

        let web = client(&fake, "recovering");
        web.begin_recovery(email.to_owned(), text(&created["recoveryCode"]).unwrap())
            .await
            .unwrap();
        let shown = json_of(
            &web.prepare_recovery(NEW.to_owned(), mode.to_owned())
                .unwrap(),
        );
        fake.clear_requests();
        fake.lose_response_to("/v1/auth/recover/complete");

        let error = web.complete_recovery().await.unwrap_err();
        assert_eq!(code_of(&error), "credential_change_unknown");
        assert!(may_retry(&error));
        assert!(!web.is_unlocked());
        let error = web
            .prepare_recovery("other".to_owned(), mode.to_owned())
            .unwrap_err();
        assert_eq!(code_of(&error), "credential_change_unknown");

        let error = web.complete_recovery().await.unwrap_err();
        assert_eq!(code_of(&error), "credential_change_unknown");
        assert!(!may_retry(&error));
        let bodies: Vec<String> = fake
            .requests()
            .into_iter()
            .filter(|request| request.path.ends_with("/v1/auth/recover/complete"))
            .map(|request| request.body)
            .collect();
        assert_eq!(bodies.len(), 2);
        assert_eq!(bodies[0], bodies[1], "the same material, byte for byte");

        web.login(
            email.to_owned(),
            NEW.to_owned(),
            text(&shown["secretKey"]),
            None,
            None,
        )
        .await
        .unwrap();
        assert!(web.is_unlocked());
        client(&fake, "later")
            .begin_recovery(email.to_owned(), text(&shown["recoveryCode"]).unwrap())
            .await
            .unwrap();
    }
}

#[wasm_bindgen_test]
async fn a_recovery_that_never_arrived_goes_through_on_the_retry_with_the_same_secrets() {
    for mode in BOTH_MODES {
        let fake = FakeServer::new();
        let email = "never@example.com";
        let created = account(&fake, email, mode).await;

        let web = client(&fake, "recovering");
        web.begin_recovery(email.to_owned(), text(&created["recoveryCode"]).unwrap())
            .await
            .unwrap();
        let shown = json_of(
            &web.prepare_recovery(NEW.to_owned(), mode.to_owned())
                .unwrap(),
        );
        fake.lose_request_to("/v1/auth/recover/complete");

        let error = web.complete_recovery().await.unwrap_err();
        assert_eq!(code_of(&error), "credential_change_unknown");
        assert!(may_retry(&error));
        web.complete_recovery().await.unwrap();
        assert!(web.is_unlocked());

        client(&fake, "fresh")
            .login(
                email.to_owned(),
                NEW.to_owned(),
                text(&shown["secretKey"]),
                None,
                None,
            )
            .await
            .unwrap();
    }
}

#[wasm_bindgen_test]
async fn preparing_a_recovery_sends_nothing() {
    let fake = FakeServer::new();
    let email = "prepared@example.com";
    let created = account(&fake, email, "password").await;
    let code = text(&created["recoveryCode"]).unwrap();

    let web = client(&fake, "recovering");
    web.begin_recovery(email.to_owned(), code.clone())
        .await
        .unwrap();
    fake.clear_requests();
    web.prepare_recovery("a brand new passphrase".to_owned(), "password".to_owned())
        .unwrap();
    assert!(fake.requests().is_empty());
    client(&fake, "again")
        .begin_recovery(email.to_owned(), code)
        .await
        .unwrap();
}

#[wasm_bindgen_test]
async fn recovering_another_account_stops_while_a_session_is_open() {
    let fake = FakeServer::new();
    let owner = "owner@example.com";
    let created = account(&fake, owner, "password").await;
    let web = client(&fake, "signed in");
    register(
        &web,
        "other@example.com".to_owned(),
        PASSWORD.to_owned(),
        "password".to_owned(),
        None,
    )
    .await
    .unwrap();
    let code = text(&created["recoveryCode"]).unwrap();

    let error = web
        .begin_recovery(owner.to_owned(), code.clone())
        .await
        .unwrap_err();
    assert_eq!(code_of(&error), "local_vault_exists");

    web.lock(Some(true)).unwrap();
    web.begin_recovery(owner.to_owned(), code).await.unwrap();
}

#[wasm_bindgen_test]
async fn a_lost_answer_to_a_password_change_then_a_refused_retry_keeps_the_new_key() {
    let fake = FakeServer::new();
    let email = "change@example.com";
    let web = client(&fake, "one");
    register(
        &web,
        email.to_owned(),
        PASSWORD.to_owned(),
        "password".to_owned(),
        None,
    )
    .await
    .unwrap();

    let shown = web
        .prepare_password_change(
            PASSWORD.to_owned(),
            None,
            NEW.to_owned(),
            "password_and_secret_key".to_owned(),
        )
        .await
        .unwrap()
        .expect("a new key, before anything was sent");
    client(&fake, "unchanged")
        .login(email.to_owned(), PASSWORD.to_owned(), None, None, None)
        .await
        .expect("preparing changes nothing");

    fake.lose_response_to("/v1/auth/change-password");
    let error = web.complete_password_change().await.unwrap_err();
    assert_eq!(code_of(&error), "credential_change_unknown");
    assert!(may_retry(&error));
    let replacing = web
        .prepare_password_change(
            PASSWORD.to_owned(),
            None,
            NEW.to_owned(),
            "password".to_owned(),
        )
        .await
        .unwrap_err();
    assert_eq!(code_of(&replacing), "credential_change_unknown");
    let error = web.complete_password_change().await.unwrap_err();
    assert_eq!(code_of(&error), "credential_change_unknown");
    assert!(!may_retry(&error));

    client(&fake, "two")
        .login(email.to_owned(), NEW.to_owned(), Some(shown), None, None)
        .await
        .unwrap();
}

#[wasm_bindgen_test]
async fn a_password_change_that_never_arrived_goes_through_on_the_retry() {
    let fake = FakeServer::new();
    let email = "never-changed@example.com";
    let web = client(&fake, "one");
    register(
        &web,
        email.to_owned(),
        PASSWORD.to_owned(),
        "password".to_owned(),
        None,
    )
    .await
    .unwrap();
    let shown = web
        .prepare_password_change(
            PASSWORD.to_owned(),
            None,
            NEW.to_owned(),
            "password_and_secret_key".to_owned(),
        )
        .await
        .unwrap()
        .expect("a new key");

    fake.lose_request_to("/v1/auth/change-password");
    let error = web.complete_password_change().await.unwrap_err();
    assert!(may_retry(&error));
    web.complete_password_change().await.unwrap();

    client(&fake, "two")
        .login(email.to_owned(), NEW.to_owned(), Some(shown), None, None)
        .await
        .unwrap();
}

#[wasm_bindgen_test]
async fn a_wrong_current_password_is_a_plain_failure() {
    let fake = FakeServer::new();
    let email = "wrong@example.com";
    let web = client(&fake, "one");
    register(
        &web,
        email.to_owned(),
        PASSWORD.to_owned(),
        "password".to_owned(),
        None,
    )
    .await
    .unwrap();
    web.prepare_password_change(
        "not the password".to_owned(),
        None,
        "a brand new passphrase".to_owned(),
        "password".to_owned(),
    )
    .await
    .unwrap();
    let error = web.complete_password_change().await.unwrap_err();
    assert_eq!(code_of(&error), "invalid_credentials");
}

#[wasm_bindgen_test]
async fn a_lost_answer_to_register_then_a_refused_retry_leaves_what_was_shown_in_force() {
    for mode in BOTH_MODES {
        let fake = FakeServer::new();
        let email = "lost-register@example.com";
        let web = client(&fake, "one");
        let shown = json_of(
            &web.prepare_registration(email.to_owned(), PASSWORD.to_owned(), mode.to_owned(), None)
                .unwrap(),
        );
        assert!(fake.requests().is_empty(), "preparing sends nothing");
        fake.lose_response_to("/v1/auth/register");

        let error = web.complete_registration().await.unwrap_err();
        assert_eq!(code_of(&error), "credential_change_unknown");
        assert!(may_retry(&error));
        let replacing = web
            .prepare_registration(email.to_owned(), PASSWORD.to_owned(), mode.to_owned(), None)
            .unwrap_err();
        assert_eq!(code_of(&replacing), "credential_change_unknown");
        let error = web.complete_registration().await.unwrap_err();
        assert_eq!(code_of(&error), "credential_change_unknown");
        assert!(!may_retry(&error));
        let bodies: Vec<String> = fake
            .requests()
            .into_iter()
            .filter(|request| request.path.ends_with("/v1/auth/register"))
            .map(|request| request.body)
            .collect();
        assert_eq!(bodies.len(), 2);
        assert_eq!(bodies[0], bodies[1], "the same material, byte for byte");

        web.login(
            email.to_owned(),
            PASSWORD.to_owned(),
            text(&shown["secretKey"]),
            None,
            None,
        )
        .await
        .unwrap();
        client(&fake, "later")
            .begin_recovery(email.to_owned(), text(&shown["recoveryCode"]).unwrap())
            .await
            .unwrap();
    }
}

#[wasm_bindgen_test]
async fn a_registration_that_never_arrived_goes_through_on_the_retry() {
    for mode in BOTH_MODES {
        let fake = FakeServer::new();
        let email = "never-registered@example.com";
        let web = client(&fake, "one");
        let shown = json_of(
            &web.prepare_registration(email.to_owned(), PASSWORD.to_owned(), mode.to_owned(), None)
                .unwrap(),
        );
        fake.lose_request_to("/v1/auth/register");

        let error = web.complete_registration().await.unwrap_err();
        assert!(may_retry(&error));
        web.complete_registration().await.unwrap();
        assert!(web.is_unlocked());

        client(&fake, "two")
            .login(
                email.to_owned(),
                PASSWORD.to_owned(),
                text(&shown["secretKey"]),
                None,
                None,
            )
            .await
            .unwrap();
    }
}

/// The pin travels in the exported state, since a web client has nothing else that lasts.
#[wasm_bindgen_test]
async fn a_changed_kdf_is_refused_until_the_user_accepts_it() {
    let fake = FakeServer::new();
    let web = client(&fake, "web");
    let email = "pin@example.com";
    web.prepare_registration(
        email.to_owned(),
        PASSWORD.to_owned(),
        "password".to_owned(),
        None,
    )
    .unwrap();
    web.complete_registration().await.unwrap();
    web.sync().await.unwrap();
    let state = web.export_state().unwrap();
    web.lock(Some(true)).unwrap();

    let elsewhere = client(&fake, "elsewhere");
    elsewhere
        .login(email.to_owned(), PASSWORD.to_owned(), None, None, None)
        .await
        .unwrap();
    elsewhere
        .prepare_password_change(
            PASSWORD.to_owned(),
            None,
            NEW_PASSPHRASE.to_owned(),
            "password".to_owned(),
        )
        .await
        .unwrap();
    elsewhere.complete_password_change().await.unwrap();

    let error = web
        .login(
            email.to_owned(),
            NEW_PASSPHRASE.to_owned(),
            None,
            Some(state.clone()),
            None,
        )
        .await
        .unwrap_err();
    assert_eq!(code_of(&error), "kdf_changed");

    web.login(
        email.to_owned(),
        NEW_PASSPHRASE.to_owned(),
        None,
        Some(state),
        Some(true),
    )
    .await
    .unwrap();
    assert!(web.is_unlocked());
}

#[wasm_bindgen_test]
async fn a_rate_limited_sync_reports_it_without_failing() {
    let fake = FakeServer::new();
    let web = client(&fake, "web");
    web.prepare_registration(
        "limits@example.com".to_owned(),
        PASSWORD.to_owned(),
        "password".to_owned(),
        None,
    )
    .unwrap();
    web.complete_registration().await.unwrap();
    fake.fail_next(429, "rate_limited", Some(9));
    let report = json_of(&web.sync().await.unwrap());
    assert_eq!(report["rateLimited"], true);
    assert_eq!(report["retryAfter"], 9);
}

#[wasm_bindgen_test]
async fn an_item_that_is_not_base64_is_refused_and_the_rest_load() {
    let fake = FakeServer::new();
    let first = client(&fake, "first");
    let email = "rows@example.com";
    first
        .prepare_registration(
            email.to_owned(),
            PASSWORD.to_owned(),
            "password".to_owned(),
            None,
        )
        .unwrap();
    first.complete_registration().await.unwrap();
    first.sync().await.unwrap();
    let vault = first.vault_id_for_tests().unwrap();
    let mut ids = Vec::new();
    for label in ["one", "two", "three"] {
        let data = js(json!({ "label": label, "address": "h" }));
        ids.push(first.create_item("host".to_owned(), data).unwrap());
    }
    first.sync().await.unwrap();
    let bad: uuid::Uuid = ids[1].parse().unwrap();
    fake.tamper_item(&vault, &bad, false, "AB");
    fake.add_raw_row(&vault, json!({ "id": "not-a-uuid", "rev": 1, "seq": 1 }));

    let second = client(&fake, "second");
    second
        .login(email.to_owned(), PASSWORD.to_owned(), None, None, None)
        .await
        .unwrap();
    let report = json_of(&second.sync().await.unwrap());
    assert_eq!(report["tamperedRefused"], 1);
    assert_eq!(report["unreadableRows"], 1);
    assert_eq!(report["refused"][0]["itemId"], ids[1].as_str());
    assert_eq!(report["pulled"], 2);
    assert_eq!(
        second
            .items(Some("host".to_owned()), None)
            .unwrap()
            .length(),
        2
    );

    fake.add_raw_vault_row(json!({ "id": "not-a-uuid" }));
    let report = json_of(&second.sync().await.unwrap());
    assert_eq!(report["vaultsRefused"], 1);
}

#[wasm_bindgen_test]
async fn the_failed_event_has_a_stable_code() {
    let events = Rc::new(RefCell::new(Vec::new()));
    let seen = events.clone();
    let listener = Closure::<dyn FnMut(JsValue)>::new(move |event: JsValue| {
        seen.borrow_mut().push(json_of(&event));
    });
    let fake = FakeServer::new();
    let web = client(&fake, "web");
    web.prepare_registration(
        "events@example.com".to_owned(),
        PASSWORD.to_owned(),
        "password".to_owned(),
        None,
    )
    .unwrap();
    web.complete_registration().await.unwrap();
    fake.fail_next(403, "forbidden", None);
    web.start_live(
        listener
            .as_ref()
            .unchecked_ref::<js_sys::Function>()
            .clone(),
    )
    .unwrap();
    for _ in 0..200 {
        if !events.borrow().is_empty() {
            break;
        }
        yield_to_loop().await;
    }
    web.stop_live();
    let events = events.borrow();
    let failed = events
        .iter()
        .find(|event| event["type"] == "failed")
        .expect("a failed event");
    assert_eq!(failed["code"], "forbidden");
    assert!(failed["message"].is_string());
}

async fn yield_to_loop() {
    let promise = js_sys::Promise::resolve(&JsValue::UNDEFINED);
    wasm_bindgen_futures::JsFuture::from(promise).await.unwrap();
}

#[wasm_bindgen_test]
async fn items_stay_visible_when_an_account_has_two_vaults() {
    for _ in 0..4 {
        let fake = FakeServer::new();
        let first = client(&fake, "first");
        let email = "two@example.com";
        first
            .prepare_registration(
                email.to_owned(),
                PASSWORD.to_owned(),
                "password".to_owned(),
                None,
            )
            .unwrap();
        first.complete_registration().await.unwrap();
        let second = client(&fake, "second");
        second
            .login(email.to_owned(), PASSWORD.to_owned(), None, None, None)
            .await
            .unwrap();
        second.sync().await.unwrap();
        first.sync().await.unwrap();

        let host = |label: &str| js(json!({ "label": label, "address": "h" }));
        let on_first = first.create_item("host".to_owned(), host("a")).unwrap();
        let on_second = second.create_item("host".to_owned(), host("b")).unwrap();
        second.sync().await.unwrap();
        first.sync().await.unwrap();
        second.sync().await.unwrap();

        assert_eq!(first.items(None, None).unwrap().length(), 2);
        assert_eq!(second.items(None, None).unwrap().length(), 2);
        assert_eq!(
            fake.vault_holding(&on_first),
            fake.vault_holding(&on_second)
        );
        assert_ne!(
            first.get_item(on_second.clone(), None).unwrap(),
            JsValue::NULL
        );
        second.delete_item(on_first).unwrap();
        assert_eq!(second.items(None, None).unwrap().length(), 1);
    }
}

#[wasm_bindgen_test]
async fn the_security_mode_and_a_resent_mail() {
    let fake = FakeServer::new();
    let web = client(&fake, "web");
    assert_eq!(web.account_security(), None);
    web.prepare_registration(
        "mode@example.com".to_owned(),
        PASSWORD.to_owned(),
        "password_and_secret_key".to_owned(),
        None,
    )
    .unwrap();
    web.complete_registration().await.unwrap();
    assert_eq!(
        web.account_security().as_deref(),
        Some("password_and_secret_key")
    );
    web.resend_verification("mode@example.com".to_owned())
        .await
        .unwrap();
    assert!(
        fake.requests()
            .iter()
            .any(|request| request.path == "/v1/auth/resend-verification")
    );
}

#[wasm_bindgen_test]
async fn secrets_stay_out_of_listings_and_survive_an_edit() {
    let fake = FakeServer::new();
    let web = client(&fake, "web");
    web.prepare_registration(
        "secrets@example.com".to_owned(),
        PASSWORD.to_owned(),
        "password".to_owned(),
        None,
    )
    .unwrap();
    web.complete_registration().await.unwrap();
    web.sync().await.unwrap();
    let data = js(json!({
        "label": "laptop", "algorithm": "ed25519", "public_openssh": "ssh-ed25519 AAAA",
        "private_openssh": "PRIVATE", "passphrase": "PHRASE", "fingerprint_sha256": "SHA256:x",
    }));
    let id = web.create_item("ssh_key".to_owned(), data).unwrap();

    let listed = web.items(None, None).unwrap();
    let text = String::from(JSON::stringify(&listed).unwrap());
    assert!(!text.contains("PRIVATE") && !text.contains("PHRASE"));
    let plain = json_of(&web.get_item(id.clone(), None).unwrap());
    assert_eq!(plain["data"].get("private_openssh"), None);

    let mut edited = plain["data"].clone();
    edited["label"] = json!("renamed");
    web.update_item(id.clone(), js(edited)).unwrap();
    let full = json_of(&web.get_item(id.clone(), Some(true)).unwrap());
    assert_eq!(full["data"]["label"], "renamed");
    assert_eq!(full["data"]["private_openssh"], "PRIVATE");
    assert_eq!(full["data"]["passphrase"], "PHRASE");

    let mut cleared = full["data"].clone();
    cleared["passphrase"] = Value::Null;
    web.update_item(id.clone(), js(cleared)).unwrap();
    let full = json_of(&web.get_item(id, Some(true)).unwrap());
    assert_eq!(
        full["data"]
            .get("passphrase")
            .cloned()
            .unwrap_or(Value::Null),
        Value::Null
    );
}

#[wasm_bindgen_test]
async fn a_hosts_proxy_password_is_a_secret_too() {
    let fake = FakeServer::new();
    let web = client(&fake, "web");
    web.prepare_registration(
        "proxy-secrets@example.com".to_owned(),
        PASSWORD.to_owned(),
        "password".to_owned(),
        None,
    )
    .unwrap();
    web.complete_registration().await.unwrap();
    let data = js(json!({
        "label": "web", "address": "h", "port": 22,
        "proxy": { "kind": "socks5", "host": "p", "port": 1080, "username": "u", "password": "PROXYPW" },
    }));
    let id = web.create_item("host".to_owned(), data).unwrap();
    let listed = String::from(JSON::stringify(&web.items(None, None).unwrap()).unwrap());
    assert!(!listed.contains("PROXYPW"));
    let plain = json_of(&web.get_item(id.clone(), None).unwrap());
    assert_eq!(plain["secrets"], json!(["proxy.password"]));
    assert_eq!(plain["data"]["proxy"]["username"], "u");
    assert_eq!(plain["data"]["proxy"].get("password"), None);

    let mut edited = plain["data"].clone();
    edited["proxy"]["port"] = json!(1081);
    web.update_item(id.clone(), js(edited)).unwrap();
    let full = json_of(&web.get_item(id.clone(), Some(true)).unwrap());
    assert_eq!(full["data"]["proxy"]["password"], "PROXYPW");
    assert_eq!(full["data"]["proxy"]["port"], 1081);

    let mut removed = full["data"].clone();
    removed.as_object_mut().unwrap().remove("proxy");
    web.update_item(id.clone(), js(removed)).unwrap();
    let full = json_of(&web.get_item(id, Some(true)).unwrap());
    assert_eq!(full["data"].get("proxy"), None);
    assert_eq!(full["secrets"], json!([]));
}

#[wasm_bindgen_test]
async fn a_write_blocks_lock_until_it_is_exported_or_pushed() {
    let fake = FakeServer::new();
    let web = client(&fake, "web");
    web.prepare_registration(
        "pending@example.com".to_owned(),
        PASSWORD.to_owned(),
        "password".to_owned(),
        None,
    )
    .unwrap();
    web.complete_registration().await.unwrap();
    web.sync().await.unwrap();
    let host = js(json!({ "label": "unsynced", "address": "h" }));
    web.create_item("host".to_owned(), host).unwrap();

    let error = web.lock(None).unwrap_err();
    assert_eq!(code_of(&error), "unsynced_writes");
    assert_eq!(
        Reflect::get(&error, &"pendingCount".into())
            .unwrap()
            .as_f64(),
        Some(1.0)
    );
    assert!(web.is_unlocked());

    // An export proves nothing until the client says that it stored it.
    web.export_state().unwrap();
    let error = web.lock(None).unwrap_err();
    assert_eq!(code_of(&error), "unsynced_writes");

    web.confirm_state_saved().unwrap();
    web.lock(None).unwrap();
    assert!(!web.is_unlocked());
}

#[wasm_bindgen_test]
async fn a_write_after_the_export_is_not_covered_by_the_confirmation() {
    let fake = FakeServer::new();
    let web = client(&fake, "web");
    web.prepare_registration(
        "after-export@example.com".to_owned(),
        PASSWORD.to_owned(),
        "password".to_owned(),
        None,
    )
    .unwrap();
    web.complete_registration().await.unwrap();
    web.sync().await.unwrap();
    let host = || js(json!({ "label": "unsynced", "address": "h" }));
    web.create_item("host".to_owned(), host()).unwrap();
    web.export_state().unwrap();
    web.create_item("host".to_owned(), host()).unwrap();
    web.confirm_state_saved().unwrap();
    assert_eq!(code_of(&web.lock(None).unwrap_err()), "unsynced_writes");
}

/// `lock` was the only exit that looked after unsaved work.
#[wasm_bindgen_test]
async fn sign_out_and_a_new_session_refuse_to_lose_writes() {
    let fake = FakeServer::new();
    let web = client(&fake, "web");
    web.prepare_registration(
        "guarded@example.com".to_owned(),
        PASSWORD.to_owned(),
        "password".to_owned(),
        None,
    )
    .unwrap();
    web.complete_registration().await.unwrap();
    web.sync().await.unwrap();
    let host = js(json!({ "label": "unsynced", "address": "h" }));
    web.create_item("host".to_owned(), host).unwrap();

    let error = web.logout().await.err().unwrap();
    assert_eq!(code_of(&error), "unsynced_writes");
    assert!(web.is_unlocked());
    let error = web
        .login(
            "guarded@example.com".to_owned(),
            PASSWORD.to_owned(),
            None,
            None,
            None,
        )
        .await
        .err()
        .unwrap();
    assert_eq!(code_of(&error), "unsynced_writes");
    assert_eq!(web.pending_count().unwrap(), 1, "nothing was replaced");

    web.sync().await.unwrap();
    web.logout().await.unwrap();
    assert!(!web.is_unlocked());
}

#[wasm_bindgen_test]
async fn listings_name_saved_secrets_and_conflicts_hide_them() {
    let fake = FakeServer::new();
    let web = client(&fake, "first");
    web.prepare_registration(
        "conflict-secrets@example.com".to_owned(),
        PASSWORD.to_owned(),
        "password".to_owned(),
        None,
    )
    .unwrap();
    web.complete_registration().await.unwrap();
    web.sync().await.unwrap();
    let with = js(json!({ "label": "with", "username": "root", "password": "hunter2hunter2" }));
    let id = web.create_item("identity".to_owned(), with).unwrap();
    let without = js(json!({ "label": "without", "username": "root" }));
    let bare = web.create_item("identity".to_owned(), without).unwrap();

    let listed = json_of(&web.get_item(id.clone(), None).unwrap());
    assert_eq!(listed["secrets"], json!(["password"]));
    assert!(listed["data"].get("password").is_none());
    assert!(!listed.to_string().contains("hunter2"));
    let asked = json_of(&web.get_item(id.clone(), Some(true)).unwrap());
    assert_eq!(asked["secrets"], json!(["password"]));
    assert_eq!(asked["data"]["password"], json!("hunter2hunter2"));
    let listed = json_of(&web.get_item(bare, None).unwrap());
    assert_eq!(listed["secrets"], json!([]));
    web.sync().await.unwrap();

    // A second session edits the item first, so this one loses and keeps its own version.
    let other = client(&fake, "second");
    other
        .login(
            "conflict-secrets@example.com".to_owned(),
            PASSWORD.to_owned(),
            None,
            None,
            None,
        )
        .await
        .unwrap();
    other.sync().await.unwrap();
    let mine = js(json!({ "label": "mine", "username": "root" }));
    web.update_item(id.clone(), mine).unwrap();
    // In the same millisecond, the random device IDs would decide which edit is newer.
    let later = js_sys::Promise::new(&mut |resolve, _| {
        let timers = js_sys::global();
        let set: js_sys::Function = Reflect::get(&timers, &"setTimeout".into())
            .unwrap()
            .unchecked_into();
        set.call2(&JsValue::NULL, &resolve, &JsValue::from(5))
            .unwrap();
    });
    wasm_bindgen_futures::JsFuture::from(later).await.unwrap();
    let theirs = js(json!({ "label": "theirs", "username": "root" }));
    other.update_item(id.clone(), theirs).unwrap();
    other.sync().await.unwrap();
    web.sync().await.unwrap();

    let rows = web.conflicts(None).unwrap();
    assert_eq!(rows.length(), 1);
    let row = json_of(&rows.get(0));
    assert_eq!(row["direction"], json!("local_lost"));
    assert_eq!(row["secrets"], json!(["password"]));
    assert!(row["data"].get("password").is_none());
    assert!(!row.to_string().contains("hunter2"));
    let asked = json_of(&web.conflicts(Some(true)).unwrap().get(0));
    assert_eq!(asked["data"]["password"], json!("hunter2hunter2"));
}

/// The fake server's socket, with the real `setTimeout` waits this client uses in a browser.
struct BrowserTimers(netkitty_sync::testing::FakeLive);

#[async_trait::async_trait(?Send)]
impl netkitty_sync::LiveTransport for BrowserTimers {
    async fn connect(
        &self,
        url: &str,
    ) -> Result<Box<dyn netkitty_sync::EventConnection>, netkitty_sync::TransportError> {
        self.0.connect(url).await
    }

    async fn sleep_ms(&self, milliseconds: u64) {
        BrowserLive.sleep_ms(milliseconds).await;
    }
}

/// Wraps the global timers, so that a test can see what is scheduled for the long term. The
/// harness has short timers of its own, which do not count.
fn watch_timers() -> JsValue {
    js_sys::eval(
        "(() => {
            const set = globalThis.setTimeout, clear = globalThis.clearTimeout;
            const long = new Set();
            globalThis.setTimeout = (callback, milliseconds, ...rest) => {
                const timer = set((...values) => {
                    long.delete(timer);
                    callback(...values);
                }, milliseconds, ...rest);
                if (milliseconds >= 1000) long.add(timer);
                return timer;
            };
            globalThis.clearTimeout = (timer) => {
                long.delete(timer);
                clear(timer);
            };
            return {
                count: () => long.size,
                restore: () => {
                    globalThis.setTimeout = set;
                    globalThis.clearTimeout = clear;
                },
            };
        })()",
    )
    .unwrap()
}

fn call(watch: &JsValue, method: &str) -> JsValue {
    let method: js_sys::Function = Reflect::get(watch, &method.into())
        .unwrap()
        .unchecked_into();
    method.call0(watch).unwrap()
}

fn long_timers(watch: &JsValue) -> f64 {
    call(watch, "count").as_f64().unwrap()
}

/// `setTimeout` knows nothing about a Rust future being dropped, which left an hour's worth of
/// timer behind for every wait the live loop gave up on, and kept a Node process running.
#[wasm_bindgen_test]
async fn nothing_stays_scheduled_after_a_lock_or_stop_live() {
    let fake = FakeServer::new();
    let web = NetKittyClient::with_transports(
        ServerUrl::parse("https://fake.test").unwrap(),
        Arc::new(fake.clone()),
        Arc::new(BrowserTimers(fake.live())),
        "timers".to_owned(),
    );
    web.prepare_registration(
        "timers@example.com".to_owned(),
        PASSWORD.to_owned(),
        "password".to_owned(),
        None,
    )
    .unwrap();
    web.complete_registration().await.unwrap();
    web.sync().await.unwrap();
    let watch = watch_timers();
    let listener = Closure::<dyn FnMut(JsValue)>::new(|_| {});
    let listener: &js_sys::Function = listener.as_ref().unchecked_ref();

    async fn settle(watch: &JsValue, wanted: fn(f64) -> bool) -> bool {
        for _ in 0..200 {
            if wanted(long_timers(watch)) {
                return true;
            }
            yield_to_loop().await;
        }
        false
    }

    web.start_live(listener.clone()).unwrap();
    assert!(settle(&watch, |count| count > 0.0).await, "the idle timer");
    web.stop_live();
    let cleared = settle(&watch, |count| count == 0.0).await;

    web.start_live(listener.clone()).unwrap();
    let running = settle(&watch, |count| count > 0.0).await;
    web.lock(None).unwrap();
    let locked = settle(&watch, |count| count == 0.0).await;
    call(&watch, "restore");
    assert!(cleared, "after stopLive");
    assert!(running, "the idle timer again");
    assert!(locked, "after lock");
}

/// Locks the moment the answer to one request is back, while the flow that sent it still
/// waits for it, as a tab going idle would.
struct LockOnReply {
    inner: FakeServer,
    path: &'static str,
    client: RefCell<Option<Rc<NetKittyClient>>>,
}

#[async_trait::async_trait(?Send)]
impl netkitty_sync::HttpTransport for LockOnReply {
    async fn send(
        &self,
        request: netkitty_sync::HttpRequest,
    ) -> Result<netkitty_sync::HttpResponse, netkitty_sync::TransportError> {
        let hit = request.url.ends_with(self.path);
        let reply = netkitty_sync::HttpTransport::send(&self.inner, request).await;
        if hit && let Some(client) = self.client.borrow_mut().take() {
            client.lock(Some(true)).unwrap();
        }
        reply
    }
}

fn locking_client(fake: &FakeServer, path: &'static str) -> Rc<NetKittyClient> {
    let tap = Arc::new(LockOnReply {
        inner: fake.clone(),
        path,
        client: RefCell::new(None),
    });
    let web = Rc::new(NetKittyClient::with_transports(
        ServerUrl::parse("https://fake.test").unwrap(),
        tap.clone(),
        Arc::new(fake.live()),
        "locking".to_owned(),
    ));
    *tap.client.borrow_mut() = Some(web.clone());
    web
}

#[wasm_bindgen_test]
async fn a_lock_during_sign_in_stays_locked() {
    let fake = FakeServer::new();
    let first = client(&fake, "first");
    first
        .prepare_registration(
            "lock-login@example.com".to_owned(),
            PASSWORD.to_owned(),
            "password".to_owned(),
            None,
        )
        .unwrap();
    first.complete_registration().await.unwrap();

    let web = locking_client(&fake, "/v1/auth/login");
    let error = web
        .login(
            "lock-login@example.com".to_owned(),
            PASSWORD.to_owned(),
            None,
            None,
            None,
        )
        .await
        .err()
        .unwrap();
    assert_eq!(code_of(&error), "locked");
    assert!(!web.is_unlocked());
}

#[wasm_bindgen_test]
async fn a_lock_during_a_first_registration_stays_locked() {
    let fake = FakeServer::new();
    let web = locking_client(&fake, "/v1/auth/register");
    web.prepare_registration(
        "lock-register@example.com".to_owned(),
        PASSWORD.to_owned(),
        "password".to_owned(),
        None,
    )
    .unwrap();
    let error = web.complete_registration().await.err().unwrap();
    assert_eq!(code_of(&error), "credential_change_unknown");
    assert!(!may_retry(&error));
    assert!(!web.is_unlocked());
    web.login(
        "lock-register@example.com".to_owned(),
        PASSWORD.to_owned(),
        None,
        None,
        None,
    )
    .await
    .unwrap();
}

#[wasm_bindgen_test]
async fn a_lock_during_recovery_stays_locked() {
    let fake = FakeServer::new();
    let first = client(&fake, "first");
    let shown = first
        .prepare_registration(
            "lock-recover@example.com".to_owned(),
            PASSWORD.to_owned(),
            "password".to_owned(),
            None,
        )
        .unwrap();
    first.complete_registration().await.unwrap();
    let code = json_of(&shown)["recoveryCode"].as_str().unwrap().to_owned();

    let web = locking_client(&fake, "/v1/auth/recover/complete");
    web.begin_recovery("lock-recover@example.com".to_owned(), code)
        .await
        .unwrap();
    web.prepare_recovery(NEW_PASSPHRASE.to_owned(), "password".to_owned())
        .unwrap();
    let error = web.complete_recovery().await.err().unwrap();
    assert_eq!(code_of(&error), "credential_change_unknown");
    assert!(!may_retry(&error));
    assert!(!web.is_unlocked());
}

/// Stands in for a server that takes a request and never answers.
fn silent_fetch() -> JsValue {
    let global = js_sys::global();
    let original = Reflect::get(&global, &"fetch".into()).unwrap();
    let silent = js_sys::Function::new_with_args(
        "request",
        "return new Promise((_, reject) => request.signal.addEventListener('abort', \
         () => reject(new Error('aborted'))));",
    );
    Reflect::set(&global, &"fetch".into(), &silent).unwrap();
    original
}

fn restore_fetch(original: &JsValue) {
    Reflect::set(&js_sys::global(), &"fetch".into(), original).unwrap();
}

#[wasm_bindgen_test]
async fn a_silent_server_times_out_with_a_code() {
    let original = silent_fetch();
    let url = ServerUrl::parse("https://silent.test").unwrap();
    let web = NetKittyClient::with_request_timeout(url, 20);
    let error = web
        .login(
            "a@example.com".to_owned(),
            PASSWORD.to_owned(),
            None,
            None,
            None,
        )
        .await
        .err()
        .unwrap();
    restore_fetch(&original);
    assert_eq!(code_of(&error), "timeout");
}

/// A server that never answered may still have acted, so nothing can be said to be unchanged.
#[wasm_bindgen_test]
async fn a_timeout_during_a_commit_is_an_unknown_outcome() {
    let original = silent_fetch();
    let url = ServerUrl::parse("https://silent.test").unwrap();
    let web = NetKittyClient::with_request_timeout(url, 20);
    web.prepare_registration(
        "commit@example.com".to_owned(),
        PASSWORD.to_owned(),
        "password".to_owned(),
        None,
    )
    .unwrap();
    let error = web.complete_registration().await.err().unwrap();
    restore_fetch(&original);
    assert_eq!(code_of(&error), "credential_change_unknown");
    assert!(may_retry(&error));
}
