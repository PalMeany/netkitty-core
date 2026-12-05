//! The authentication walk, against the in-process server.

mod support;

use std::sync::Arc;

use netkitty_ssh::{
    AuthKind, CancelToken, ConnectOptions, Credentials, KeyCredential, MemoryKnownHosts,
    PromptField, PromptKind, Result, Session, SshError, connect,
};
use russh::MethodKind;
use support::{
    AuthPolicy, KEY_PASSPHRASE, PASSWORD, Prompt, Round, TestServer, Typist, USER, fixture,
    options_with, saved_key, saved_password,
};
use zeroize::Zeroizing;

const CODE: &str = "492 113";

async fn sign_in(options: ConnectOptions, typist: &Arc<Typist>) -> Result<Session> {
    connect(
        options,
        Arc::new(MemoryKnownHosts::default()),
        Prompt::answering(true),
        typist.clone(),
        &CancelToken::new(),
    )
    .await
}

fn key_and_password(password: &str) -> Credentials {
    Credentials {
        key: saved_key(&fixture("id_ed25519"), None).key,
        password: saved_password(password).password,
    }
}

fn password_round() -> Round {
    Round::asking("Password: ", false, PASSWORD)
}

fn code_round() -> Round {
    Round::asking("Verification code: ", false, CODE)
}

fn attempted(error: &SshError) -> Vec<AuthKind> {
    match error {
        SshError::AuthFailed { attempted, .. } => attempted.clone(),
        other => panic!("expected AuthFailed, got {other}"),
    }
}

#[tokio::test]
async fn single_round_goes_to_the_user_and_carries_the_server_text() {
    let policy = AuthPolicy::interactive(vec![Round {
        name: "PAM",
        instructions: "Sign in to the bastion",
        prompts: vec![("Password: ", false, PASSWORD)],
    }]);
    let server = TestServer::start_with("host_a", policy).await;
    let typist = Typist::typing(vec![Some(vec![PASSWORD])]);

    let session = sign_in(options_with(&server, Credentials::default()), &typist)
        .await
        .unwrap();
    session.close().await.unwrap();

    let asked = typist.asked();
    assert_eq!(asked.len(), 1);
    assert_eq!(asked[0].kind, PromptKind::KeyboardInteractive);
    assert_eq!(asked[0].name, "PAM");
    assert_eq!(asked[0].instructions, "Sign in to the bastion");
    assert_eq!(asked[0].username, USER);
    assert_eq!(asked[0].host, "127.0.0.1");
    assert_eq!(asked[0].port, server.address.port());
    assert_eq!(
        asked[0].fields,
        vec![PromptField {
            text: "Password: ".to_owned(),
            echo: false
        }]
    );
    assert_eq!(server.observed().answers, vec![vec![PASSWORD.to_owned()]]);
}

#[tokio::test]
async fn several_rounds_and_several_prompts_each_go_to_the_user() {
    let policy = AuthPolicy::interactive(vec![
        Round {
            name: "",
            instructions: "",
            prompts: vec![("Username: ", true, USER), ("Password: ", false, PASSWORD)],
        },
        code_round(),
        Round::asking("Answer: ", true, "blue"),
    ]);
    let server = TestServer::start_with("host_a", policy).await;
    let typist = Typist::typing(vec![
        Some(vec![USER, PASSWORD]),
        Some(vec![CODE]),
        Some(vec!["blue"]),
    ]);

    let session = sign_in(options_with(&server, Credentials::default()), &typist)
        .await
        .unwrap();
    session.close().await.unwrap();

    let asked = typist.asked();
    assert_eq!(asked.len(), 3);
    assert_eq!(
        asked[0]
            .fields
            .iter()
            .map(|field| field.echo)
            .collect::<Vec<_>>(),
        vec![true, false]
    );
    assert!(asked[2].fields[0].echo);
    assert_eq!(server.observed().answers.len(), 3);
    assert_eq!(server.observed().exchanges, 1);
}

#[tokio::test]
async fn cancelling_a_prompt_aborts_with_a_typed_error() {
    let policy = AuthPolicy::interactive(vec![password_round()]);
    let server = TestServer::start_with("host_a", policy).await;
    let typist = Typist::typing(vec![None]);

    let error = sign_in(options_with(&server, Credentials::default()), &typist)
        .await
        .unwrap_err();
    assert!(matches!(error, SshError::AuthCancelled), "{error}");
    assert_eq!(typist.asked().len(), 1);
    assert!(server.observed().answers.is_empty());
}

#[tokio::test]
async fn cancelling_a_later_round_aborts_too() {
    let policy = AuthPolicy::interactive(vec![password_round(), code_round()]);
    let server = TestServer::start_with("host_a", policy).await;
    let typist = Typist::typing(vec![Some(vec![PASSWORD]), None]);

    let error = sign_in(options_with(&server, Credentials::default()), &typist)
        .await
        .unwrap_err();
    assert!(matches!(error, SshError::AuthCancelled), "{error}");
    assert_eq!(server.observed().answers.len(), 1);
}

#[tokio::test]
async fn cancelling_the_password_prompt_skips_every_later_method() {
    let mut policy = AuthPolicy::interactive(vec![password_round()]);
    policy.advertised = vec![MethodKind::Password, MethodKind::KeyboardInteractive];
    let server = TestServer::start_with("host_a", policy).await;
    let typist = Typist::typing(vec![None]);

    let error = sign_in(options_with(&server, Credentials::default()), &typist)
        .await
        .unwrap_err();
    assert!(matches!(error, SshError::AuthCancelled), "{error}");
    assert_eq!(server.observed().exchanges, 0);
}

#[tokio::test]
async fn a_wrong_number_of_answers_stops_the_sign_in() {
    let policy = AuthPolicy::interactive(vec![password_round()]);
    let server = TestServer::start_with("host_a", policy).await;
    let typist = Typist::typing(vec![Some(vec![PASSWORD, "extra"])]);

    let error = sign_in(options_with(&server, Credentials::default()), &typist)
        .await
        .unwrap_err();
    assert!(
        matches!(
            error,
            SshError::PromptMismatch {
                expected: 1,
                got: 2
            }
        ),
        "{error}"
    );
    assert!(server.observed().answers.is_empty());
}

#[tokio::test]
async fn a_saved_password_answers_one_hidden_first_prompt_and_nothing_later() {
    let policy = AuthPolicy::interactive(vec![password_round(), code_round()]);
    let server = TestServer::start_with("host_a", policy).await;
    let typist = Typist::typing(vec![Some(vec![CODE])]);

    let session = sign_in(options_with(&server, saved_password(PASSWORD)), &typist)
        .await
        .unwrap();
    session.close().await.unwrap();

    let asked = typist.asked();
    assert_eq!(asked.len(), 1, "only the second round reaches the user");
    assert_eq!(asked[0].fields[0].text, "Verification code: ");
    assert_eq!(
        server.observed().answers,
        vec![vec![PASSWORD.to_owned()], vec![CODE.to_owned()]]
    );
}

#[tokio::test]
async fn after_a_rejected_saved_password_every_round_goes_to_the_user() {
    let policy = AuthPolicy::interactive(vec![code_round(), password_round()]);
    let server = TestServer::start_with("host_a", policy).await;
    // The first round is answered with the saved password, which is wrong for it, and
    // the user then gets both rounds.
    let typist = Typist::typing(vec![Some(vec![CODE]), Some(vec![PASSWORD])]);

    let session = sign_in(options_with(&server, saved_password(PASSWORD)), &typist)
        .await
        .unwrap();
    session.close().await.unwrap();
    assert_eq!(typist.asked().len(), 2);
    assert_eq!(server.observed().exchanges, 2);
}

#[tokio::test]
async fn an_echoed_prompt_never_gets_a_saved_password() {
    let policy = AuthPolicy::interactive(vec![Round::asking("Username: ", true, USER)]);
    let server = TestServer::start_with("host_a", policy).await;
    let typist = Typist::typing(vec![Some(vec![USER])]);

    let session = sign_in(options_with(&server, saved_password(PASSWORD)), &typist)
        .await
        .unwrap();
    session.close().await.unwrap();
    assert_eq!(typist.asked().len(), 1);
    assert_eq!(server.observed().answers, vec![vec![USER.to_owned()]]);
}

#[tokio::test]
async fn several_hidden_prompts_never_get_a_saved_password() {
    let policy = AuthPolicy::interactive(vec![Round {
        name: "",
        instructions: "",
        prompts: vec![("Password: ", false, PASSWORD), ("Code: ", false, CODE)],
    }]);
    let server = TestServer::start_with("host_a", policy).await;
    let typist = Typist::typing(vec![Some(vec![PASSWORD, CODE])]);

    let session = sign_in(options_with(&server, saved_password(PASSWORD)), &typist)
        .await
        .unwrap();
    session.close().await.unwrap();
    assert_eq!(typist.asked().len(), 1);
    assert_eq!(
        server.observed().answers,
        vec![vec![PASSWORD.to_owned(), CODE.to_owned()]],
        "the first answers the server saw came from the user"
    );
}

#[tokio::test]
async fn a_rejected_answer_from_the_user_is_not_asked_for_again() {
    let policy = AuthPolicy::interactive(vec![password_round()]);
    let server = TestServer::start_with("host_a", policy).await;
    let typist = Typist::typing(vec![Some(vec!["wrong"]), Some(vec![PASSWORD])]);

    let error = sign_in(options_with(&server, Credentials::default()), &typist)
        .await
        .unwrap_err();
    assert_eq!(attempted(&error), vec![AuthKind::KeyboardInteractive]);
    assert_eq!(typist.asked().len(), 1);
    assert_eq!(server.observed().exchanges, 1);
}

#[tokio::test]
async fn a_rejected_saved_password_is_never_resent_and_the_user_gets_one_turn() {
    let policy = AuthPolicy::interactive(vec![code_round()]);
    let server = TestServer::start_with("host_a", policy).await;
    let typist = Typist::typing(vec![Some(vec!["wrong too"]), Some(vec![CODE])]);

    let error = sign_in(options_with(&server, saved_password("saved")), &typist)
        .await
        .unwrap_err();
    assert_eq!(attempted(&error), vec![AuthKind::KeyboardInteractive]);
    assert_eq!(typist.asked().len(), 1, "one turn, and no more");
    assert_eq!(
        server.observed().answers,
        vec![vec!["saved".to_owned()], vec!["wrong too".to_owned()]]
    );
}

#[tokio::test]
async fn a_one_time_code_server_works_with_a_saved_password() {
    let policy = AuthPolicy::interactive(vec![code_round()]);
    let server = TestServer::start_with("host_a", policy).await;
    let typist = Typist::typing(vec![Some(vec![CODE])]);

    let session = sign_in(options_with(&server, saved_password(PASSWORD)), &typist)
        .await
        .unwrap();
    session.close().await.unwrap();
}

#[tokio::test]
async fn a_saved_password_rejected_by_the_password_method_is_not_replayed() {
    let mut policy = AuthPolicy::interactive(vec![password_round()]);
    policy.advertised = vec![MethodKind::Password, MethodKind::KeyboardInteractive];
    let server = TestServer::start_with("host_a", policy).await;
    let typist = Typist::typing(vec![Some(vec![PASSWORD])]);

    let session = sign_in(options_with(&server, saved_password("saved")), &typist)
        .await
        .unwrap();
    session.close().await.unwrap();

    let observed = server.observed();
    assert_eq!(observed.passwords, vec!["saved".to_owned()]);
    assert_eq!(observed.answers, vec![vec![PASSWORD.to_owned()]]);
    assert_eq!(typist.asked().len(), 1);
}

/// The order that the guard on the password method used to miss.
#[tokio::test]
async fn a_saved_password_rejected_by_keyboard_interactive_is_not_replayed_to_password() {
    let policy = AuthPolicy {
        offer_password_after_interactive: true,
        ..AuthPolicy::interactive(vec![Round::asking("Password: ", false, "never matches")])
    };
    let server = TestServer::start_with("host_a", policy).await;
    let typist = Typist::typing(vec![Some(vec![PASSWORD])]);

    let session = sign_in(options_with(&server, saved_password("saved")), &typist)
        .await
        .unwrap();
    session.close().await.unwrap();

    let observed = server.observed();
    assert_eq!(observed.answers, vec![vec!["saved".to_owned()]]);
    assert_eq!(
        observed.passwords,
        vec![PASSWORD.to_owned()],
        "typed, not saved"
    );
    assert_eq!(typist.asked()[0].kind, PromptKind::Password);
}

#[tokio::test]
async fn an_empty_silent_round_needs_no_user() {
    let policy =
        AuthPolicy::interactive(vec![password_round(), Round::default(), Round::default()]);
    let server = TestServer::start_with("host_a", policy).await;
    let typist = Typist::typing(vec![Some(vec![PASSWORD])]);

    let session = sign_in(options_with(&server, Credentials::default()), &typist)
        .await
        .unwrap();
    session.close().await.unwrap();
    assert_eq!(typist.asked().len(), 1);
    assert_eq!(server.observed().answers.len(), 3);
}

#[tokio::test]
async fn a_round_with_only_text_is_shown_to_the_user() {
    let policy = AuthPolicy::interactive(vec![Round::showing("Password expires in 3 days")]);
    let server = TestServer::start_with("host_a", policy).await;
    let typist = Typist::typing(vec![Some(vec![])]);

    let session = sign_in(options_with(&server, saved_password(PASSWORD)), &typist)
        .await
        .unwrap();
    session.close().await.unwrap();
    let asked = typist.asked();
    assert_eq!(asked[0].instructions, "Password expires in 3 days");
    assert!(asked[0].fields.is_empty());
}

#[tokio::test]
async fn a_server_with_endless_rounds_is_cut_off() {
    let policy = AuthPolicy {
        endless_rounds: true,
        ..AuthPolicy::offering(&[MethodKind::KeyboardInteractive])
    };
    let server = TestServer::start_with("host_a", policy).await;
    let typist = Typist::silent();

    let error = sign_in(options_with(&server, Credentials::default()), &typist)
        .await
        .unwrap_err();
    assert!(matches!(error, SshError::Protocol(_)), "{error}");
}

#[tokio::test]
async fn no_saved_password_prompts_instead_of_a_dead_end() {
    let server = TestServer::start("host_a").await;
    let typist = Typist::typing(vec![Some(vec![PASSWORD])]);

    let session = sign_in(options_with(&server, Credentials::default()), &typist)
        .await
        .unwrap();
    session.close().await.unwrap();

    let asked = typist.asked();
    assert_eq!(asked.len(), 1);
    assert_eq!(asked[0].kind, PromptKind::Password);
    assert_eq!(asked[0].fields.len(), 1);
    assert!(!asked[0].fields[0].echo);
}

#[tokio::test]
async fn a_rejected_typed_password_is_not_asked_for_again() {
    let server = TestServer::start("host_a").await;
    let typist = Typist::typing(vec![Some(vec!["wrong"]), Some(vec![PASSWORD])]);

    let error = sign_in(options_with(&server, Credentials::default()), &typist)
        .await
        .unwrap_err();
    assert_eq!(attempted(&error), vec![AuthKind::Password]);
    assert_eq!(typist.asked().len(), 1);
    assert_eq!(server.observed().passwords.len(), 1);
}

#[tokio::test]
async fn a_rejected_key_falls_back_to_the_saved_password() {
    let policy = AuthPolicy {
        reject_keys: true,
        ..AuthPolicy::default()
    };
    let server = TestServer::start_with("host_a", policy).await;
    let typist = Typist::silent();

    let session = sign_in(options_with(&server, key_and_password(PASSWORD)), &typist)
        .await
        .unwrap();
    session.close().await.unwrap();
    assert!(typist.asked().is_empty());
    assert_eq!(server.observed().passwords, vec![PASSWORD.to_owned()]);
}

#[tokio::test]
async fn a_rejected_key_with_no_saved_password_prompts() {
    let policy = AuthPolicy {
        reject_keys: true,
        ..AuthPolicy::default()
    };
    let server = TestServer::start_with("host_a", policy).await;
    let typist = Typist::typing(vec![Some(vec![PASSWORD])]);

    let session = sign_in(
        options_with(&server, saved_key(&fixture("id_ed25519"), None)),
        &typist,
    )
    .await
    .unwrap();
    session.close().await.unwrap();
    assert_eq!(typist.asked()[0].kind, PromptKind::Password);
}

#[tokio::test]
async fn an_accepted_key_sends_no_password() {
    let server = TestServer::start("host_a").await;
    let typist = Typist::silent();

    let session = sign_in(options_with(&server, key_and_password(PASSWORD)), &typist)
        .await
        .unwrap();
    session.close().await.unwrap();
    assert!(server.observed().passwords.is_empty());
}

#[tokio::test]
async fn only_advertised_methods_are_used() {
    let policy = AuthPolicy::offering(&[MethodKind::Password]);
    let server = TestServer::start_with("host_a", policy).await;
    let typist = Typist::silent();
    let session = sign_in(options_with(&server, key_and_password(PASSWORD)), &typist)
        .await
        .unwrap();
    session.close().await.unwrap();

    let policy = AuthPolicy::offering(&[MethodKind::PublicKey]);
    let server = TestServer::start_with("host_a", policy).await;
    let typist = Typist::silent();
    let error = sign_in(options_with(&server, saved_password(PASSWORD)), &typist)
        .await
        .unwrap_err();
    match error {
        SshError::AuthFailed {
            attempted,
            offered,
            key_unusable,
        } => {
            assert!(attempted.is_empty(), "nothing this identity can use");
            assert_eq!(offered, vec![AuthKind::PublicKey]);
            assert!(!key_unusable);
        }
        other => panic!("{other}"),
    }
    assert!(typist.asked().is_empty());
    assert!(server.observed().passwords.is_empty());
}

#[tokio::test]
async fn a_key_that_cannot_be_read_is_skipped() {
    let server = TestServer::start("host_a").await;
    let typist = Typist::silent();
    let credentials = Credentials {
        key: Some(KeyCredential {
            private_openssh: Zeroizing::new(fixture("id_encrypted")),
            passphrase: Some(Zeroizing::new("wrong".to_owned())),
            certificate: None,
        }),
        password: Some(Zeroizing::new(PASSWORD.to_owned())),
    };
    let session = sign_in(options_with(&server, credentials), &typist)
        .await
        .unwrap();
    session.close().await.unwrap();

    // Skipped and with everything else failing, the result says so.
    let credentials = Credentials {
        key: saved_key(&fixture("id_encrypted"), None).key,
        password: saved_password("wrong").password,
    };
    let error = sign_in(options_with(&server, credentials), &typist)
        .await
        .unwrap_err();
    assert!(
        matches!(
            error,
            SshError::AuthFailed {
                key_unusable: true,
                ..
            }
        ),
        "{error}"
    );
}

#[tokio::test]
async fn partial_success_from_key_to_keyboard_interactive() {
    let policy = AuthPolicy {
        rounds: vec![code_round()],
        required: vec![MethodKind::PublicKey, MethodKind::KeyboardInteractive],
        ..AuthPolicy::offering(&[MethodKind::PublicKey])
    };
    let server = TestServer::start_with("host_a", policy).await;
    let typist = Typist::typing(vec![Some(vec![CODE])]);

    let session = sign_in(
        options_with(&server, saved_key(&fixture("id_ed25519"), None)),
        &typist,
    )
    .await
    .unwrap();
    session.close().await.unwrap();
    assert_eq!(typist.asked().len(), 1);
    assert_eq!(server.observed().answers, vec![vec![CODE.to_owned()]]);
}

#[tokio::test]
async fn partial_success_lets_a_saved_password_fill_the_next_step() {
    let policy = AuthPolicy {
        rounds: vec![password_round()],
        required: vec![MethodKind::PublicKey, MethodKind::KeyboardInteractive],
        ..AuthPolicy::offering(&[MethodKind::PublicKey])
    };
    let server = TestServer::start_with("host_a", policy).await;
    let typist = Typist::silent();

    let session = sign_in(options_with(&server, key_and_password(PASSWORD)), &typist)
        .await
        .unwrap();
    session.close().await.unwrap();
    assert!(typist.asked().is_empty());
}

#[tokio::test]
async fn partial_success_from_password_treats_the_next_prompt_as_a_second_factor() {
    let policy = AuthPolicy {
        rounds: vec![code_round()],
        required: vec![MethodKind::Password, MethodKind::KeyboardInteractive],
        ..AuthPolicy::offering(&[MethodKind::Password])
    };
    let server = TestServer::start_with("host_a", policy).await;
    let typist = Typist::typing(vec![Some(vec![CODE])]);

    let session = sign_in(options_with(&server, saved_password(PASSWORD)), &typist)
        .await
        .unwrap();
    session.close().await.unwrap();
    assert_eq!(server.observed().answers, vec![vec![CODE.to_owned()]]);
}

#[tokio::test]
async fn partial_success_needing_a_method_with_no_credential_reports_what_was_tried() {
    let policy = AuthPolicy {
        required: vec![MethodKind::Password, MethodKind::PublicKey],
        ..AuthPolicy::offering(&[MethodKind::Password])
    };
    let server = TestServer::start_with("host_a", policy).await;
    let typist = Typist::silent();

    let error = sign_in(options_with(&server, saved_password(PASSWORD)), &typist)
        .await
        .unwrap_err();
    assert_eq!(attempted(&error), vec![AuthKind::Password]);
}

#[tokio::test]
async fn when_everything_fails_the_error_names_each_method_and_no_secret() {
    let policy = AuthPolicy {
        reject_keys: true,
        rounds: vec![password_round()],
        ..AuthPolicy::offering(&[
            MethodKind::KeyboardInteractive,
            MethodKind::Password,
            MethodKind::PublicKey,
        ])
    };
    let server = TestServer::start_with("host_a", policy).await;
    let saved = "saved-secret-do-not-log";
    let typed = "typed-secret-do-not-log";
    let typist = Typist::typing(vec![Some(vec![typed])]);

    let error = sign_in(options_with(&server, key_and_password(saved)), &typist)
        .await
        .unwrap_err();
    assert_eq!(
        attempted(&error),
        vec![
            AuthKind::PublicKey,
            AuthKind::Password,
            AuthKind::KeyboardInteractive,
        ],
        "this order, whatever order the server lists them in"
    );
    let shown = format!("{error} {error:?}");
    assert!(shown.contains("publickey, password, keyboard-interactive"));
    assert!(!shown.contains(saved) && !shown.contains(typed));
}

#[tokio::test]
async fn a_server_hanging_up_after_too_many_failures_is_still_a_named_failure() {
    let policy = AuthPolicy {
        reject_keys: true,
        max_attempts: Some(1),
        ..AuthPolicy::default()
    };
    let server = TestServer::start_with("host_a", policy).await;
    let typist = Typist::silent();

    let error = sign_in(options_with(&server, key_and_password("wrong")), &typist)
        .await
        .unwrap_err();
    assert_eq!(attempted(&error)[0], AuthKind::PublicKey);
}

#[tokio::test]
async fn a_server_that_needs_nothing_asks_for_nothing() {
    let policy = AuthPolicy {
        allow_none: true,
        ..AuthPolicy::default()
    };
    let server = TestServer::start_with("host_a", policy).await;
    let typist = Typist::silent();

    let session = sign_in(options_with(&server, Credentials::default()), &typist)
        .await
        .unwrap();
    session.close().await.unwrap();
    assert!(typist.asked().is_empty());
}

#[tokio::test]
async fn an_encrypted_key_with_its_passphrase_still_works_alongside_a_password() {
    let server = TestServer::start("host_a").await;
    let typist = Typist::silent();
    let credentials = Credentials {
        key: saved_key(&fixture("id_encrypted"), Some(KEY_PASSPHRASE)).key,
        password: saved_password("unused").password,
    };

    let session = sign_in(options_with(&server, credentials), &typist)
        .await
        .unwrap();
    session.close().await.unwrap();
    assert!(server.observed().passwords.is_empty());
}
