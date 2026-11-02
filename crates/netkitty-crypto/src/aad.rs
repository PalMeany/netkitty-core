//! Associated data strings. Formatting a [`Uuid`] gives the lowercase hyphenated form the
//! spec requires, so a value bound here cannot differ by case.

use uuid::Uuid;

pub fn account_key_aad(account_id: &Uuid) -> String {
    format!("netkitty/v1/account-key|{account_id}")
}

pub fn recovery_wrap_aad(account_id: &Uuid) -> String {
    format!("netkitty/v1/recovery-wrap|{account_id}")
}

pub fn x25519_aad(account_id: &Uuid) -> String {
    format!("netkitty/v1/x25519|{account_id}")
}

pub fn vault_key_aad(account_id: &Uuid, vault_id: &Uuid) -> String {
    format!("netkitty/v1/vault-key|{account_id}|{vault_id}")
}

pub fn vault_meta_aad(vault_id: &Uuid) -> String {
    format!("netkitty/v1/vault-meta|{vault_id}")
}

pub fn item_aad(vault_id: &Uuid, item_id: &Uuid) -> String {
    format!("netkitty/v1/item|{vault_id}|{item_id}")
}
