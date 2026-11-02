//! A device that behaves like a real client: its own store, API client and engine.
#![allow(dead_code)]

use std::sync::{Arc, Mutex, MutexGuard};

use netkitty_crypto::{AccountKey, SecretKey, random_uuid};
use netkitty_model::{Host, Item, ItemData, Visibility, seal_item};
use netkitty_store::Store;
use netkitty_sync::{
    ApiClient, DeviceInfo, HttpTransport, IssuedSecrets, NewAccount, Platform, Result,
    SecurityMode, ServerUrl, SyncEngine, SyncReport, login, register,
};
use uuid::Uuid;

pub const PASSWORD: &str = "correct horse battery staple";
pub const NEW_PASSWORD: &str = "a different long passphrase";

pub struct Device {
    pub store: Arc<Mutex<Store>>,
    pub api: Arc<ApiClient>,
    pub engine: SyncEngine<Store>,
    pub device: DeviceInfo,
}

impl Device {
    pub fn new(name: &str, server: &ServerUrl, transport: Arc<dyn HttpTransport>) -> Self {
        let store = Store::open_in_memory().unwrap();
        let device = DeviceInfo {
            id: store.device_id(),
            name: name.to_owned(),
            platform: Platform::Macos,
        };
        let api = Arc::new(ApiClient::new(server.clone(), transport));
        let store = Arc::new(Mutex::new(store));
        let engine = SyncEngine::new(api.clone(), store.clone());
        Self {
            store,
            api,
            engine,
            device,
        }
    }

    pub fn store(&self) -> MutexGuard<'_, Store> {
        self.store.lock().unwrap()
    }

    /// First run: a local vault, with no account.
    pub fn start_local(&self) -> Uuid {
        let key = AccountKey::generate().unwrap();
        self.store().create_local(&key).unwrap().vault_id
    }

    /// Registers the local vault, as a user who started offline would.
    pub async fn register(&self, email: &str, password: &str, mode: SecurityMode) -> IssuedSecrets {
        self.try_register(email, password, mode).await.unwrap()
    }

    pub async fn try_register(
        &self,
        email: &str,
        password: &str,
        mode: SecurityMode,
    ) -> Result<IssuedSecrets> {
        if self.store().account_id().unwrap().is_none() {
            self.start_local();
        }
        let (account_id, account_key) = {
            let store = self.store();
            (
                store.account_id().unwrap().unwrap(),
                store.account_key().unwrap(),
            )
        };
        let outcome = register(
            &self.api,
            account_id,
            &account_key,
            NewAccount {
                email,
                password,
                mode,
                invite_code: None,
                device: &self.device,
            },
        )
        .await?;
        self.store()
            .mark_registered(self.api.server().as_str(), email)
            .unwrap();
        Ok(outcome.secrets)
    }

    pub async fn login(
        &self,
        email: &str,
        password: &str,
        secret: Option<&SecretKey>,
    ) -> Result<()> {
        let outcome = login(&self.api, email, password, secret, &self.device).await?;
        self.store()
            .adopt_account(outcome.account_id, &outcome.account_key)
            .unwrap();
        self.store()
            .mark_registered(self.api.server().as_str(), email)
            .unwrap();
        Ok(())
    }

    pub async fn sync(&self) -> SyncReport {
        self.engine.sync_all().await.unwrap()
    }

    pub fn vault(&self) -> Uuid {
        self.store().primary_vault().unwrap().id
    }

    pub fn add_host(&self, label: &str) -> Uuid {
        let vault = self.vault();
        self.store()
            .insert(&vault, &ItemData::Host(Host::new(label, "192.0.2.1")))
            .unwrap()
    }

    pub fn set_label(&self, id: &Uuid, label: &str) {
        let vault = self.vault();
        self.store()
            .update(&vault, id, &ItemData::Host(Host::new(label, "192.0.2.1")))
            .unwrap();
    }

    pub fn delete(&self, id: &Uuid) {
        let vault = self.vault();
        self.store().delete(&vault, id).unwrap();
    }

    pub fn label(&self, id: &Uuid) -> Option<String> {
        let vault = self.vault();
        let store = self.store();
        let session = store.session(&vault).unwrap();
        let item = session.get(id)?;
        if item.visibility() != Visibility::Visible {
            return None;
        }
        match item.typed() {
            Ok(Some(ItemData::Host(host))) => Some(host.label.clone()),
            _ => None,
        }
    }

    pub fn is_deleted(&self, id: &Uuid) -> bool {
        let vault = self.vault();
        let store = self.store();
        let session = store.session(&vault).unwrap();
        session
            .get(id)
            .is_some_and(|item| item.visibility() == Visibility::Deleted)
    }

    pub fn item(&self, id: &Uuid) -> Option<Item> {
        let vault = self.vault();
        let store = self.store();
        store.session(&vault).unwrap().get(id).cloned()
    }

    pub fn conflict_count(&self) -> usize {
        let vault = self.vault();
        self.store().conflicts(&vault).unwrap().len()
    }

    /// Seals an item directly, as another client would have written it.
    pub fn seal(&self, id: &Uuid, item: &Item) -> Vec<u8> {
        let vault = self.vault();
        let store = self.store();
        seal_item(store.session(&vault).unwrap().key(), &vault, id, item).unwrap()
    }

    pub fn new_item_id() -> Uuid {
        random_uuid().unwrap()
    }
}

/// A unique address, so that runs against a real server do not collide.
pub fn unique_email() -> String {
    format!("user-{}@example.com", random_uuid().unwrap())
}
