use serde::{Deserialize, Deserializer};
use serde_json::Value;
use std::collections::{BTreeSet, HashMap};
use std::sync::Mutex;

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct VaultConfig {
    #[serde(rename = "type", default = "default_backend_type")]
    pub backend_type: String,
    pub service: String,
    #[serde(deserialize_with = "deserialize_allow_keys")]
    pub allow_keys: Vec<String>,
    #[serde(default)]
    pub read_only: bool,
}

fn deserialize_allow_keys<'de, D>(deserializer: D) -> Result<Vec<String>, D::Error>
where
    D: Deserializer<'de>,
{
    let val = Value::deserialize(deserializer)?;
    match val {
        Value::Array(items) => items
            .into_iter()
            .map(|v| {
                v.as_str()
                    .map(String::from)
                    .ok_or_else(|| serde::de::Error::custom("allow_keys entries must be strings"))
            })
            .collect(),
        Value::String(raw) => {
            let trimmed = raw.trim();
            if trimmed.starts_with('[') {
                serde_json::from_str::<Vec<String>>(trimmed).map_err(serde::de::Error::custom)
            } else {
                Ok(trimmed
                    .split(',')
                    .map(|s| s.trim().trim_matches('"').trim_matches('\'').to_string())
                    .filter(|s| !s.is_empty())
                    .collect())
            }
        }
        _ => Err(serde::de::Error::custom(
            "allow_keys must be an array of strings or comma-separated string",
        )),
    }
}

fn default_backend_type() -> String {
    "local".to_string()
}

#[derive(Debug)]
pub enum VaultError {
    InvalidConfig(String),
    NotAllowed(String),
    NotFound(String),
    ReadOnly,
    Backend(String),
}

/// Pluggable secrets backend trait.
///
/// `local` uses the OS-native encrypted credential store via `keyring`
/// (macOS Keychain, Windows Credential Manager, and on Linux: Freedesktop
/// Secret Service for reboot-persistent storage with automatic `keyutils`
/// fallback on headless systems without D-Bus).
/// Future cloud providers (`aws-ssm`, `azure-keyvault`, etc.) implement this same trait.
pub trait VaultBackend: Send + Sync {
    fn get(&self, key: &str) -> Result<String, VaultError>;
    fn set(&self, key: &str, value: &str) -> Result<(), VaultError>;
    fn delete(&self, key: &str) -> Result<(), VaultError>;
    fn has(&self, key: &str) -> Result<bool, VaultError> {
        match self.get(key) {
            Ok(_) => Ok(true),
            Err(VaultError::NotFound(_)) => Ok(false),
            Err(e) => Err(e),
        }
    }
}

pub struct LocalKeyringBackend {
    service: String,
}

impl LocalKeyringBackend {
    pub fn new(service: String) -> Self {
        Self { service }
    }

    #[cfg(target_os = "linux")]
    fn secret_service_credential(&self, key: &str) -> Result<Box<keyring::Credential>, VaultError> {
        keyring::secret_service::default_credential_builder()
            .build(None, &self.service, key)
            .map_err(|e| VaultError::Backend(format!("secret-service init failed: {e}")))
    }

    #[cfg(target_os = "linux")]
    fn keyutils_credential(&self, key: &str) -> Result<Box<keyring::Credential>, VaultError> {
        keyring::keyutils::default_credential_builder()
            .build(None, &self.service, key)
            .map_err(|e| VaultError::Backend(format!("keyutils init failed: {e}")))
    }
}

#[cfg(not(target_os = "linux"))]
impl VaultBackend for LocalKeyringBackend {
    fn get(&self, key: &str) -> Result<String, VaultError> {
        let entry = keyring::Entry::new(&self.service, key)
            .map_err(|e| VaultError::Backend(format!("keyring init failed: {e}")))?;
        match entry.get_password() {
            Ok(secret) => Ok(secret),
            Err(keyring::Error::NoEntry) => Err(VaultError::NotFound(key.to_string())),
            Err(e) => Err(VaultError::Backend(format!("keyring read failed: {e}"))),
        }
    }

    fn set(&self, key: &str, value: &str) -> Result<(), VaultError> {
        let entry = keyring::Entry::new(&self.service, key)
            .map_err(|e| VaultError::Backend(format!("keyring init failed: {e}")))?;
        entry
            .set_password(value)
            .map_err(|e| VaultError::Backend(format!("keyring write failed: {e}")))
    }

    fn delete(&self, key: &str) -> Result<(), VaultError> {
        let entry = keyring::Entry::new(&self.service, key)
            .map_err(|e| VaultError::Backend(format!("keyring init failed: {e}")))?;
        match entry.delete_credential() {
            Ok(()) => Ok(()),
            Err(keyring::Error::NoEntry) => Err(VaultError::NotFound(key.to_string())),
            Err(e) => Err(VaultError::Backend(format!("keyring delete failed: {e}"))),
        }
    }
}

#[cfg(target_os = "linux")]
impl VaultBackend for LocalKeyringBackend {
    fn get(&self, key: &str) -> Result<String, VaultError> {
        let cred = self.secret_service_credential(key)?;
        match cred.get_password() {
            Ok(secret) => Ok(secret),
            Err(keyring::Error::NoEntry) => Err(VaultError::NotFound(key.to_string())),
            Err(keyring::Error::NoStorageAccess(_)) => {
                let fallback = self.keyutils_credential(key)?;
                match fallback.get_password() {
                    Ok(secret) => Ok(secret),
                    Err(keyring::Error::NoEntry) => Err(VaultError::NotFound(key.to_string())),
                    Err(e) => Err(VaultError::Backend(format!("keyutils read failed: {e}"))),
                }
            }
            Err(e) => Err(VaultError::Backend(format!(
                "secret-service read failed: {e}"
            ))),
        }
    }

    fn set(&self, key: &str, value: &str) -> Result<(), VaultError> {
        let cred = self.secret_service_credential(key)?;
        match cred.set_password(value) {
            Ok(()) => Ok(()),
            Err(keyring::Error::NoStorageAccess(_)) => {
                let fallback = self.keyutils_credential(key)?;
                fallback
                    .set_password(value)
                    .map_err(|e| VaultError::Backend(format!("keyutils write failed: {e}")))
            }
            Err(e) => Err(VaultError::Backend(format!(
                "secret-service write failed: {e}"
            ))),
        }
    }

    fn delete(&self, key: &str) -> Result<(), VaultError> {
        let cred = self.secret_service_credential(key)?;
        match cred.delete_credential() {
            Ok(()) => Ok(()),
            Err(keyring::Error::NoEntry) => Err(VaultError::NotFound(key.to_string())),
            Err(keyring::Error::NoStorageAccess(_)) => {
                let fallback = self.keyutils_credential(key)?;
                match fallback.delete_credential() {
                    Ok(()) => Ok(()),
                    Err(keyring::Error::NoEntry) => Err(VaultError::NotFound(key.to_string())),
                    Err(e) => Err(VaultError::Backend(format!("keyutils delete failed: {e}"))),
                }
            }
            Err(e) => Err(VaultError::Backend(format!(
                "secret-service delete failed: {e}"
            ))),
        }
    }
}

/// Ephemeral in-memory backend for deterministic unit tests and headless CI.
pub struct MemoryBackend {
    store: Mutex<HashMap<String, String>>,
}

impl MemoryBackend {
    pub fn new() -> Self {
        Self {
            store: Mutex::new(HashMap::new()),
        }
    }
}

impl Default for MemoryBackend {
    fn default() -> Self {
        Self::new()
    }
}

impl VaultBackend for MemoryBackend {
    fn get(&self, key: &str) -> Result<String, VaultError> {
        let guard = self
            .store
            .lock()
            .map_err(|_| VaultError::Backend("memory lock poisoned".to_string()))?;
        guard
            .get(key)
            .cloned()
            .ok_or_else(|| VaultError::NotFound(key.to_string()))
    }

    fn set(&self, key: &str, value: &str) -> Result<(), VaultError> {
        let mut guard = self
            .store
            .lock()
            .map_err(|_| VaultError::Backend("memory lock poisoned".to_string()))?;
        guard.insert(key.to_string(), value.to_string());
        Ok(())
    }

    fn delete(&self, key: &str) -> Result<(), VaultError> {
        let mut guard = self
            .store
            .lock()
            .map_err(|_| VaultError::Backend("memory lock poisoned".to_string()))?;
        guard
            .remove(key)
            .map(|_| ())
            .ok_or_else(|| VaultError::NotFound(key.to_string()))
    }
}

pub struct VaultInstance {
    backend_type: String,
    service: String,
    allow_keys: BTreeSet<String>,
    read_only: bool,
    backend: Box<dyn VaultBackend>,
}

fn valid_identifier(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= 128
        && value
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'/'))
}

impl VaultInstance {
    pub fn new(config: VaultConfig) -> Result<Self, VaultError> {
        if !valid_identifier(&config.service) {
            return Err(VaultError::InvalidConfig(
                "service must be 1-128 ASCII alphanumeric, '-', '_', '.', or '/' characters"
                    .to_string(),
            ));
        }
        if config.allow_keys.is_empty() {
            return Err(VaultError::InvalidConfig(
                "allow_keys must contain at least one allowed key name".to_string(),
            ));
        }
        let mut allow_keys = BTreeSet::new();
        for key in &config.allow_keys {
            if !valid_identifier(key) {
                return Err(VaultError::InvalidConfig(format!(
                    "Invalid key name in allow_keys: '{key}'"
                )));
            }
            allow_keys.insert(key.clone());
        }

        let backend_type = config.backend_type.trim().to_ascii_lowercase();
        let backend: Box<dyn VaultBackend> = match backend_type.as_str() {
            "local" => Box::new(LocalKeyringBackend::new(config.service.clone())),
            "memory" => Box::new(MemoryBackend::new()),
            other => {
                return Err(VaultError::InvalidConfig(format!(
                    "Unsupported vault type '{other}'. Supported types: 'local', 'memory'."
                )));
            }
        };

        Ok(Self {
            backend_type,
            service: config.service,
            allow_keys,
            read_only: config.read_only,
            backend,
        })
    }

    fn ensure_allowed(&self, key: &str) -> Result<(), VaultError> {
        if !self.allow_keys.contains(key) {
            return Err(VaultError::NotAllowed(key.to_string()));
        }
        Ok(())
    }

    pub fn backend_type(&self) -> &str {
        &self.backend_type
    }

    pub fn service(&self) -> &str {
        &self.service
    }

    pub fn get(&self, key: &str) -> Result<String, VaultError> {
        self.ensure_allowed(key)?;
        self.backend.get(key)
    }

    pub fn set(&self, key: &str, value: &str) -> Result<(), VaultError> {
        self.ensure_allowed(key)?;
        if self.read_only {
            return Err(VaultError::ReadOnly);
        }
        self.backend.set(key, value)
    }

    pub fn delete(&self, key: &str) -> Result<(), VaultError> {
        self.ensure_allowed(key)?;
        if self.read_only {
            return Err(VaultError::ReadOnly);
        }
        self.backend.delete(key)
    }

    pub fn has(&self, key: &str) -> Result<bool, VaultError> {
        self.ensure_allowed(key)?;
        self.backend.has(key)
    }
}
