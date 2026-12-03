//! Vectrune native extension v1 ABI for OS-native local secrets vault (@Vault).

use serde::Deserialize;
use serde_json::{json, Value};
use std::{ffi::c_void, panic::catch_unwind, ptr, slice};

pub mod backend;

use backend::{VaultConfig, VaultError, VaultInstance};

const MAX_INPUT_BYTES: usize = 8 * 1024 * 1024;
const INVALID: i32 = 1;
const INTERNAL: i32 = 3;
const INVALID_JSON: &[u8] = br#"{"error":"invalid input"}"#;
const INTERNAL_JSON: &[u8] = br#"{"error":"internal connector error"}"#;
const CREATED_JSON: &[u8] = br#"{"created":true}"#;

#[repr(C)]
pub struct Buffer {
    pub data: *mut u8,
    pub len: usize,
}

struct Instance {
    vault: Option<VaultInstance>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Config {
    vault: Option<VaultConfig>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Request {
    version: u32,
    action: String,
    input: Value,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Execute {
    action: String,
    input: Value,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct KeyInput {
    key: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct SetInput {
    key: String,
    value: String,
}

fn outcome(result: Result<Value, VaultError>) -> (i32, Vec<u8>) {
    let payload = match result {
        Ok(value) => json!({"outcome": "acknowledged", "result": value}),
        Err(_) => json!({"outcome": "failed"}),
    };
    (
        0,
        serde_json::to_vec(&payload).expect("serializable outcome"),
    )
}

fn execute(instance: &mut Instance, input: Value) -> (i32, Vec<u8>) {
    let Ok(request) = serde_json::from_value::<Execute>(input) else {
        return (INVALID, INVALID_JSON.to_vec());
    };
    let Some(vault) = instance.vault.as_ref() else {
        return (0, br#"{"outcome":"failed"}"#.to_vec());
    };

    match request.action.as_str() {
        "vault.get" => match serde_json::from_value::<KeyInput>(request.input) {
            Ok(args) => outcome(vault.get(&args.key).map(|value| {
                json!({
                    "key": args.key,
                    "value": value,
                    "service": vault.service(),
                    "type": vault.backend_type(),
                })
            })),
            Err(_) => (0, br#"{"outcome":"failed"}"#.to_vec()),
        },
        "vault.set" => match serde_json::from_value::<SetInput>(request.input) {
            Ok(args) => outcome(vault.set(&args.key, &args.value).map(|()| {
                json!({
                    "key": args.key,
                    "stored": true,
                    "service": vault.service(),
                    "type": vault.backend_type(),
                })
            })),
            Err(_) => (0, br#"{"outcome":"failed"}"#.to_vec()),
        },
        "vault.delete" => match serde_json::from_value::<KeyInput>(request.input) {
            Ok(args) => outcome(vault.delete(&args.key).map(|()| {
                json!({
                    "key": args.key,
                    "deleted": true,
                    "service": vault.service(),
                })
            })),
            Err(_) => (0, br#"{"outcome":"failed"}"#.to_vec()),
        },
        "vault.has" => match serde_json::from_value::<KeyInput>(request.input) {
            Ok(args) => outcome(vault.has(&args.key).map(|exists| {
                json!({
                    "key": args.key,
                    "exists": exists,
                    "service": vault.service(),
                    "type": vault.backend_type(),
                })
            })),
            Err(_) => (0, br#"{"outcome":"failed"}"#.to_vec()),
        },
        _ => (INVALID, INVALID_JSON.to_vec()),
    }
}

unsafe fn input<'a>(data: *const u8, len: usize) -> Option<&'a [u8]> {
    if data.is_null() || len > MAX_INPUT_BYTES {
        return None;
    }
    Some(slice::from_raw_parts(data, len))
}

unsafe fn response(out: *mut Buffer, data: &[u8]) {
    let bytes = data.to_vec().into_boxed_slice();
    (*out) = Buffer {
        len: bytes.len(),
        data: Box::into_raw(bytes) as *mut u8,
    };
}

#[no_mangle]
pub extern "C" fn vectrune_extension_abi_version() -> u32 {
    1
}

/// # Safety
/// Pointers must satisfy the Vectrune extension v1 ABI.
#[no_mangle]
pub unsafe extern "C" fn vectrune_extension_create(
    config: *const u8,
    len: usize,
    instance: *mut *mut c_void,
    out: *mut Buffer,
) -> i32 {
    if instance.is_null() || out.is_null() {
        return INVALID;
    }
    *instance = ptr::null_mut();
    *out = Buffer {
        data: ptr::null_mut(),
        len: 0,
    };
    match catch_unwind(|| {
        let config = match input(config, len)
            .and_then(|bytes| serde_json::from_slice::<Config>(bytes).ok())
        {
            Some(config) => config,
            None => {
                response(out, INVALID_JSON);
                return INVALID;
            }
        };
        let vault = match config.vault {
            Some(cfg) => match VaultInstance::new(cfg) {
                Ok(v) => Some(v),
                Err(VaultError::InvalidConfig(_)) => {
                    response(out, INVALID_JSON);
                    return INVALID;
                }
                Err(_) => {
                    response(out, INTERNAL_JSON);
                    return INTERNAL;
                }
            },
            None => None,
        };
        response(out, CREATED_JSON);
        *instance = Box::into_raw(Box::new(Instance { vault })).cast();
        0
    }) {
        Ok(status) => status,
        Err(_) => {
            if !(*out).data.is_null() {
                vectrune_extension_free(ptr::read(out));
            }
            response(out, INTERNAL_JSON);
            INTERNAL
        }
    }
}

/// # Safety
/// Pointers and instance lifetime must satisfy the Vectrune extension v1 ABI.
#[no_mangle]
pub unsafe extern "C" fn vectrune_extension_invoke(
    instance: *mut c_void,
    request: *const u8,
    len: usize,
    out: *mut Buffer,
) -> i32 {
    if out.is_null() {
        return INVALID;
    }
    *out = Buffer {
        data: ptr::null_mut(),
        len: 0,
    };
    match catch_unwind(|| {
        let request =
            input(request, len).and_then(|bytes| serde_json::from_slice::<Request>(bytes).ok());
        let (status, body) = match request {
            Some(request) if !instance.is_null() && request.version == 1 => {
                let instance = &mut *instance.cast::<Instance>();
                match (request.action.as_str(), request.input) {
                    ("extension.describe", Value::Null) => (
                        0,
                        br#"{"version":1,"owner":"vault","sections":["Vault"],"actions":["vault.get","vault.set","vault.delete","vault.has"],"execution":1}"#.to_vec(),
                    ),
                    ("extension.execute", input) => execute(instance, input),
                    _ => (INVALID, INVALID_JSON.to_vec()),
                }
            }
            _ => (INVALID, INVALID_JSON.to_vec()),
        };
        response(out, &body);
        status
    }) {
        Ok(status) => status,
        Err(_) => {
            if !(*out).data.is_null() {
                vectrune_extension_free(ptr::read(out));
            }
            response(out, INTERNAL_JSON);
            INTERNAL
        }
    }
}

/// # Safety
/// Buffer must have been allocated by this library.
#[no_mangle]
pub unsafe extern "C" fn vectrune_extension_free(buffer: Buffer) {
    if !buffer.data.is_null() {
        let _ = catch_unwind(|| {
            let slice = ptr::slice_from_raw_parts_mut(buffer.data, buffer.len);
            drop(Box::from_raw(slice));
        });
    }
}

/// # Safety
/// Instance must have been created by `vectrune_extension_create` and not yet destroyed.
#[no_mangle]
pub unsafe extern "C" fn vectrune_extension_destroy(instance: *mut c_void) {
    if !instance.is_null() {
        let _ = catch_unwind(|| {
            drop(Box::from_raw(instance.cast::<Instance>()));
        });
    }
}
