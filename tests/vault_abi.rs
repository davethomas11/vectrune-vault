use serde_json::{json, Value};
use std::ffi::c_void;
use vectrune_vault::{
    vectrune_extension_abi_version, vectrune_extension_create, vectrune_extension_destroy,
    vectrune_extension_free, vectrune_extension_invoke, Buffer,
};

unsafe fn call_create(config: &Value) -> (i32, *mut c_void, Value) {
    let bytes = serde_json::to_vec(config).unwrap();
    let mut instance: *mut c_void = std::ptr::null_mut();
    let mut out = Buffer {
        data: std::ptr::null_mut(),
        len: 0,
    };
    let status = vectrune_extension_create(bytes.as_ptr(), bytes.len(), &mut instance, &mut out);
    let body = if out.data.is_null() {
        Value::Null
    } else {
        let slice = std::slice::from_raw_parts(out.data, out.len);
        let parsed = serde_json::from_slice(slice).unwrap();
        vectrune_extension_free(out);
        parsed
    };
    (status, instance, body)
}

unsafe fn call_invoke(instance: *mut c_void, req: &Value) -> (i32, Value) {
    let bytes = serde_json::to_vec(req).unwrap();
    let mut out = Buffer {
        data: std::ptr::null_mut(),
        len: 0,
    };
    let status = vectrune_extension_invoke(instance, bytes.as_ptr(), bytes.len(), &mut out);
    let body = if out.data.is_null() {
        Value::Null
    } else {
        let slice = std::slice::from_raw_parts(out.data, out.len);
        let parsed = serde_json::from_slice(slice).unwrap();
        vectrune_extension_free(out);
        parsed
    };
    (status, body)
}

#[test]
fn abi_discovery_returns_vault_descriptor() {
    assert_eq!(vectrune_extension_abi_version(), 1);
    unsafe {
        let (status, instance, _) = call_create(&json!({}));
        assert_eq!(status, 0);
        assert!(!instance.is_null());

        let (inv_status, desc) = call_invoke(
            instance,
            &json!({"version": 1, "action": "extension.describe", "input": null}),
        );
        assert_eq!(inv_status, 0);
        assert_eq!(desc["owner"], "vault");
        assert_eq!(desc["sections"], json!(["Vault"]));
        assert_eq!(
            desc["actions"],
            json!(["vault.get", "vault.set", "vault.delete", "vault.has"])
        );
        vectrune_extension_destroy(instance);
    }
}

#[test]
fn memory_vault_enforces_allowlist_and_roundtrips_secrets() {
    unsafe {
        let (status, instance, _) = call_create(&json!({
            "vault": {
                "type": "memory",
                "service": "vectrune-test",
                "allow_keys": ["cloudflare-api-token"]
            }
        }));
        assert_eq!(status, 0);

        // Initially absent
        let (_, has_before) = call_invoke(
            instance,
            &json!({
                "version": 1,
                "action": "extension.execute",
                "input": { "action": "vault.has", "input": { "key": "cloudflare-api-token" } }
            }),
        );
        assert_eq!(has_before["outcome"], "acknowledged");
        assert_eq!(has_before["result"]["exists"], false);

        // Set allowlisted key
        let (_, set_resp) = call_invoke(
            instance,
            &json!({
                "version": 1,
                "action": "extension.execute",
                "input": { "action": "vault.set", "input": { "key": "cloudflare-api-token", "value": "cf-secret-123" } }
            }),
        );
        assert_eq!(set_resp["outcome"], "acknowledged");
        assert_eq!(set_resp["result"]["stored"], true);

        // Get allowlisted key
        let (_, get_resp) = call_invoke(
            instance,
            &json!({
                "version": 1,
                "action": "extension.execute",
                "input": { "action": "vault.get", "input": { "key": "cloudflare-api-token" } }
            }),
        );
        assert_eq!(get_resp["outcome"], "acknowledged");
        assert_eq!(get_resp["result"]["value"], "cf-secret-123");

        // Disallowed key is rejected
        let (_, denied) = call_invoke(
            instance,
            &json!({
                "version": 1,
                "action": "extension.execute",
                "input": { "action": "vault.get", "input": { "key": "other-secret" } }
            }),
        );
        assert_eq!(denied["outcome"], "failed");

        // Delete key
        let (_, del_resp) = call_invoke(
            instance,
            &json!({
                "version": 1,
                "action": "extension.execute",
                "input": { "action": "vault.delete", "input": { "key": "cloudflare-api-token" } }
            }),
        );
        assert_eq!(del_resp["outcome"], "acknowledged");
        assert_eq!(del_resp["result"]["deleted"], true);

        vectrune_extension_destroy(instance);
    }
}

#[test]
fn read_only_vault_blocks_writes() {
    unsafe {
        let (status, instance, _) = call_create(&json!({
            "vault": {
                "type": "memory",
                "service": "vectrune-ro",
                "allow_keys": ["token"],
                "read_only": true
            }
        }));
        assert_eq!(status, 0);

        let (_, set_resp) = call_invoke(
            instance,
            &json!({
                "version": 1,
                "action": "extension.execute",
                "input": { "action": "vault.set", "input": { "key": "token", "value": "nope" } }
            }),
        );
        assert_eq!(set_resp["outcome"], "failed");

        let (_, del_resp) = call_invoke(
            instance,
            &json!({
                "version": 1,
                "action": "extension.execute",
                "input": { "action": "vault.delete", "input": { "key": "token" } }
            }),
        );
        assert_eq!(del_resp["outcome"], "failed");
        vectrune_extension_destroy(instance);
    }
}

#[test]
fn unsupported_vault_type_is_rejected() {
    unsafe {
        let (status, instance, _) = call_create(&json!({
            "vault": {
                "type": "aws-future",
                "service": "vectrune",
                "allow_keys": ["token"]
            }
        }));
        assert_ne!(status, 0);
        assert!(instance.is_null());
    }
}
