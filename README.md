# Vectrune Vault (`@Vault`)

Cross-platform, OS-native secrets vault add-on for Vectrune apps.

Stores and retrieves secrets directly through your operating system's native encrypted credential store — **zero plaintext files, zero cloud accounts, \$0 forever**:

- **macOS:** Keychain (Apple Security Framework — persists across reboots)
- **Windows:** Windows Credential Manager (native store behind PowerShell SecretManagement — persists across reboots)
- **Linux:** Linux Kernel Keyring (`keyutils` — lives in kernel memory and is cleared on reboot; re-populate secrets after reboot or use a persistent backend)

Designed around a pluggable `VaultBackend` trait (`type = "local"` by default) so future cloud providers (`aws-ssm`, `aws-secrets-manager`, `azure-keyvault`, `gcp-secret-manager`) can plug into the same `@Vault` declaration without changing your Rune routes.

## Declared Section & Actions

`vectrune.toml` contributes:
- Section: `@Vault/<instance>`
- Actions:
  - `vault.get <instance> {"key": "..."}` — returns `{"key": "...", "value": "..."}` (fails if missing or not in `allow_keys`).
  - `vault.set <instance> {"key": "...", "value": "..."}` — stores or updates a secret in the vault.
  - `vault.delete <instance> {"key": "..."}` — removes a secret from the vault.
  - `vault.has <instance> {"key": "..."}` — returns `{"key": "...", "exists": true|false}` without exposing the secret value.

## Configuration Fields

| Field | Required | Default | Description |
| --- | --- | --- | --- |
| `type` | No | `"local"` | Backend type: `"local"` (OS native keychain) or `"memory"` (ephemeral in-memory backend for tests). Future: cloud providers. |
| `service` | Yes | — | Namespace / service prefix in the OS credential store (e.g. `"vectrune"`). |
| `allow_keys` | Yes | — | Explicit allowlist of key names this `@Vault` instance may access. Prevents arbitrary keychain reads. |
| `read_only` | No | `false` | When `true`, blocks `vault.set` and `vault.delete`. |

## Security Notes

- **Bind local apps to loopback (`host = 127.0.0.1`)** and protect mutating routes (`vault.set`, `vault.delete`) with an explicit auth header (such as `Authorization: Bearer ...`) so other websites cannot trigger them via cross-site browser requests.
- **Set `read_only = true`** on `@Vault` instances that only need to read secrets.
- **Do not pass raw HTTP request bodies directly** into `vault.set`; extract explicit fields (`key`, `value`) after validation.
- **Linux reboot persistence:** On Linux, the default `linux-native` kernel keyring (`keyutils`) is stored in kernel RAM and does not survive a reboot.

## Example

```rune
import "pkg:vault"

@App
type = REST
host = 127.0.0.1
port = 3000

@Vault/local
type = "local"
service = "vectrune"
allow_keys = ["cloudflare-account-id", "cloudflare-api-token"]

@Route/GET /secrets/check
run:
    req = {"key": "cloudflare-api-token"}
    res = vault.has local req
    respond 200 res
```
