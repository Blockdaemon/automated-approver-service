# Automated Approver Service

Reference implementation for testing CWP approvals. The service subscribes to the CWP events WebSocket, ECDSA P-256-signs `make transaction`, `transfer`, `call smart contract`, and `deploy smart contract` intents, and posts approve or reject with a `cwp_` API key. Other operation types are skipped. 

Download `automated-approver-service-<os>-<arch>` from [GitHub Releases](https://github.com/Blockdaemon/automated-approver-service/releases).

Tagged releases publish linux/amd64, darwin/amd64, and darwin/arm64 binaries. Each binary is published with a SHA-256 checksum, a CycloneDX SBOM, and a keyless Sigstore bundle from the release workflow. The checksum confirms the downloaded bytes. The bundle confirms the file was signed by that workflow for the tag.

```bash
cosign verify-blob \
  --bundle automated-approver-service-linux-amd64.bundle \
  --certificate-identity-regexp '^https://github.com/Blockdaemon/automated-approver-service/\.github/workflows/release\.yml@refs/tags/v.+' \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com \
  automated-approver-service-linux-amd64
```

## Setup

1. Create a Vault user and add them to the transaction-restriction approver group.
2. Generate a keypair (`./automated-approver-service -genkey`) and register the public key on that user (`GET /public-key` or `-genkey` output).
3. Issue a `cwp_` API key for that user's email. The pending queue is that user's list, not a group inbox.



## Configuration

Copy `[config.yaml](config.yaml)` and fill in `cwp_base_url`, `api_key`, and `private_key`. Env overrides the file: `CWP_BASE_URL`, `CWP_API_KEY`, `CWP_PRIVATE_KEY`, `CWP_CONFIRMER_ONLY`, `CWP_LOG_LEVEL`, `AZURE_KEY_VAULT_URI`, `CWP_API_KEY_SECRET_NAME`, `CWP_PRIVATE_KEY_SECRET_NAME`. With `secret_manager: secretsmanager` or `secret_manager: keyvault`, the API key and private key come from AWS Secrets Manager or Azure Key Vault. Default secret names are `approver-service-cwp-api-key` and `approver-service-tls-private-key`. Set `api_key_secret_name` and `private_key_secret_name` when several instances share one vault. Key Vault auth uses the Azure default credential chain.


| Field | Env | Notes |
| --- | --- | --- |
| `cwp_base_url` | `CWP_BASE_URL` | CWP root, including `/api/cwp` on Institutional Vault |
| `api_key` | `CWP_API_KEY` | `cwp_` key. Used when `secret_manager` is `local` |
| `private_key` | `CWP_PRIVATE_KEY` | Base64 ASN.1 DER signing key. Used when `secret_manager` is `local` and `pkcs11.library` is unset |
| `api_key_secret_name` | `CWP_API_KEY_SECRET_NAME` | Cloud secret name for the `cwp_` key. Default `approver-service-cwp-api-key` |
| `private_key_secret_name` | `CWP_PRIVATE_KEY_SECRET_NAME` | Cloud secret name for the signing key. Default `approver-service-tls-private-key` |
| `port` | | Local HTTP for `/public-key` and `/health` (default 9294) |
| `secret_manager` | | `local`, `secretsmanager` (AWS), or `keyvault` (Azure Key Vault) |
| `key_vault_url` | `AZURE_KEY_VAULT_URI` | Vault URI when `secret_manager` is `keyvault`, for example `https://example.vault.azure.net/` |
| `confirmer_only` | `CWP_CONFIRMER_ONLY` | When true, only confirm/approve entries initiated by self (default false) |
| `log_level` | `CWP_LOG_LEVEL` | `debug` (default), `info`, `warn`, `error`. Debug enables console output with intent dumps; info+ uses JSON logs |
| `pkcs11` | | P-256 key on a PKCS#11 token. See below. Needs a binary built with `-tags pkcs11` |


The signature verification key is the uncompressed P-256 public key derived from `private_key`. It is not a secret.

### Events

The process opens a WebSocket to `{cwp_base_url}/events` (`/api/cwp/events` on Institutional Vault), authenticated with the same `Authorization: Bearer cwp_...` header as the other calls. It subscribes to `approval_requested` and `approval_cancelled`, and sets `heartbeat=30` so the server pings every 30 seconds.

Events are not replayed. Each connection lists `GET /approvals/list` once so approvals that were already pending are signed. An `approval_requested` event is followed by `GET /approvals/id/{operationID}` and then the same sign and approve or reject path. `approval_cancelled` drops that operation. The socket reconnects with backoff if it closes. `-once` runs the list catch-up and exits without opening the socket.

### PKCS#11

Set `pkcs11.library` to sign with a P-256 key that stays on a PKCS#11 token. `private_key` is not read. The `cwp_` API key still comes from `api_key` or the secret manager. SoftHSM is a library the process loads. It is not a daemon. Set `SOFTHSM2_CONF` to the token directory config before starting.

Published binaries and the container image are built without PKCS#11. Build it locally:

```bash
CGO_ENABLED=1 go build -tags pkcs11 -o automated-approver-service ./approval-service
```

```yaml
pkcs11:
  library: /usr/lib/softhsm/libsofthsm2.so
  token_label: approver
  pin_file: /run/secrets/pkcs11/pin
  key_label: approver-p256
```

`token_label` selects the token. Without it, `slot` is the slot id and defaults to 0. `pin` may be set instead of `pin_file`. `key_id` is the hex CKA_ID and may be set instead of `key_label`. The token key is ECDSA P-256. `GET /public-key` returns the same 65-byte uncompressed key to register on the bot user. CI covers this with SoftHSM2.

### Confirmer-only mode

When `confirmer_only` is true, the service only confirms or approves entries whose `InitiatorID` matches the bot user email (case-insensitive). The email is the `ID` from `GET /users/me` on `cwp_base_url` (`/api/cwp/users/me` on Institutional Vault). Other entries are silently skipped - not rejected - so another approver or human can still act on them.

This is useful when the bot is the **initiator** and the policy requires the initiator to confirm their own operation before other approvers are asked.

```bash
export CWP_API_KEY='cwp_...'
export CWP_PRIVATE_KEY='...'   # from -genkey
./automated-approver-service -configFile=./config.yaml -once
```



## Custom approval checks

Each listed `make transaction` entry is decoded to the stored intent, unmarshaled, passed through `checkMakeTransactionIntent`, then signed. Wallet UI `transfer`, `call smart contract`, and `deploy smart contract` operations are signed the same way without that check. Other types are skipped (not rejected).

Custom policy hooks go in `checkMakeTransactionIntent` (`approval-service/server.go`). Return an error to reject via CWP; return `nil` to approve and sign.

The default behavior is always-approve (no checks). Production policy belongs in the `checkMakeTransactionIntent` hook.

Example - cap outbound amounts on structured transfers (`Destination` populated):

```go
func (s *Server) checkMakeTransactionIntent(intent MakeTransactionIntent, enriched GenericIntent) error {
	const maxAmount = 10_000.0

	for _, dest := range intent.Destination {
		if dest.Amount == "" {
			continue
		}
		amount, err := strconv.ParseFloat(dest.Amount, 64)
		if err != nil {
			return fmt.Errorf("invalid amount %q: %w", dest.Amount, err)
		}
		notional := amount
		if enriched.IntentMetadata.RateInfo.Rate > 0 {
			notional = amount * enriched.IntentMetadata.RateInfo.Rate
		}
		if notional > maxAmount {
			return fmt.Errorf("amount %s exceeds limit", dest.Amount)
		}
	}
	return nil
}
```



## Production Usage

This is a reference implementation for testing. In debug mode the process prints intent payloads and signatures to stdout; set `log_level: "info"` or higher for production use.