# Vault

An encrypted "name → secret value" store that lives only on your iPhone (Safari, iOS 18.4 or later).
Values are unlocked with Face ID through a passkey and the WebAuthn PRF extension. It is a static
site: there is no server, no account and no sync. The interface is in Spanish.

## Test it locally

Needs Node 20 or later. There is nothing to install.

| Command | What it does |
|---|---|
| `make run` | Test mode at http://localhost:8321. A PIN replaces Face ID. Ajustes → "Cargar entradas de ejemplo" adds sample data. Never store real secrets here. |
| `make real` | The published code at http://localhost:8322, with real passkeys (Touch ID) and the service worker. |
| `make test` | Automated tests. Downloads the NIST vectors if they are missing. |
| `make check` | Refreshes `sw.js`, verifies the vendored libraries and runs the tests. |

`make real` caches files, so after changing code run `make build` and reload twice.
Passkeys need HTTPS or `localhost`, so an iPhone cannot use the local server over Wi-Fi.
Test on the phone with the deployed site and [TESTING.md](TESTING.md).

## Deploy to GitHub Pages

1. **Choose the domain first.** Passkeys only work on the hostname that created them. A dedicated
   custom domain is recommended: on `username.github.io`, all your Pages projects share one origin
   and can read each other's storage.
2. Run `make check`, then commit and push. `make check` updates `VERSION` in `sw.js`; without it,
   installed phones keep the old files.
3. In the repository: Settings → Pages → Deploy from a branch → `main` / root.
4. For a custom domain, set it on the same page and enable "Enforce HTTPS".

To change domain later, export a backup, open the new address and restore it with the
**recovery code**. The old passkeys will not work there.

## Install on the iPhone

1. Open the site in Safari, tap Share → "Add to Home Screen".
2. Open Vault from the new icon and create the vault **there**. Safari and the installed app do not
   share data.
3. Write the recovery code on paper, and export a backup regularly. Deleting the app deletes its data.

## Cryptographic design

```
Layer 1 (WebCrypto only)

 passkey + Face ID ── PRF(salt) ── HKDF "vault-kek-v1" ───────────┐
                                                                  ├─ KEK ─ unwraps ─ DEK
 recovery code (128 bits) ─ HKDF "vault-recovery-kek-v1" ─────────┘                   │
                                                                                      │
        ┌──────────────── AES-GCM-256, new 96-bit IV per write ───────────────────────┤
        ▼                                                                             ▼
 entry values (AAD = id, name, format)                          hybrid private keys (sealed)

Layer 2 (hybrid post-quantum)

 ephemeral X25519 ── ss_x ──────┐
                                ├─ HKDF-SHA-256(ss_mlkem || ss_x) ─ AES-GCM-256 ─ quick add
 ML-KEM-768 encapsulate ─ ss_m ─┘                                               ─ backup
```

- The DEK is random. Each passkey, and the recovery code, holds its own wrapped copy.
- While unlocked, the DEK is a non-extractable key held in memory. An extractable copy exists only
  briefly, during setup and when a passkey or recovery code is added, because WebCrypto cannot wrap a
  key otherwise.
- The HKDF `info` in Layer 2 is `"vault-hybrid-v1" || ct_mlkem || eph_x_pk || vault_x_pk`. HKDF is
  built there from WebCrypto HMAC because that `info` exceeds the 1024-byte limit of some browsers.
- AAD fields are length-prefixed. Each wrapped DEK is bound to its credential ID or to `recovery`.
- The hybrid private key is stored as 96 bytes: the X25519 key and the ML-KEM seed `d || z`. Unlocking
  recomputes the public keys and refuses to continue if the stored ones were changed.
- `kemVersion` identifies the algorithms, so they can be replaced later.
- Backups seal all entries, names included, to the vault's public key. The wrapped DEKs, salts,
  credential IDs and public keys remain visible in the file.

## Threat model

**Protects against**

- Someone who copies the app's storage or a backup file: values stay encrypted.
- Silent changes to a stored name, value or IV: decryption fails.
- "Harvest now, decrypt later" attacks on quick-add entries and backups.

**Does not protect against**

- **Visible names.** Entry names are stored unencrypted and shown while locked. Do not put secrets in them.
- **The clipboard.** Other apps can read what you copy, and Universal Clipboard may send it to your other Apple devices.
- **Your iPhone passcode.** iOS accepts it when Face ID fails, so whoever knows it can open the vault.
- **iCloud Keychain.** Passkeys sync through it. Someone who controls your Apple Account and also has your vault data or a backup may be able to open it.
- **Changed code.** Whoever controls the GitHub account, the domain or the hosting can publish a version that steals values at the next unlock. Protect the account with a passkey or hardware key.
- **A shared origin.** Any other page on the same `username.github.io` can read or delete the stored data, and could request the passkey. Use a dedicated domain.
- **Someone who can write to the app's storage.** They can delete entries, restore old ones, add quick-add entries or swap the public key. A swapped key is detected at the next unlock, but quick adds made before that go to the attacker.
- **Old backups.** Removing a passkey or changing the recovery code does not affect copies already exported. The DEK itself is never rotated.
- **A compromised device**, or someone looking at your screen.
- **Memory remnants.** JavaScript cannot guarantee that decrypted text is erased from memory.

If you lose every passkey and the recovery code, the data cannot be recovered.

## Vendored libraries

`@noble/post-quantum` 0.8.1, `@noble/curves` 2.5.2 and `@noble/hashes` 2.5.1 (MIT licence). Only the
files that are needed are included, with their imports rewritten to relative paths by
`tools/vendor.mjs`. [vendor/CHECKSUMS.md](vendor/CHECKSUMS.md) also lists the hashes of the original
npm files. `make verify` checks the SHA-256 of the files in use:

| File | SHA-256 |
|---|---|
| curves-2.5.2/abstract/curve.js | `5061fc109b9f6a6404640f8b4b4cc825cc8141cdd9c4f8b342e09ecaf2fdfb81` |
| curves-2.5.2/abstract/edwards.js | `1aa0bf092d892e3783aab6c3f394d5ef4123a2a20e5f5a17591d1c354f41765b` |
| curves-2.5.2/abstract/fft.js | `12f08491f0cab34d255f134d75e7ab1c8afae7383900407567ce532f214cfd90` |
| curves-2.5.2/abstract/frost.js | `5ef0b69822f99639a04ee757eaf5b89f5da2968705f20e91a38d6438b4de381d` |
| curves-2.5.2/abstract/hash-to-curve.js | `c11b4ce92c5d3c21dbe8687d56d856dc06552c59260d98a7cbd53c9463ddf0bf` |
| curves-2.5.2/abstract/modular.js | `fb4731245c94b028f349043dbb01eeae1dc6f86a4848c9acbbccda1daab500c5` |
| curves-2.5.2/abstract/montgomery.js | `035184bdbf1d4414ac57a75732d260d3acb7661837a655504218b78200f58fb5` |
| curves-2.5.2/abstract/oprf.js | `42212b01aba5e81cbbd528df196c72ae12b18c4c952b8c4f363752c897ab6892` |
| curves-2.5.2/ed25519.js | `8330f0726d41a745c935a2107f6839bca498c3f3348615eff97ad5fa00a79881` |
| curves-2.5.2/utils.js | `ae1f13fc5b183a900f1129eddeeaeff9906e0ca26e809e7cdb37d1d6fb916673` |
| hashes-2.5.1/_md.js | `42e514786ef8c7f68c07c9c421a3163541106fd1bec17b97ca3237335cce1807` |
| hashes-2.5.1/_u64.js | `7d77cd3ac53dff972d8b1287c179a704c073f1699c9b9ecb701bec6d37d29c04` |
| hashes-2.5.1/sha2.js | `795faf0867cf58ba80587d2b0e717228c75522b45fed04859745e0e5dec69ee6` |
| hashes-2.5.1/sha3.js | `1a00a27c63a7776e1c533838970dc2c205b5293b3cd9b2846e626c6fdd3800b2` |
| hashes-2.5.1/utils.js | `5b3845842f4fb7c85cf33eb1071ed1d8db73a7405a72e17223c1d74b6e78f212` |
| post-quantum-0.8.1/_hashes.js | `2f565b4ad5e994b076c6f9a87b21cd154f47a2f793f4184a1dda287376ac1a79` |
| post-quantum-0.8.1/ml-kem.js | `a97938cbdb51e7d84d9b2c1bc829caa4457621ec30a88a78c7ec5ad39f652edf` |
| post-quantum-0.8.1/utils.js | `ef78ec9ac65597cdeb84dda341da76e884cf9a7c27fa91ef4f44e8835412e10b` |
