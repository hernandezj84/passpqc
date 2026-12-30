Build a static web app called "Vault" to be hosted on GitHub Pages.
It is an encrypted key:value database that lives ONLY on my iPhone (Safari, iOS 18.4+),
unlocked with Face ID via passkeys (WebAuthn) using the PRF extension. No server, no backend.
The UI must be in Spanish; code, comments and docs in English.

## Goal
- I store entries as "name → secret value" (passwords, API keys, PINs, short notes).
- NAMES are stored in plaintext (so I can search them while the vault is locked).
- VALUES are encrypted; viewing or copying one requires Face ID (passkey + PRF).
- Mobile-first for iPhone, installable via "Add to Home Screen", works offline.

## Cryptographic design (follow exactly; explain any deviation before coding)

### Layer 1: Passkey + PRF → KEK → DEK (symmetric, quantum-resistant)
1. First-time setup:
   - Create a passkey with navigator.credentials.create(): rp.id = location.hostname,
     authenticatorSelection { authenticatorAttachment: "platform", residentKey: "required",
     userVerification: "required" }, pubKeyCredParams ES256 (-7) and RS256 (-257),
     extensions { prf: {} }.
   - Check getClientExtensionResults().prf.enabled. If PRF is unavailable, show a clear error
     and STOP. Never fall back to an unencrypted or weaker mode.
   - Immediately call navigator.credentials.get() for that credential with
     extensions { prf: { eval: { first: SALT } } } to obtain the PRF output (iOS may not return
     it from create()). SALT = 32 random bytes stored with the credential record.
   - Derive a KEK with HKDF-SHA-256 (WebCrypto) from the PRF output, info = "vault-kek-v1".
   - Generate a random AES-GCM-256 DEK. Store it only WRAPPED (AES-GCM with the KEK, random IV).
   - Support MULTIPLE passkeys: each stores its own wrapped copy of the same DEK
     ({ credentialId, salt, wrappedDEK, iv, label, createdAt }).
2. Unlock: credentials.get() with allowCredentials for the registered passkeys and the matching
   salts → PRF → KEK → unwrap DEK → keep DEK in memory only as a non-extractable CryptoKey.
3. Each value is encrypted with AES-GCM-256 under the DEK, with a fresh random 12-byte IV per
   write, and AAD = entry id + name + format version, so tampering with a name breaks decryption.
4. Optional recovery code: 128 random bits shown ONCE in readable groups (to write on paper),
   HKDF → KEK → another wrapped copy of the DEK.
5. Use only WebCrypto for Layer 1.

### Layer 2: Hybrid post-quantum public-key layer (X25519 + ML-KEM-768)
Purpose: enable two features that need asymmetric crypto, protected against "harvest now,
decrypt later" quantum attacks:
  a) "Quick add while locked": add a new entry WITHOUT unlocking. The value is encrypted to the
     vault's public key; it can only be read after unlocking.
  b) Encrypted backups addressed to the vault's public key.

Requirements:
- At setup, generate a hybrid key pair: X25519 + ML-KEM-768 (FIPS 203).
  The public keys are stored in plaintext. The private keys are stored only encrypted under the
  DEK (AES-GCM, AAD = "vault-hybrid-sk-v1").
- Encapsulation (X-Wing style hybrid KEM):
  - Generate an ephemeral X25519 key pair and compute ss_x = X25519(eph_sk, vault_x_pk).
  - Run ML-KEM-768 encapsulation to vault_mlkem_pk → (ct_mlkem, ss_mlkem).
  - Shared key = HKDF-SHA-256(ikm = ss_mlkem || ss_x,
      salt = empty, info = "vault-hybrid-v1" || ct_mlkem || eph_x_pk || vault_x_pk), 32 bytes.
  - Encrypt the payload with AES-GCM-256 using that key, with AAD binding entry id + name + version.
  - Store { kemVersion, eph_x_pk, ct_mlkem, iv, ciphertext }.
- Decapsulation happens only while unlocked (private keys decrypted with the DEK in memory).
- After unlock, offer to migrate "quick add" entries into the normal DEK format (re-encrypt).
- Libraries: WebCrypto has no ML-KEM in Safari, so use @noble/post-quantum (ml_kem768) and,
  if WebCrypto X25519 is unavailable, @noble/curves (x25519). VENDOR them locally (no CDN),
  pin exact versions, record their SHA-256 checksums in the README, and import them as local
  ES modules. Keep a crypto-agility field (kemVersion) so the algorithms can be swapped later.
- Include ML-KEM-768 known-answer tests (official test vectors) in the test suite.

## Storage
- IndexedDB with a schema version and migrations. Stores: "meta" (passkeys, salts, wrapped DEKs,
  hybrid public keys, encrypted hybrid private keys, schema version) and "entries"
  ({ id, name, format: "dek-v1" | "hybrid-v1", ciphertext, iv, kemFields?, createdAt, updatedAt }).
- Call navigator.storage.persist() on startup.

## UI features (Spanish UI)
- Locked screen: search box and list of names; a large "Desbloquear con Face ID" button;
  a "Añadir sin desbloquear" button (uses Layer 2).
- Unlocked: add (name + value + optional password generator), edit, delete (in-page confirmation,
  never confirm()), instant search filter.
- Values hidden by default: "Mostrar" (auto-hides after 15 s) and "Copiar"
  (navigator.clipboard.writeText, only from a user tap). After copying show:
  "Copiado. Otras apps pueden leer el portapapeles."
- Auto-lock: on visibilitychange/pagehide, after 60 s idle, and with a "Bloquear" button.
  On lock, drop the DEK and decrypted private keys from memory and clear decrypted values
  from the DOM.
- Settings: add another passkey, list or remove passkeys (never allow zero unlock methods),
  create or regenerate the recovery code, export and import backups, show the public-key
  fingerprint.
- Backup: export a JSON containing only encrypted material (entries, wrapped DEKs, salts,
  credential IDs, hybrid public key, encrypted hybrid private keys). Import must merge entries by
  id, keeping the newest.

## Web security
- Only first-party files: index.html, app.js, crypto.js, pqc.js, db.js, styles.css, sw.js,
  manifest.webmanifest, icons, vendor/ (pinned libraries). No third-party scripts, fonts or CSS
  (use system fonts).
- Strict CSP meta: default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:;
  connect-src 'self'; object-src 'none'; base-uri 'none'; form-action 'none'.
- Never use innerHTML with user data (use textContent).
- Never log secrets, PRF outputs, keys or values.
- Service worker for offline use (network-first for the page, cache-first for assets), with a
  VERSION constant to force updates.

## Quality
- Keep crypto in pure functions (crypto.js, pqc.js) with tests (Node with WebCrypto, or a
  tests.html page): DEK wrap/unwrap, AEAD with AAD, tamper detection (name, ciphertext, IV),
  recovery code, multiple passkeys, hybrid encapsulation/decapsulation round-trip, ML-KEM-768
  known-answer tests, quick-add migration, backup export/import. Mock the PRF output in tests.
- Feature-detect missing capabilities (no WebAuthn, no PRF, no IndexedDB) and show clear Spanish
  messages.
- Dark theme, 44 px minimum touch targets, 16 px inputs (no iOS zoom), readable contrast.

## Deliverables
- Files ready at the repository root for GitHub Pages (Settings → Pages → main / root).
- README.md (English) covering: how to deploy, how to install on iPhone, the crypto design with a
  text diagram, the threat model (what it protects and what it does NOT: clipboard, iPhone passcode
  as Face ID fallback, iCloud Keychain sync, a compromised GitHub account changing the code,
  shared origin on username.github.io, so a custom domain is recommended), vendored library
  versions and checksums.
- A manual test checklist for iPhone.

Before writing code, show me a short plan (files, data schema, crypto flows for Layer 1 and
Layer 2) and wait for my approval.