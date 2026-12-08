# Key management design — master key custody and rotation

Status: design proposal (2026-12-08), not yet implemented. Prereq reading: `SOVEREIGNBUNKER.md`,
`docs/BACKUP.md`, `.env.example`.

## Current state (post #13)

- `ENCRYPTION_KEY` (required, ≥32 chars) — AES-256-GCM master key for all v2 ciphertext:
  nsec keys, pairing-secret HMACs, anything else written before the split. Raw 32-byte keys are
  used directly; anything else is scrypt-stretched.
- `NSEC_ENCRYPTION_KEY` / `TOTP_ENCRYPTION_KEY` (optional) — v3 ciphertexts, domain-separated
  scrypt salts. nsecs and TOTP secrets re-encrypt opportunistically (startup / on verify).
- Refresh tokens: HMAC-SHA256 keyed by `REFRESH_TOKEN_SECRET` = `JWT_REFRESH_SECRET` if set, else
  `JWT_SECRET` (see `auth.module.ts`). Rotating the refresh secret invalidates every live session
  (clients re-login); it does not touch stored nsecs/TOTP secrets.
- The DB dump is age-encrypted at rest in backups (`docs/BACKUP.md`); the age private key is
  offline.
- Weakness that remains: **every server-side key lives in one process environment**. Whoever reads
  `docker inspect`, `/proc/<pid>/environ`, the compose file, or an unencrypted snapshot of the
  host gets everything. There is no hardware or external custody, and no rotation tooling.

## Threat model (what we are defending against)

1. **Host read access** (attacker gets disk/memory/env of the host, or `docker inspect`) → wants
   the ability to mint new keys for existing data, or to re-encrypt stolen ciphertext.
2. **Offline DB leak** (backup or dump without host access) → must require the keys; already true.
3. **Single-key compromise** → must not cascade into every secret class. The nsec/TOTP split is
   only effective when **both** `NSEC_ENCRYPTION_KEY` and `TOTP_ENCRYPTION_KEY` are set to
   **distinct** values: either unset falls back to `ENCRYPTION_KEY` for that purpose, and reusing
   one raw 32-byte value for two purposes gives no domain separation (raw keys bypass the
   scrypt/domain-separated salts; only the passphrase-stretched path mixes the purpose in). Deploy
   with distinct random keys (`openssl rand -base64 32` each), or the split is decorative. The main
   key still underpins pairing-secret HMACs, which is acceptable — they are not bearer tokens.
4. **Operator error** (key rotation performed wrongly → bricked data; key deleted → data loss).

Non-goals: defending against a fully compromised host with live process access (env is readable
from userspace regardless); TPM only raises the bar for offline-disk theft and backup leakage.

## Options

### A. TPM 2.0-bound KEK (e.g. via `tpm2-tools`, seal/unseal)

The master key is generated inside the TPM, sealed to the host's PCRs (+ optionally a local PIN).
Boot/service start unseals it into the process environment.

- **Pros:** private key material never exists as a file; offline disk theft yields nothing; TPM is
  already present in the deployment hosts (this laptop + hosts have fTPM/dTPM).
- **Cons:** seals break on firmware/PCR changes (BIOS update, new disk) → recovery path required;
  container story: the TPM device must be passed into the container (`--device /dev/tpm0`) or the
  key unwrapped on the host into a tmpfs env file (weaker, but still no disk persistence); adds
  `tpm2-tools` dependency to the deploy; recovery runbook is mandatory, not optional.
- **Effort:** 1–2 days + recovery drill. Medium risk of self-inflicted outage if PCRs are sealed
  naively (pin only PCRs that are stable: secure boot state + kernel cmdline, not firmware blobs).

### B. age-encrypted keyfile, passphrase/KEK held offline

Master key lives in the repo/runtime as `master.key.age`; decrypted by a key held by the operator
(m1: YubiKey `age-plugin-yubikey`, m2: passphrase via stdin at service start).

- **Pros:** dead simple, auditable, no TPM dependency, key custody is explicit.
- **Cons:** every restart needs the passphrase/YubiKey present (unattended reboots break), or the
  key sits unwrapped on disk (back to square one). Good for the backup recipient (already done),
  awkward for the app's always-on key.
- **Effort:** hours. **Verdict:** right for the backup key, wrong for the hot key.

### C. External KMS/Vault (HashiCorp Vault Transit, or cloud KMS)

Data keys wrapped by a Transit KEK; app unwraps at boot or per decrypt.

- **Pros:** central audit log, revocation, rotation without re-encrypting, multi-host ready.
- **Cons:** new hard dependency on network availability at boot and on Vault's own HA/backup story;
  overkill for a single sovereign node; operationally the biggest change.
- **Effort:** 2–4 days + Vault ops burden.

### D. Hybrid (recommended): TPM-sealed wrap of the existing env key + documented rotation

Keep `ENCRYPTION_KEY` semantics, but stop storing it plaintext:

1. One-time: `systemd-creds` (or a small `tpm2` unwrap helper) seals the key to the host
   (`host+tpm2+<pcr-mask>`), emits `/etc/sovereignbunker/master.key` (0600, root).
2. Container gets the key as a file on tmpfs (a Compose secret at `/run/secrets/`), never from its
   environment (Docker stores that on disk) or a disk-backed `.env`.
3. Rotation runbook: generate new key → `REKEY=1` pass: decrypt with old, re-encrypt with new
   (script mode of the server: one-shot `crypto:rekey` command that walks `nsec_keys` and
   `users.totp_secret`, re-encrypts and rewrites in one transaction). Pairing-secret HMACs are a
   one-way derivation of the **old** main key, so they cannot be re-keyed without the client's
   secret: implement a dual-key verify window — on each `connect`, verify against the new key
   first, fall back to the old key, and on a fallback match, re-write the row as HMAC-new (same
   upgrade pattern as the legacy-plaintext pairing secrets already in `connections.service.ts`).
   Close the window after N days or 100% observed upgrades; then the old key authenticates
   nothing and can be destroyed. (Without this step, rotating `ENCRYPTION_KEY` bricks every
   pairing secret and every client must re-pair.)
4. Envelope data keys (DEK per record, wrapped MEK) are deliberately **not** in this step; the
   purpose-split v3 already removed the blast radius from the common cases at 10% of the complexity.

## Decision (2026-12-08, Cameron)

1. **Path: D (TPM-sealed KEK, auto-unseal on boot).** No KMS dependency, no human in the boot path.
2. **Auto-unseal** with a conservative policy: `host+tpm2` binding without PCR pinning by default
   (survives firmware/kernel updates; an attacker must lift the TPM + the machine). Optional
   stricter PCR policy documented for those who accept the update-brittleness.
3. **Rotation cadence: on-demand + annual drill.** First rotation exercises the dual-key pairing-
   HMAC window end to end.

Implementation: deployment tooling lives in `deploy/` (unit + enroll script) and this doc's
companion `docs/TPM-DEPLOY.md`; `crypto:rekey` (dual-key window) is still open.

## Interim hardening (already useful before any of the above)

- Done: `ENCRYPTION_KEY` and the other secrets are no longer in `docker-compose.yml`, in Docker's
  container configuration (`Config.Env`) or in the container config Docker stores on disk: they
  are files (`deploy/make-secrets.sh`, mounted as Compose secrets), never in the repo or image.
  They do still reach the live process environment: the entrypoint reads the files and exports the
  values, which migrations and the server inherit, so a root user on the running host can read them
  from `/proc/<pid>/environ` (see the residual risks in `docs/TPM-DEPLOY.md`).
- Secret scanning: gitleaks (or equivalent) in CI is **not yet wired** — proposed hardening, not
  an existing control. Add `gitleaks detect` over the repo and the built image before claiming this.
- Host: `NoNewPrivileges`, `PrivateTmp`, read-only rootfs for the app container, seccomp default,
  `/dev/tpm0` only if A/D chosen.
- Backups: done (age, see `docs/BACKUP.md`); add restore drill to release checklist.

## Verification (when implemented)

- Cold restore drill on a scratch host from backup only: succeeds without the old host.
- `tpm2_unseal` by a non-root user fails; by the service user succeeds.
- After rotation: pre-rotation ciphertext fails to decrypt with the new key alone; app serves
  traffic throughout (or documents downtime window).
