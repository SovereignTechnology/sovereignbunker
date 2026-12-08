# Key management design — master key custody and rotation

Status: design proposal (2026-12-08), not yet implemented. Prereq reading: `SOVEREIGNBUNKER.md`,
`docs/BACKUP.md`, `.env.example`.

## Current state (post #13)

- `ENCRYPTION_KEY` (required, ≥32 chars) — AES-256-GCM master key for all v2 ciphertext:
  nsec keys, pairing-secret HMACs, anything else written before the split. Raw 32-byte keys are
  used directly; anything else is scrypt-stretched.
- `NSEC_ENCRYPTION_KEY` / `TOTP_ENCRYPTION_KEY` (optional) — v3 ciphertexts, domain-separated
  scrypt salts. nsecs and TOTP secrets re-encrypt opportunistically (startup / on verify).
- Refresh tokens: HMAC-SHA256 under the main key (purpose-separated by message prefix).
- The DB dump is age-encrypted at rest in backups (`docs/BACKUP.md`); the age private key is
  offline.
- Weakness that remains: **every server-side key lives in one process environment**. Whoever reads
  `docker inspect`, `/proc/<pid>/environ`, the compose file, or an unencrypted snapshot of the
  host gets everything. There is no hardware or external custody, and no rotation tooling.

## Threat model (what we are defending against)

1. **Host read access** (attacker gets disk/memory/env of the host, or `docker inspect`) → wants
   the ability to mint new keys for existing data, or to re-encrypt stolen ciphertext.
2. **Offline DB leak** (backup or dump without host access) → must require the keys; already true.
3. **Single-key compromise** → must not cascade into every secret class (done for nsec/TOTP split;
   main key still underpins pairing-secret HMACs, which is acceptable — they are not bearer tokens).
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
2. Container gets the key via a tmpfs mount + env file, never from disk-backed `.env`.
3. Rotation runbook: generate new key → `REKEY=1` pass: decrypt with old, re-encrypt with new
   (script mode of the server: one-shot `crypto:rekey` command that walks `nsec_keys`,
   `users.totp_secret`, re-encrypts and rewrites in one transaction; HMAC secrets are
   derivation-only, so they keep working if the wrapping key derivation is versioned — hence
   the v3 salt already isolates purposes).
4. Envelope data keys (DEK per record, wrapped MEK) are deliberately **not** in this step; the
   purpose-split v3 already removed the blast radius from the common cases at 10% of the complexity.

Decision needed before implementation:

1. TPM path (A/D) vs KMS (C) vs accept residual risk (B + host hardening only)?
2. Reboot behavior: auto-unseal on boot (PCR policy, availability win) vs manual unseal (stronger,
   needs runbook + monitoring)?
3. Rotation cadence: on-demand only, or annual drill?

## Interim hardening (already useful before any of the above)

- `ENCRYPTION_KEY` moves out of `docker-compose.yml` into a root-only env file (`0600`,
  `systemd EnvironmentFile` or podman `--env-file`), never in the repo or image.
- `history -c` hygiene + secret scanners (gitleaks) in CI — already present in repo; extend to
  scan built images.
- Host: `NoNewPrivileges`, `PrivateTmp`, read-only rootfs for the app container, seccomp default,
  `/dev/tpm0` only if A/D chosen.
- Backups: done (age, see `docs/BACKUP.md`); add restore drill to release checklist.

## Verification (when implemented)

- Cold restore drill on a scratch host from backup only: succeeds without the old host.
- `tpm2_unseal` by a non-root user fails; by the service user succeeds.
- After rotation: pre-rotation ciphertext fails to decrypt with the new key alone; app serves
  traffic throughout (or documents downtime window).
