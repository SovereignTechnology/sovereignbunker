# SovereignBunker under systemd with TPM-sealed secrets

Status: **implementation merged as deploy tooling; not yet executed on any host.** The enroll
script is statically checked (`shellcheck`) but its TPM operations were authored, not run — the
machine that wrote this doc has a TPM and `systemd-creds`, but the authoring sandbox refused the
invocation. Treat the first run on the target host as a controlled change and verify each step
below.

## What this gives you

`docker-compose.yml` needs `ENCRYPTION_KEY`, `JWT_SECRET`, `JWT_REFRESH_SECRET`,
`POSTGRES_PASSWORD` and friends as plaintext environment values. On a normal deploy they sit in a
`.env` file on disk forever. Anyone who reads the host's disk (snapshot, stolen drive, careless
`docker save`/`inspect` on a backed-up volume) gets the master key and every encrypted nsec
falls to them.

With this setup:

- Secrets live only in `/etc/sovereignbunker/sovereignbunker.env.cred`, sealed with
  `systemd-creds --with-key=host+tpm2`. The blob is useless on any other machine and useless to a
  non-root reader on this one.
- At service start, systemd unseals it into a **tmpfs** (`$CREDENTIALS_DIRECTORY`, root-only,
  ephemeral). Compose reads values from the environment, never from a file on disk.
- Reboots come up unattended (auto-unseal — the chosen policy). No human in the boot path, no
  passphrase on the wire, nothing in cloud metadata.
- Nothing is written to the image, the compose file, or the repo.

Residual risks (accepted, documented): a live, root-compromised host shows the secrets in process
environment (`/proc/<pid>/environ`) — this is unavoidable without moving to KMS-per-operation, and
out of scope; a stolen _running_ machine can be booted and the service inspected the same way.
Sealing protects **at-rest** secrets only.

## Prerequisites

- systemd ≥ 248 (`systemd-creds` present: `command -v systemd-creds`)
- A TPM 2.0 (`ls /dev/tpm0 /dev/tpmrm0` — either is fine)
- docker compose (v2) working for root
- Repo checked out at `/opt/sovereignbunker` (or edit the paths in `deploy/*.service`)
- A plaintext `/opt/sovereignbunker/.env` with all production values (create from
  `.env.example`); you will destroy or offline this file during enrollment
- An **offline recovery kit** (see below) exported and stored BEFORE enrollment. If the host
  dies AND you have no offline copy of the AES keys, the secrets are gone forever — and every
  stored nsec/TOTP ciphertext with them.

## Enroll

```sh
cd /opt/sovereignbunker
# 0. export the recovery kit FIRST (see "Offline recovery kit" below), then:
sudo deploy/enroll-tpm.sh                  # interactive; prompts before overwriting an existing .cred
# options: --env-file PATH   --shred   --pcrs 0,7   --yes
```

The script: validates the env file (must set `ENCRYPTION_KEY`), seals it with
`host+tpm2`, **verifies the seal by decrypting it back and byte-comparing**, installs and enables
`sovereignbunker.service`, and prints the cut-over steps. It does not start the service and does
not delete your plaintext.

Then cut over:

```sh
# stop whatever currently runs the stack (docker compose down, old unit, cron @reboot, ...)
sudo systemctl start sovereignbunker
sudo systemctl status sovereignbunker
journalctl -u sovereignbunker -n 50 --no-pager
# app healthy? then remove the plaintext:
shred -u /opt/sovereignbunker/.env          # or --shred on the enroll invocation
```

## Verify the seal actually holds

```sh
# 1. The .cred is not plaintext:
head -c 64 /etc/sovereignbunker/sovereignbunker.env.cred | xxd | head -2   # not readable text
# 2. It decrypts only here:
sudo systemd-creds decrypt --name=sovereignbunker.env \
  /etc/sovereignbunker/sovereignbunker.env.cred - | head -3    # names ENCRYPTION_KEY=...
#    (piped to /dev/null after check — don't leave it on disk)
# 3. Reboot and confirm the stack comes back on its own:
sudo reboot
# after reboot: systemctl is-active sovereignbunker && curl -fsS localhost:8080/ >/dev/null && echo OK
# 4. No plaintext anywhere:
sudo find / -xdev \( -path /proc -o -path /sys \) -prune -o -name '*.env' -print 2>/dev/null
```

## PCR policy (why no pin by default)

Default seal is `host+tpm2` **without** PCR binding: survives kernel/firmware/bootloader updates,
breaks on mainboard/TPM replacement or loss of the host key (`/var/lib/systemd/credential.secret`).
Threat model: offline disk theft — defended either way.

`--pcrs 0,7` additionally binds firmware-state and secure-boot-policy PCRs:

- Pro: disk image copied to a byte-identical clone won't unseal even on the same machine class.
- Con: any firmware update, option ROM change or bootloader rebuild invalidates the seal → the
  service fails closed at next boot until you re-enroll from the offline `.env`. Practice the
  re-enrollment before enabling this in production.

## Offline recovery kit

The only irreplaceable material in this design is the AES key set (`ENCRYPTION_KEY` plus the
optional `NSEC_ENCRYPTION_KEY` / `TOTP_ENCRYPTION_KEY`). Everything else is re-derivable:
JWT/refresh secrets can be re-rolled (users re-login once), `POSTGRES_PASSWORD` is resettable via
local trust-auth on the pgdata volume, sessions die silently (by design).

`deploy/export-recovery-kit.sh` extracts exactly those AES keys and age-encrypts them to one or
more recipients:

```sh
# one recipient (you, in your password manager's age key) ...
deploy/export-recovery-kit.sh --env-file /opt/sovereignbunker/.env --out . --recipient age1YOUR-RECIPIENT-HERE...
# ...or two independent custodians (any ONE can recover; each file copy is safe to hold separately):
deploy/export-recovery-kit.sh --out . --recipient age1alice... --recipient age1bob...
```

Output: `sovereignbunker-recovery-<UTC>.age` containing only the unrecoverable keys.
Verify before trusting it (with EACH recipient private key):

```sh
age -d -i /path/to/recipient-key.txt sovereignbunker-recovery-<UTC>.age
```

Then store: (a) one copy of the `.age` next to each recipient's private key — password manager
secure note, encrypted USB in a drawer, offline laptop; or (b) split custody with `ssss` if you
prefer threshold shares (`ssss-split -t 2 -n 3` of the kit file, one share per custodian).
The kit contains NO passwords and NO npubs — it is useless without your own private key.
Re-export it whenever ENCRYPTION_KEY/purpose keys rotate.

Also keep a full offline copy of the plaintext `.env` itself if you want the absolute simplest
recovery (one-file restore, no cryptography at recovery time). The kit is the minimal-footprint
version of the same insurance.

## Recovery runbook: TPM reset / host loss

Scenario A — TPM reset/replaced, disk intact (most common):

```sh
# on the same or a replacement host, with the repo checked out and .env restored from the kit/password manager:
cd /opt/sovereignbunker
sudo deploy/enroll-tpm.sh --shred     # re-enroll against the (new) TPM; byte-verified seal
sudo systemctl start sovereignbunker
# unauthenticated probe — 401 means the API is up (route exists behind auth):
test "$(curl -s -o /dev/null -w '%{http_code}' http://127.0.0.1:3000/api/bunker/status)" = 401 && echo API-UP
```

Postgres never left the pgdata volume — no data migration, no re-keying, zero row loss.

Scenario B — disk lost/rebuilt, TPM irrelevant:

```sh
# restore the age-encrypted dump into a fresh postgres, then re-enroll the AES keys:
age -d -i /path/to/backup-age-key.txt /path/to/bunker46-<ts>.sql.age \
  | psql -v ON_ERROR_STOP=1 "$NEW_DATABASE_URL"
sudo deploy/enroll-tpm.sh --shred
sudo systemctl start sovereignbunker
```

Scenario C — TPM reset AND offline AES keys lost: **unrecoverable.** Every stored nsec/TOTP
ciphertext is permanently unreadable. Backups do not help (same ciphertexts). This is the one
scenario the whole design exists to make impossible — hence the mandatory offline kit above.

| Failure                                                    | Symptom                                    | Recovery                                                               |
| ---------------------------------------------------------- | ------------------------------------------ | ---------------------------------------------------------------------- |
| `.env`/`.cred` lost, TPM intact                            | service fails at start, nothing else works | offline kit → `enroll-tpm.sh --shred` → `systemctl start` (Scenario A) |
| TPM reset/cleared/replaced (disk intact)                   | `systemd-creds` unseal error in journal    | Scenario A                                                             |
| Firmware update with `--pcrs` in use                       | same                                       | Scenario A (re-enroll after firmware update)                           |
| `/var/lib/systemd/credential.secret` wiped (host key loss) | same                                       | Scenario A                                                             |
| Disk lost + kit available                                  | fresh host                                 | Scenario B (offline kit + backup age key + latest dump)                |
| Disk lost + kit lost                                       | fresh host, bricked data                   | none — restore from users' own nsec re-imports                         |
| Accidental `systemctl stop`                                | stack down                                 | `systemctl start sovereignbunker` — the seal is unaffected             |

## Rotating the credential

- **Same secrets, new seal** (e.g. after a scare): re-run `sudo deploy/enroll-tpm.sh` — it
  overwrites the `.cred`, verify output is byte-exact, restart the unit.
- **Rotating `ENCRYPTION_KEY` itself**: different procedure — see the dual-key window in
  `docs/KEY-MANAGEMENT.md`; do **not** just swap the value in the env file.
- **Rotating `JWT_SECRET`/`JWT_REFRESH_SECRET`**: swap values, re-enroll, restart — existing
  sessions all invalidate (users re-login once). No data migration needed.

## Removing the mechanism

`sudo systemctl disable --now sovereignbunker.service && sudo rm /etc/systemd/system/sovereignbunker.service /etc/sovereignbunker/sovereignbunker.env.cred && systemctl daemon-reload`, then go back to a plain `.env` deploy. (Deleting the `.cred` is permanent for the sealed copy — make sure the offline `.env` exists first.)
