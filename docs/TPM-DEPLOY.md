# SovereignBunker under systemd with TPM-sealed secrets

Status: **deploy tooling, not yet executed on any host with a TPM.** What is tested: the scripts'
logic with stub `systemd-creds`/`systemctl`/`docker` (`deploy/test/run-tests.sh`), and the real
Compose stack started through the unit's own wrapper without a TPM, with temp directories standing
in for systemd's credential and runtime directories (`deploy/test/compose-smoke.sh`, both in CI).
What is not: sealing and unsealing with a real TPM, the unit under real systemd, reboots and PCR
policies. Treat the first run on the target host as a controlled change and verify each step below.

## What this gives you

The stack needs `ENCRYPTION_KEY`, `JWT_SECRET`, `JWT_REFRESH_SECRET` and `POSTGRES_PASSWORD`
(plus optional purpose keys). On a plain Compose deploy they sit in files under `./secrets` on disk
forever. Anyone who reads the host's disk (snapshot, stolen drive, backed-up volume) gets the master
key and every encrypted nsec falls to them.

With this setup:

- Secrets live only in `/etc/sovereignbunker/sovereignbunker.env.cred`, sealed with
  `systemd-creds --with-key=host+tpm2`. The blob is useless on any other machine and useless to a
  non-root reader on this one.
- At service start, systemd unseals it into a root-only credentials directory
  (`$CREDENTIALS_DIRECTORY`). `deploy/run-compose.sh` parses it (Compose dotenv rules, never
  sourced as shell) and writes one file per secret into `/run/sovereignbunker/secrets`
  (`RuntimeDirectory=`, tmpfs, root `0700`, removed when the unit stops). The containers mount
  those files (`docker-compose.yml` `secrets:`) and read them at start.
- **No secret is a container environment variable.** Docker stores a container's environment in
  its config on disk (`/var/lib/docker/containers/<id>/config.v2.json`); a bind-mounted tmpfs file
  it does not. CI checks both: no secret name in any container's `Config.Env`, and no secret value
  anywhere under Docker's container state.
- Docker never restarts these containers by itself (`deploy/compose.systemd.yml` sets
  `restart: "no"`): after a power loss nothing starts before the unit, and the unit starts nothing
  without the unsealed credential. The unit runs Compose in the foreground with
  `--abort-on-container-exit`, so a crashed container stops the stack and `Restart=always` brings
  it back through the credential path.
- Reboots come up unattended (auto-unseal — the chosen policy). No human in the boot path, no
  passphrase on the wire, nothing in cloud metadata.
- Nothing is written to the image, the compose file, or the repo.

Residual risks (accepted, documented): a live, root-compromised host can read the secrets from the
running processes (`/proc/<pid>/environ` of the server, which loads them into its own environment)
and from `/run/sovereignbunker` — unavoidable without moving to KMS-per-operation, and out of
scope; a stolen _running_ machine can be inspected the same way. Sealing protects **at-rest**
secrets only. Containers created before the cutover hold the old secrets in their stored config
until they are removed (see "Cut over"); on an unencrypted disk, deleted files may survive in free
blocks.

## Prerequisites

- **systemd ≥ 250** (`systemctl --version`): `LoadCredentialEncrypted=` with TPM2 and the
  `--tpm2-pcrs=` semantics used here. The enroll script refuses older versions. (A distribution
  backport may work, but is untested.)
- A TPM 2.0 (`ls /dev/tpm0 /dev/tpmrm0` — either is fine)
- docker compose (v2) working for root, rootful Docker without user-namespace remapping. **Not
  supported:** `userns-remap`, rootless Docker, and SELinux-enforcing hosts (the tmpfs secret
  files carry no container label). They fail closed: the containers cannot read their secret
  files, so the stack does not start.
- Repo checked out at `/opt/sovereignbunker` (or edit the paths in `deploy/sovereignbunker.service`),
  **owned by root and not group/world-writable**: the unit runs its scripts and builds its images
  as root, so the enroll script refuses a tree anyone else could change
  (`chown -R root:root /opt/sovereignbunker && chmod -R go-w /opt/sovereignbunker`).
- A plaintext `/opt/sovereignbunker/.env` with all production values:
  - **first install:** `sudo deploy/make-secrets.sh --write-env /opt/sovereignbunker/.env`
    (generated `POSTGRES_PASSWORD`, `JWT_SECRET`, `JWT_REFRESH_SECRET`, `ENCRYPTION_KEY`; mode
    `0600`);
  - **coming from plain Compose** (`./secrets`):
    `sudo deploy/make-secrets.sh --to-env /opt/sovereignbunker/.env` copies the secret files with
    their exact values. **Never use `--write-env` here**: it makes a NEW `ENCRYPTION_KEY`, and
    every stored nsec would become unreadable;

  then add your non-secret settings (`CORS_ORIGINS`, `WEBAUTHN_*`, `PUBLIC_BASE_URL`,
  `ALLOW_REGISTRATION=false`, ...). It follows Compose's dotenv rules (`KEY=VALUE`, values with
  spaces need no quotes); `${...}` references, `$(...)`, backticks and multi-line values are
  refused, by the enroll script and by the unit alike. You will destroy or offline this file
  during enrollment.

- An **offline recovery kit** (see below) exported and stored BEFORE enrollment. If the host dies
  AND you have no offline copy of the AES keys, the secrets are gone forever — and every stored
  nsec/TOTP ciphertext with them.

## Enroll

```sh
cd /opt/sovereignbunker
# 0. export the recovery kit FIRST (see "Offline recovery kit" below), then:
sudo deploy/enroll-tpm.sh                  # interactive; prompts before replacing an existing .cred
# options: --env-file PATH   --shred   --pcrs 0+7   --yes   --cred PATH   --no-unit
#          --allow-key-change   --replace-unreadable
```

The script:

1. refuses a checkout that is not root-owned or is group/world-writable (see Prerequisites);
2. validates the env file with the unit's own parser (it must set `POSTGRES_PASSWORD`,
   `JWT_SECRET`, `JWT_REFRESH_SECRET` and `ENCRYPTION_KEY`);
3. **refuses to change the keys existing data depends on** (`ENCRYPTION_KEY`, the purpose keys,
   `POSTGRES_PASSWORD`; changed, dropped or newly added) compared with the credential it replaces
   (decrypted into memory, never to a file) and with a plain-Compose `./secrets` directory if one
   exists. It names the keys, never the values. A deliberate rotation passes `--allow-key-change`;
   an old credential that cannot be decrypted any more (TPM reset) needs `--replace-unreadable`;
4. seals the env with `host+tpm2` into a temporary file, **verifies that candidate by decrypting it
   and byte-comparing it with the source in a pipe** (no plaintext copy is written), keeps the old
   credential as `sovereignbunker.env.cred.prev` (`0600`) and only then replaces it; on any
   failure the old credential stays untouched;
5. records whether the database volume exists (see "Database volume" below);
6. installs and enables `sovereignbunker.service` and prints the cut-over steps.

It does not start the service and does not delete your plaintext. It creates
`/etc/sovereignbunker` (`0700`) if missing; a directory that already exists is only checked
(root-owned, not group/world-writable), never `chmod`ed.

**The key compare is the gate, not the health check.** The server comes up "healthy" even with a
wrong `ENCRYPTION_KEY`: rows it cannot decrypt are only logged. So never shred the old secrets
because the stack looks healthy; shred them after the enroll script has compared them (it prints
`checked: the env holds the same keys as .../secrets`) and you have logged in and seen your keys.

**Database volume.** The unit fixes the Compose project name (`COMPOSE_PROJECT_NAME` from the env,
else the checkout's directory name) and refuses to start when that project's `<project>_pgdata`
volume does not exist: a moved or renamed checkout would otherwise start on a new, empty database
with first-account registration open. Only on a first install (no volume when you enroll) does the
script leave a first-install marker, `/etc/sovereignbunker/allow-new-database`, naming the project
it may create the volume for; the marker is removed as soon as that volume exists (so a failed
first start can be retried). The script decides
this only when Docker answers (`docker info`), and it refuses to leave the marker while any other
database volume exists (label `com.docker.compose.volume=pgdata`): it lists those volumes with the
`COMPOSE_PROJECT_NAME` that selects each. Set that name in the env and re-enroll; pass
`--new-database` only for a deliberately new, empty database next to them.

Run manual `docker compose` commands against the unit's stack with the same project:
`-p sovereignbunker` for a checkout at `/opt/sovereignbunker`, or your `COMPOSE_PROJECT_NAME`.

## Cut over

The old containers must go first: `docker compose down` removes them, and with them their stored
config, which holds the old secrets as environment values if they came from an older
`docker-compose.yml`. Plain `down` keeps the database volume; never add `-v` here. The build cache
goes too: older images were built with `COPY . .` and no `.dockerignore`, so a cached layer can
hold a plaintext `.env`.

This plain `down` runs without `-p` on purpose: it must hit the project the OLD stack was started
under, which plain Compose derives from the directory you started it from (run it there).

```sh
cd /opt/sovereignbunker
sudo docker compose down                    # stop whatever runs the stack now (old unit, cron @reboot, ...)
sudo docker builder prune -af               # drop build cache that may hold an old .env
sudo systemctl start sovereignbunker
sudo systemctl status sovereignbunker
journalctl -u sovereignbunker -n 50 --no-pager
curl -fsS http://127.0.0.1:8080/ >/dev/null && echo WEB-UP      # the web UI listens on loopback
# Log in and check that your keys are listed and can sign (health alone proves nothing about the
# key, see above). Then remove the plaintext, and the secret files of a plain-Compose setup ONLY if
# the enroll script printed "checked: the env holds the same keys as .../secrets":
# Both as root, the glob expanded by root's shell (./secrets is root-only, 0700):
sudo shred -u /opt/sovereignbunker/.env     # or --shred on the enroll invocation
sudo sh -c 'd=/opt/sovereignbunker/secrets; [ ! -d "$d" ] || { shred -u "$d"/* && rmdir "$d"; }'
```

The unit runs Compose in the foreground; on stop it also removes the stopped containers
(`ExecStopPost=… down`, never the volumes). After 5 failed starts in 10 minutes (a credential that
does not unseal, a crash loop) it stays failed until `systemctl reset-failed sovereignbunker`.

**First account.** Whoever registers first owns the instance, so register before anyone else can
reach it. The web UI is published on `127.0.0.1:8080` only (`WEB_BIND`, default `127.0.0.1`):
register on the host or through `ssh -L 8080:127.0.0.1:8080 you@host` (with a password; add
passkeys later on the real origin). Then expose it: a reverse proxy on the same host needs nothing
more; for a proxy elsewhere, add `WEB_BIND=0.0.0.0` (or the LAN address) to the env file,
re-enroll and restart the unit. Keep `ALLOW_REGISTRATION=false` in the env file.

## Verify the seal actually holds

```sh
# 1. The .cred is not plaintext:
head -c 64 /etc/sovereignbunker/sovereignbunker.env.cred | xxd | head -2   # not readable text
# 2. It decrypts only here (prints the key NAMES, never the values):
sudo systemd-creds decrypt --name=sovereignbunker.env \
  /etc/sovereignbunker/sovereignbunker.env.cred - | cut -d= -f1
# 3. No secret in any container's environment (names only):
for c in $(sudo docker ps -q); do sudo docker inspect -f '{{.Name}}: {{range .Config.Env}}{{println .}}{{end}}' "$c" | cut -d= -f1; done
# 4. Reboot and confirm the stack comes back on its own:
sudo reboot
# after reboot: systemctl is-active sovereignbunker && curl -fsS http://127.0.0.1:8080/ >/dev/null && echo OK
# 5. No plaintext anywhere:
sudo find / -xdev \( -path /proc -o -path /sys \) -prune -o -name '*.env' -print 2>/dev/null
```

## PCR policy (why no pin by default)

Default seal is `host+tpm2` **without** PCR binding. The script passes `--tpm2-pcrs=` (empty)
explicitly, because systemd 250–255 bind PCR 7 (Secure Boot policy) when the option is omitted.
Unpinned, the seal survives kernel/firmware/bootloader updates and breaks on mainboard/TPM
replacement or loss of the host key (`/var/lib/systemd/credential.secret`).
Threat model: offline disk theft — defended either way.

`--pcrs 0+7` (`0,7` is accepted too) additionally binds firmware-state and secure-boot-policy PCRs:

- Pro: disk image copied to a byte-identical clone won't unseal even on the same machine class.
- Con: any firmware update, option ROM change, Secure Boot key change or bootloader rebuild
  invalidates the seal → the service fails closed at next boot until you re-enroll from the
  offline `.env`. Practice the re-enrollment before enabling this in production.

## Offline recovery kit

The only irreplaceable material in this design is the AES key set (`ENCRYPTION_KEY` plus the
optional `NSEC_ENCRYPTION_KEY` / `TOTP_ENCRYPTION_KEY`). Everything else can be re-created:
JWT/refresh secrets can be re-rolled (users re-login once), the postgres role password can be
reset on the intact `pgdata` volume (below), sessions die silently (by design).

`deploy/export-recovery-kit.sh` age-encrypts the env to one or more recipients. By default it
exports only the AES keys; `--full` exports the whole env file, which is **the simple path**:
recovery is then one decrypt + enroll, nothing re-rolled, no database step.

```sh
# the whole env (recommended unless you want the minimal kit) to one recipient ...
deploy/export-recovery-kit.sh --full --env-file /opt/sovereignbunker/.env --out . --recipient age1YOUR-RECIPIENT-HERE...
# ...or the AES keys only, to two independent custodians (any ONE can recover):
deploy/export-recovery-kit.sh --out . --recipient age1alice... --recipient age1bob...
```

The script parses the env with the unit's own parser and streams the result into `age` (no
plaintext temp file). A file it cannot read exactly (a `${...}` reference, a multi-line value) is
refused and no kit is written, so a kit that exists holds the literal values the unit uses.

Output: `sovereignbunker-recovery-<UTC>.age`. Verify before trusting it (with EACH recipient
private key; this prints the key names, not the values):

```sh
age -d -i /path/to/recipient-key.txt sovereignbunker-recovery-<UTC>.age | grep -v '^#' | cut -d= -f1
```

Then store: (a) one copy of the `.age` next to each recipient's private key — password manager
secure note, encrypted USB in a drawer, offline laptop; or (b) split custody with `ssss` if you
prefer threshold shares (`ssss-split -t 2 -n 3` of the kit file, one share per custodian).
The kit contains NO npubs and is useless without your own private key (a `--full` kit also holds the
JWT secrets and the postgres password). Re-export it whenever any key in it rotates.

## Recovery runbook: TPM reset / host loss

Work in a tmpfs directory so the recovered plaintext never touches disk:

```sh
sudo install -d -m 0700 /run/sb-recover && cd /opt/sovereignbunker
```

**Scenario A — TPM reset/replaced, disk intact (most common), with a `--full` kit:**

```sh
age -d -i /path/to/recipient-key.txt sovereignbunker-recovery-<UTC>.age | sudo tee /run/sb-recover/sovereignbunker.env >/dev/null
sudo chmod 0600 /run/sb-recover/sovereignbunker.env
# --replace-unreadable: the old .cred cannot be decrypted after a TPM reset, so it cannot be compared
sudo deploy/enroll-tpm.sh --env-file /run/sb-recover/sovereignbunker.env --shred --yes --replace-unreadable
sudo systemctl start sovereignbunker
# unauthenticated probe — 401 means the API is up (route exists behind auth):
test "$(curl -s -o /dev/null -w '%{http_code}' http://127.0.0.1:3000/api/bunker/status)" = 401 && echo API-UP
```

Postgres never left the pgdata volume — no data migration, no re-keying, zero row loss.

**Scenario A with the AES-only kit.** The kit has no `JWT_SECRET`, `JWT_REFRESH_SECRET` or
`POSTGRES_PASSWORD`, and the unit refuses to start without them. Re-create them, then set the
postgres role to the new password (a new `POSTGRES_PASSWORD` alone does not change the password
stored in an existing `pgdata`):

```sh
# 1. The env: AES keys from the kit, fresh JWT secrets and postgres password, your settings.
age -d -i /path/to/recipient-key.txt sovereignbunker-recovery-<UTC>.age | sudo tee /run/sb-recover/sovereignbunker.env >/dev/null
sudo deploy/make-secrets.sh --write-env /run/sb-recover/new.env
sudo sh -c "grep -v '^ENCRYPTION_KEY=' /run/sb-recover/new.env >> /run/sb-recover/sovereignbunker.env && shred -u /run/sb-recover/new.env"
sudo chmod 0600 /run/sb-recover/sovereignbunker.env
sudoedit /run/sb-recover/sovereignbunker.env   # add CORS_ORIGINS, WEBAUTHN_*, PUBLIC_BASE_URL, ALLOW_REGISTRATION=false, ...

# 2. Start ONLY the database, with the new secret files (on tmpfs), and set the role password over
#    the container's local socket (trusted there). The password is read from the mounted file
#    inside the container: never on a command line, never in shell history.
sudo deploy/make-secrets.sh --dir /run/sb-recover/secrets --from-env /run/sb-recover/sovereignbunker.env
P=sovereignbunker   # the unit's project: COMPOSE_PROJECT_NAME from the env, else the checkout's directory name
sudo SB_SECRETS_DIR=/run/sb-recover/secrets docker compose --env-file /dev/null -p "$P" \
  -f docker-compose.yml -f deploy/compose.systemd.yml up -d db
sudo SB_SECRETS_DIR=/run/sb-recover/secrets docker compose --env-file /dev/null -p "$P" \
  -f docker-compose.yml -f deploy/compose.systemd.yml exec -T db sh -s <<'SH'
pw="$(cat /run/secrets/db_password)"
case "$pw" in *"'"* | '') echo "unexpected password file" >&2; exit 1 ;; esac
printf "ALTER ROLE bunker46 PASSWORD '%s';\n" "$pw" | psql -v ON_ERROR_STOP=1 -U bunker46 -d bunker46
SH
sudo SB_SECRETS_DIR=/run/sb-recover/secrets docker compose --env-file /dev/null -p "$P" \
  -f docker-compose.yml -f deploy/compose.systemd.yml down
sudo shred -u /run/sb-recover/secrets/*

# 3. Seal and start as in Scenario A.
# --replace-unreadable: the old .cred cannot be decrypted after a TPM reset, so it cannot be compared
sudo deploy/enroll-tpm.sh --env-file /run/sb-recover/sovereignbunker.env --shred --yes --replace-unreadable
sudo systemctl start sovereignbunker
```

Every user logs in again (the JWT secrets changed). Export a new kit afterwards.

**Scenario B — disk lost/rebuilt, TPM irrelevant:** build the env as in Scenario A (from a `--full`
kit, or step 1 above), start only the database as in step 2 (on a fresh volume Postgres takes the
new password at initialisation, so skip the `ALTER ROLE`), and restore the latest dump into it:

```sh
age -d -i /path/to/backup-age-key.txt /path/to/bunker46-<ts>.sql.age \
  | sudo SB_SECRETS_DIR=/run/sb-recover/secrets docker compose --env-file /dev/null -p "$P" \
      -f docker-compose.yml -f deploy/compose.systemd.yml exec -T db psql -v ON_ERROR_STOP=1 -U bunker46 -d bunker46
```

then `down`, shred `/run/sb-recover/secrets/*`, enroll and start as in Scenario A.

**Scenario C — TPM reset AND offline AES keys lost: unrecoverable.** Every stored nsec/TOTP
ciphertext is permanently unreadable. Backups do not help (same ciphertexts). This is the one
scenario the whole design exists to make impossible — hence the mandatory offline kit above.

| Failure                                                    | Symptom                                    | Recovery                                                   |
| ---------------------------------------------------------- | ------------------------------------------ | ---------------------------------------------------------- |
| `.env`/`.cred` lost, TPM intact                            | service fails at start, nothing else works | offline kit → Scenario A                                   |
| TPM reset/cleared/replaced (disk intact)                   | `systemd-creds` unseal error in journal    | Scenario A                                                 |
| Firmware update with `--pcrs` in use                       | same                                       | Scenario A (re-enroll after firmware update)               |
| `/var/lib/systemd/credential.secret` wiped (host key loss) | same                                       | Scenario A                                                 |
| Disk lost + kit available                                  | fresh host                                 | Scenario B (offline kit + backup age key + latest dump)    |
| Disk lost + kit lost                                       | fresh host, bricked data                   | none — restore from users' own nsec re-imports             |
| Accidental `systemctl stop`                                | stack down                                 | `systemctl start sovereignbunker` — the seal is unaffected |

## Backups under the unit

`scripts/backup-db.sh` runs `docker compose exec -T db pg_dump ...` and needs no secret in its
environment (the dump runs over the container's local socket). Schedule it as in `docs/BACKUP.md`,
and **always set `COMPOSE_PROJECT_NAME` in the job's environment to the unit's project**: the
`COMPOSE_PROJECT_NAME` in the unit's env if it sets one, else the checkout's directory name
(`sovereignbunker` for `/opt/sovereignbunker`). Left unset, Compose would take a
`COMPOSE_PROJECT_NAME` from a `.env` in the checkout, which the unit ignores, and dump another
project's database or none.

```ini
# in sovereignbunker-backup.service ([Service]), next to BACKUP_AGE_RECIPIENT:
Environment=COMPOSE_PROJECT_NAME=sovereignbunker
```

## Rotating the credential

- **Same secrets, new seal** (e.g. after a scare): re-run `sudo deploy/enroll-tpm.sh` — it replaces
  the `.cred` only after the new one verifies byte-exact; restart the unit.
- **Rotating `ENCRYPTION_KEY` itself**: different procedure — see the dual-key window in
  `docs/KEY-MANAGEMENT.md`; do **not** just swap the value in the env file (the enroll script
  refuses that without `--allow-key-change`).
- **Rotating `JWT_SECRET`/`JWT_REFRESH_SECRET`**: swap values, re-enroll, restart — existing
  sessions all invalidate (users re-login once). No data migration needed.
- **Rotating `POSTGRES_PASSWORD`**: swap the value, then set the role password as in step 2 of
  "Scenario A with the AES-only kit", re-enroll with `--allow-key-change`, restart.

## Removing the mechanism

`deploy/to-compose.sh` converts the credential itself, which holds exactly the keys and settings in
effect, into the files plain Compose reads:

- `./secrets`: every secret key, **including `NSEC_`/`TOTP_ENCRYPTION_KEY`**. The unit passes every
  key in the env to the server, so a purpose key there is in use; dropping it (the default of
  `make-secrets.sh --from-env`, which is for the old env-var Compose `.env`) would make every row
  encrypted under it unreadable.
- `.env`: every non-secret setting (`WEBAUTHN_*`, `CORS_ORIGINS`, `PUBLIC_BASE_URL`,
  `ALLOW_REGISTRATION`, ...), re-written as `KEY='value'`, which Compose and the unit both read
  literally, plus `COMPOSE_PROJECT_NAME` set to the unit's own (normalised) project name.

It decrypts the credential into memory and parses it with the unit's parser (comments stay
comments). It is all or nothing: before writing anything it refuses an existing `./secrets` or
`.env` (move them aside: a `./secrets` from before enrollment is not what the unit used) and any
value plain Compose would read differently (holding a `'` or a newline, or ending in `\`; it names
the key). It does not copy keys the unit never handed to Compose: `COMPOSE_*` (a `COMPOSE_FILE`
in `.env` would point every later `docker compose` here at another file), `DOCKER_*`, shell
variables; it names each one it drops. It writes under temporary names, renames at the end, and on
any failure removes what that run wrote, never anything that was there before. It does not touch
the unit.

That cleanup runs on errors and on Ctrl-C/TERM, but **not on SIGKILL or a power loss**: those can
leave `.secrets.tmp.*` (a directory) and `.env.tmp.*` (a file) in the checkout, holding the same
plaintext secrets. The script warns when it finds any; remove them like this:

```sh
cd /opt/sovereignbunker
sudo find . -maxdepth 1 \( -name '.secrets.tmp.*' -o -name '.env.tmp.*' \) -print   # list them
sudo sh -c '
  for d in ./.secrets.tmp.*; do
    [ -d "$d" ] && [ ! -L "$d" ] || continue
    find "$d" -type f -exec shred -f -u -- {} + && rm -rf -- "$d" || echo "could not clean $d" >&2
  done
  for f in ./.env.tmp.*; do
    [ -f "$f" ] && [ ! -L "$f" ] || continue
    shred -f -u -- "$f" || echo "could not clean $f" >&2
  done'
```

A kill in the moment between the two final renames also leaves `./secrets` itself, with no
`.env` beside it, and a retry refuses that `./secrets`. The script never starts when `./secrets`
already exists, so a `./secrets` found together with a leftover `.env.tmp.*` and no `.env` was
written by the interrupted run. Run this check **before** the cleanup above (it removes the
`.env.tmp.*` it looks for). It shreds `./secrets` only in that case and leaves any other
`./secrets` alone:

```sh
cd /opt/sovereignbunker
sudo sh -c '
  set -- ./.env.tmp.*
  if [ -d ./secrets ] && [ ! -L ./secrets ] && [ ! -e ./.env ] && [ -f "$1" ]; then
    find ./secrets -type f -exec shred -f -u -- {} + && rm -rf -- ./secrets || echo "could not clean ./secrets" >&2
  else
    echo "./secrets was not written by an interrupted run: left alone"
  fi'
```

If both `./secrets` and `./.env` exist and `.env` starts with `# SovereignBunker settings,
converted`, the conversion finished before the kill: nothing needs removing. It may have died
before printing the step-2 command; build it from the project name the run wrote into `.env`:

```sh
# Use the checkout the unit runs from. Each step must succeed before the unit is touched:
# a failed cd or an empty project name stops it with the unit still running.
cd /opt/sovereignbunker &&
  P=$(sudo sed -n 's/^COMPOSE_PROJECT_NAME=//p' .env) && [ -n "$P" ] && echo "project: $P" &&
  sudo systemctl disable --now sovereignbunker.service &&
  sudo docker compose -p "$P" -f docker-compose.yml up --build -d
```

That is exactly the command step 1 prints; run it in place of step 2.

**Step 1.**

```sh
cd /opt/sovereignbunker
sudo deploy/to-compose.sh        # prints "converted: ..." and the exact step-2 command
```

**Step 2.** Only after step 1 printed `converted` (or after a killed run finished, above): run the command it printed. It stops the unit and
starts plain Compose with `-p <the unit's project>`, so it uses the same database volume, and with
`-f docker-compose.yml`, the production file:

```sh
cd /opt/sovereignbunker && sudo systemctl disable --now sovereignbunker.service && sudo docker compose -p <project> -f docker-compose.yml up --build -d
```

Log in and check that your keys are listed.

**Step 3.** Only after that check: remove the unit and the credential (permanent for the sealed copy;
keep your offline `.env`).

```sh
sudo rm /etc/systemd/system/sovereignbunker.service /etc/sovereignbunker/sovereignbunker.env.cred && sudo systemctl daemon-reload
```
