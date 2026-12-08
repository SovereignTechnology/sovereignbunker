# Backup & restore (encrypted)

The database holds the encrypted nsecs, TOTP secrets, refresh-token hashes and connection
settings. A dump is high-value ciphertext — it stays dangerous forever (the encryption inside it
is only as strong as `ENCRYPTION_KEY`/`NSEC_ENCRYPTION_KEY`/`TOTP_ENCRYPTION_KEY`), so backups are
always written **age-encrypted** and the decryption key never lives on the server.

## What is and isn't in the backup

- **In scope:** the whole Postgres database (`pg_dump`, plain SQL, no owner/privilege statements).
- **Out of scope, deliberately:** `.env` and the application keys. Encrypting the DB with a key
  that sits next to the DB key would merge two compromise paths into one. Keys live in your
  password manager / host secret store, not in `backups/`. If you lose them, the dump is opaque.

## Setup (once)

```sh
# On your workstation / offline host:
age-keygen -o bunker46-backup-key.txt     # age1... recipient + AGE-SECRET-KEY-1... private key
# Public recipient goes on the server; the file with AGE-SECRET-KEY-1... goes in the password
# manager (and/or printed and stored offline). Never on the server.
```

`backups/` is gitignored; `age` is the only dependency on the server (`apt install age`,
`apk add age`, or a static binary).

## Running a backup

```sh
export BACKUP_AGE_RECIPIENT="age1..."        # or BACKUP_AGE_RECIPIENT_FILE=/etc/sovereignbunker/backup.recipient
./scripts/backup-db.sh                        # -> ./backups/bunker46-<UTC ts>.sql.age
BACKUP_KEEP=30 ./scripts/backup-db.sh         # keep 30 newest (default 14; 0 = keep all)
```

Against the compose stack (default): `docker compose exec -T db pg_dump ...`, in the project Compose
picks itself (`COMPOSE_PROJECT_NAME` from `.env`, else the checkout's directory name), or in
`COMPOSE_PROJECT_NAME` if the job's environment sets it. Under the TPM unit, always set it (see
`docs/TPM-DEPLOY.md`, "Backups under the unit"): the unit ignores `.env`.
Against any other Postgres: `DATABASE_URL=postgresql://user:pass@host:5432/bunker46 ./scripts/backup-db.sh`.

Schedule with a systemd timer or cron on the Docker host, e.g. daily 03:30:

```ini
# /etc/systemd/system/sovereignbunker-backup.service
[Unit]
Description=SovereignBunker encrypted DB backup
[Service]
Type=oneshot
WorkingDirectory=/opt/sovereignbunker
Environment=BACKUP_AGE_RECIPIENT=age1...
Environment=BACKUP_DIR=/var/backups/sovereignbunker
ExecStart=/opt/sovereignbunker/scripts/backup-db.sh
```

```ini
# /etc/systemd/system/sovereignbunker-backup.timer
[Unit]
Description=Daily SovereignBunker backup
[Timer]
OnCalendar=*-*-* 03:30:00
Persistent=true
[Install]
WantedBy=timers.target
```

Ship `/var/backups/sovereignbunker/` off-host with anything that moves files (rclone, rsync,
restic). Only the `.age` files travel — the private key never leaves your key store.

## Restore (drill this quarterly)

```sh
# 1. Start a scratch Postgres (podman/docker) — never restore over the live DB blindly.
RESTORE_PW=$(openssl rand -hex 16)   # operator-chosen per drill, never logged or committed
podman run -d --name sb-restore-test -e POSTGRES_PASSWORD="$RESTORE_PW" -e POSTGRES_DB=bunker46 \
  -p 127.0.0.1:5599:5432 postgres:17-alpine
# 2. Decrypt straight into it; fail loudly if either side fails:
set -o pipefail
age -d -i /path/to/bunker46-backup-key.txt /var/backups/sovereignbunker/bunker46-<ts>.sql.age \
  | psql -v ON_ERROR_STOP=1 postgresql://postgres:"$RESTORE_PW"@127.0.0.1:5599/bunker46
# 3. Sanity checks: row counts, then bring the app up against the scratch DB and log in.
#    From the repo root:
#      pnpm install --frozen-lockfile
#      pnpm --filter @bunker46/shared-types --filter @bunker46/config run build
#      DATABASE_URL=postgresql://postgres:$RESTORE_PW@127.0.0.1:5599/bunker46 \
#        pnpm --filter @bunker46/server run db:deploy
#      DATABASE_URL=postgresql://postgres:$RESTORE_PW@127.0.0.1:5599/bunker46 \
#      JWT_SECRET=<32+ chars> ENCRYPTION_KEY=<32+ chars> TRUST_PROXY=... \
#        pnpm --filter @bunker46/server run start
#    (the Docker image runs db:deploy automatically at container start, so restoring into a
#    compose deployment needs no manual migrate step)
# 4. Then drop the scratch DB/container.
```

Notes:

- `psql` runs the dump as plain SQL; the dump contains `CREATE TABLE`/`COPY`, no owner noise.
- The app applies its own migrations on boot (`prisma migrate deploy`); a dump from an older
  schema restores fine and is migrated forward at next start.
- Verify the age key decrypts a backup **before** relying on it — a backup you can't decrypt is
  not a backup.

## Rotation

Re-encrypting every backup under a new recipient requires the old private key (one pass):

```sh
set -o pipefail
for f in /var/backups/sovereignbunker/*.sql.age; do
  tmp="${f%.sql.age}.new.age"
  if age -d -i old-key.txt "$f" | age -r age1NEW... -o "$tmp"; then
    mv -- "$tmp" "$f"   # only on success; failures leave the original untouched
  else
    rm -f "$tmp"
    echo "FAILED: $f (left unchanged)" >&2
  fi
done
# 1. Point the scheduled backup at the new recipient: edit Environment=BACKUP_AGE_RECIPIENT in
#    /etc/systemd/system/sovereignbunker-backup.service, then:
sudo systemctl daemon-reload
# 2. Take one backup NOW and decrypt it with the NEW key (proves the service works):
sudo systemctl start sovereignbunker-backup.service
age -d -i new-key.txt /var/backups/sovereignbunker/<newest>.sql.age > /dev/null && echo OK
# 3. Only then retire the old private key. Same for any OFF-HOST copies: re-encrypt them with
#    the loop above (rclone copy them back, re-encrypt, push back) or regenerate externally.
```

Rotate when the backup host changes, when the key is suspected exposed, or annually. Update the
systemd unit's `BACKUP_AGE_RECIPIENT` before the next scheduled run, or the next backup goes to
the old key and is unreadable after the old key is destroyed.
