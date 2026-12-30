# SovereignBunker

<p align="center">
  <img src="apps/web/public/logo.webp" alt="SovereignBunker" width="80" />
</p>

> **SovereignBunker** is [Sovereign Technology](https://sovtech.pro)'s maintained fork of [Bunker46](https://github.com/dsbaars/bunker46) by Djuri Baars (MIT). It tracks upstream and carries the fixes we run in production. See [SOVEREIGNBUNKER.md](SOVEREIGNBUNKER.md) for what differs and how it is built. The rest of this README is upstream's.

[![CI](https://github.com/dsbaars/bunker46/actions/workflows/ci.yml/badge.svg)](https://github.com/dsbaars/bunker46/actions/workflows/ci.yml)
[![TypeScript](https://img.shields.io/badge/TypeScript-6.0-blue)](https://www.typescriptlang.org/)
[![Vue](https://img.shields.io/badge/Vue-3.5-brightgreen)](https://vuejs.org/)
[![Node](https://img.shields.io/badge/Node-24+-green)](https://nodejs.org/)
[![pnpm](https://img.shields.io/badge/pnpm-10+-orange)](https://pnpm.io/)
[![License](https://img.shields.io/github/license/dsbaars/bunker46)](LICENSE)

A modern, secure NIP-46 Nsec Bunker management tool built with TypeScript.

## Screenshots

| Login                                                                | Dashboard                                                                        |
| -------------------------------------------------------------------- | -------------------------------------------------------------------------------- |
| [![Login](docs/screenshots/login.webp)](docs/screenshots/login.webp) | [![Dashboard](docs/screenshots/dashboard.webp)](docs/screenshots/dashboard.webp) |

| Connections                                                                            | Keys                                                              |
| -------------------------------------------------------------------------------------- | ----------------------------------------------------------------- |
| [![Connections](docs/screenshots/connections.webp)](docs/screenshots/connections.webp) | [![Keys](docs/screenshots/keys.webp)](docs/screenshots/keys.webp) |

Screenshots are captured with Playwright (WebP). The connections screenshot uses mocked API data. To regenerate: run `pnpm dev` in one terminal, then `pnpm run e2e:screenshots`.

## Stack

| Layer        | Technology                                                                   |
| ------------ | ---------------------------------------------------------------------------- |
| **Frontend** | Vue 3, Vite 8, Tailwind CSS v4, shadcn-vue, nanostores, localforage          |
| **Backend**  | NestJS 12, Fastify, Prisma ORM 7 (driver adapter), nostr-tools               |
| **Database** | PostgreSQL 17                                                                |
| **Auth**     | JWT + Argon2, TOTP (otplib), WebAuthn/Passkeys (@simplewebauthn)             |
| **Testing**  | Vitest, Playwright, eslint-plugin-security                                   |
| **Infra**    | Docker, Docker Compose, Node 24, pnpm 10, Redis (optional, for live updates) |

## Architecture

```
bunker46/
├── apps/
│   ├── server/          # NestJS + Fastify backend
│   │   ├── src/
│   │   │   ├── auth/    # JWT, TOTP, WebAuthn, session management
│   │   │   ├── bunker/  # NIP-46 RPC handler, relay pool, URI parsing
│   │   │   ├── connections/ # CRUD for bunker connections & permissions
│   │   │   ├── events/  # Redis pub/sub, SSE stream (live dashboard/connections)
│   │   │   ├── logging/ # Signing logs & dashboard stats
│   │   │   ├── users/   # User management
│   │   │   ├── prisma/  # Database service
│   │   │   └── common/  # Encryption, guards, interceptors
│   │   └── prisma/      # Schema & migrations
│   └── web/             # Vue 3 SPA
│       ├── src/
│       │   ├── components/ # UI components (shadcn-style)
│       │   ├── views/     # Route views
│       │   ├── stores/    # nanostores + localforage
│       │   ├── router/    # Vue Router
│       │   └── lib/       # API client, utilities
│       └── e2e/          # Playwright E2E tests
├── packages/
│   ├── shared-types/    # Zod schemas & TypeScript types
│   ├── config/          # Environment config & constants
│   ├── tsconfig/        # Shared TypeScript configs
│   └── eslint-config/   # Shared ESLint configs
├── docker-compose.yml   # Production Docker Compose
└── docker-compose.dev.yml # Dev services (DB, Redis)
```

## Quick Start

### Prerequisites

- Node.js >= 24
- pnpm >= 10
- Docker & Docker Compose (for database)

### Development

```bash
# Install dependencies
pnpm install

# Start database services
docker compose -f docker-compose.dev.yml up -d

# Copy environment config
cp .env.example .env
# Optional: set REDIS_URL=redis://localhost:6379 in .env for live dashboard/connections updates
# Optional: set ALLOW_REGISTRATION=false to disable new user sign-ups (backend returns 403; frontend hides register link)
# Optional: set TRUST_PROXY=true when the API is behind a reverse proxy (e.g. Caddy) so session IPs and rate limiting use the real client IP
# Optional: set PUBLIC_BASE_URL=https://bunker.example.com to let connections in ask mode hold requests for your approval (see Hold and ask)

# Generate Prisma client (required; runs automatically on pnpm install) & run migrations
pnpm db:generate
pnpm db:migrate
# Optional: seed the database (Prisma 7 does not auto-seed after migrate)
# pnpm --filter @bunker46/server run db:seed

# Start dev servers (backend + frontend)
pnpm dev
```

The frontend will be available at `http://localhost:5173` and the API at `http://localhost:3000`. With Redis running and `REDIS_URL` set, the dashboard and connections list refresh automatically when activity occurs.

If ports 3000 or 5173 are already in use (e.g. a previous dev run didn’t exit cleanly), free them and restart:

```bash
pnpm kill-port
pnpm dev
```

### Testing

```bash
# Run all unit/integration tests
pnpm test

# Run with coverage
pnpm test:coverage

# Run E2E tests (Playwright; starts full stack from repo root so API works)
pnpm e2e

# If you already have `pnpm dev` running, reuse it to avoid port conflicts:
# CI= pnpm e2e

# Run E2E with UI
pnpm e2e:ui

# When the server is started by Playwright (pnpm dev), rate limiting is skipped for localhost in non-production so E2E does not hit limits. For E2E_USE_PREVIEW, start the server yourself; localhost requests are also skipped when NODE_ENV is not production.
# Lint (includes security rules)
pnpm lint

# Security-specific lint
pnpm lint:security
```

### Production (Docker)

`docker-compose.yml` is the production example. It is **secure by default**: it has no fallback
secrets, does not publish the database/Redis ports to the host, publishes the web UI on loopback
only, and keeps every secret **out of the container environment**. Docker stores a container's
environment in its config on disk (`config.v2.json`), so secrets are mounted as files instead
(Compose `secrets:`, read at `/run/secrets/<name>`): the server's entrypoint reads each
`<VAR>_FILE` into `<VAR>`, and Postgres reads `POSTGRES_PASSWORD_FILE`.

```bash
# 1. Generate the secrets as files in ./secrets (as root: they are chowned for the containers'
#    users, uid 1001 for the server and root for Postgres; prints file names only, never values,
#    and refuses to overwrite anything). --with-purpose-keys also creates the optional
#    NSEC_/TOTP_ENCRYPTION_KEY; without it those files are empty, which means unset.
sudo deploy/make-secrets.sh

# 2. Non-secret settings go in a .env next to docker-compose.yml (no secrets in it):
cat > .env <<'EOF'
CORS_ORIGINS=https://bunker.example.com
WEBAUTHN_RP_ID=bunker.example.com
WEBAUTHN_ORIGIN=https://bunker.example.com
PUBLIC_BASE_URL=https://bunker.example.com
ALLOW_REGISTRATION=false
EOF

# 3. Build and run all services. The web UI listens on 127.0.0.1:8080 only (WEB_BIND).
#    ./secrets is root-only (0700), so run Compose as root.
sudo docker compose up --build -d

# 4. Register YOUR account now, over loopback, before anyone else can reach the instance:
#    on the host itself, or from your machine through an ssh tunnel, then open http://localhost:8080
ssh -L 8080:127.0.0.1:8080 you@your-server
#    (register with a password; add passkeys after step 5, once you use the real origin)

# 5. Expose it: point your TLS reverse proxy at 127.0.0.1:8080 (proxy on the same host, nothing
#    else to change), or, for a proxy on another machine, set WEB_BIND=0.0.0.0 (or the LAN
#    address) in .env and re-run `sudo docker compose up -d`.
```

> ⚠️ `ENCRYPTION_KEY` protects the stored Nostr private keys. If you lose or change it, existing
> encrypted keys can no longer be decrypted. Back up `secrets/encryption_key` (and any purpose
> keys) offline and rotate deliberately (`docs/KEY-MANAGEMENT.md`).
>
> ⚠️ **The first account to register owns the instance.** There is no bootstrap token and no setup
> wizard: whoever completes registration first becomes the operator, and until that account exists
> anyone who can reach the instance can claim it. That is why the web port is on loopback by
> default: register (step 4) **before** you expose it (step 5). If the instance is already exposed
> and unclaimed, take it offline, register, then re-expose. Then keep registration closed:
> `docker-compose.yml` defaults `ALLOW_REGISTRATION` to `false`, but a server started any other way
> (`pnpm`, your own unit or image) **allows open sign-ups unless `ALLOW_REGISTRATION=false` is set**,
> so set it explicitly for a single-user instance.

**Upgrading an existing Compose deployment (breaking change: secrets moved to files).**
`docker-compose.yml` no longer reads `POSTGRES_PASSWORD`, `JWT_SECRET`, `JWT_REFRESH_SECRET`,
`ENCRYPTION_KEY`, `NSEC_ENCRYPTION_KEY` or `TOTP_ENCRYPTION_KEY` from `.env`; without the files,
`docker compose up` stops because the secret files are missing. Move the values into files, keeping
them **exactly the same** (a new `ENCRYPTION_KEY` makes every stored key unreadable, and the
existing `pgdata` volume keeps the password it was initialised with, so `db_password` must be that
value):

```bash
sudo deploy/make-secrets.sh --from-env .env   # copies the secret values from .env into ./secrets
# Now delete those secret lines from .env. Then recreate the containers, so the old ones (whose
# stored config holds the secrets as environment values) are removed. Plain `down` keeps the
# database volume; never add -v here.
sudo docker compose down
sudo docker builder prune -af   # old build cache (COPY . . without .dockerignore) may hold .env
sudo docker compose up --build -d
```

`--from-env` reads `.env` with Compose's dotenv rules (and refuses `${...}` references or multi-line
values rather than guessing); a `DATABASE_URL` line in `.env` is ignored, as it always was by
`docker-compose.yml`. `NSEC_ENCRYPTION_KEY` / `TOTP_ENCRYPTION_KEY` lines are **not** copied (their
files are left empty, with a warning): the old `docker-compose.yml` never passed them to the server,
so they were never in effect, and turning one on makes the server re-encrypt every nsec under it.
Pass `--keep-purpose-keys` only to turn them on deliberately, after backing them up. Deleted
container config may linger in free blocks of an unencrypted disk.

Then log in and check that your keys are listed. The server comes up "healthy" even with a wrong
`ENCRYPTION_KEY` (rows it cannot decrypt are only logged), so health is no proof that the key
moved over intact. The Compose project name comes from the checkout's directory name: a moved or
renamed checkout starts on a new, empty database volume (run it from the same directory, or set
`COMPOSE_PROJECT_NAME`). The TPM unit refuses to start in that case.

**Release note: stricter env parsing.** `deploy/make-secrets.sh`, `deploy/enroll-tpm.sh` and the
TPM unit read env files with one parser that follows Compose's dotenv rules and refuses what
Compose would read differently. New in this release: a TAB in an unquoted value, and text right
after a closing quote (`K='a'#x`), are refused. A credential enrolled earlier that holds either now
stops the unit at start (`sovereignbunker.env was refused`, with the file line and key name in the
journal). Quote the value (or use spaces), then re-enroll.

**Production deployment checklist:**

- [ ] Secrets created as files with `sudo deploy/make-secrets.sh` (strong random values; the server refuses the dev placeholders when `NODE_ENV=production`), or unsealed from the TPM at service start — `deploy/enroll-tpm.sh` + `docs/TPM-DEPLOY.md` (recommended for dedicated hosts). Never as environment values.
- [ ] TLS terminated by a reverse proxy (Caddy/Nginx); only the web/proxy entrypoint is exposed publicly
- [ ] `NODE_ENV=production` (`docker-compose.yml` sets it; the image alone does not), and with it `TRUST_PROXY=true` behind a reverse proxy, set **only** when the app is reachable solely through that trusted proxy (empty, i.e. false, by default; without it every caller behind the proxy shares one throttle bucket). The proxy next to the server must replace a client-sent `X-Forwarded-For` with the address it resolved, not append to it; with proxies chained, check that this address is the browser's and not the outer proxy's (below)
- [ ] `CORS_ORIGINS`, `WEBAUTHN_RP_ID`, `WEBAUTHN_ORIGIN` set to your real public origin
- [ ] `PUBLIC_BASE_URL` set to that same public origin (https) if any connection uses ask mode (otherwise ask mode is unavailable and such requests are refused at once)
- [ ] **First account registered over loopback before the instance is reachable by anyone else** — first registration wins ownership; there is no bootstrap token (see the warning above); only then `WEB_BIND` or the proxy opened
- [ ] `ALLOW_REGISTRATION=false` set explicitly unless you intend open sign-ups (Compose defaults it to `false`; any other way of running the server defaults to open registration)
- [ ] Postgres/Redis not published to the host (default) — reachable only over the internal Docker network
- [ ] Encrypted database backups via `scripts/backup-db.sh` with a restore drill done (see `docs/BACKUP.md`); key custody plan for `ENCRYPTION_KEY` noted (see `docs/KEY-MANAGEMENT.md`)
- [ ] After upgrading from env-var secrets: `docker compose down` run once, so no old container keeps them in its stored config

When running behind a reverse proxy (e.g. Caddy, Nginx), set `TRUST_PROXY=true` (or `1` / `yes`) in the server environment so that session IPs and throttling use the client IP from `X-Forwarded-For` (`X-Real-IP` is not read). Only enable this when the app is only reachable through a trusted proxy. It defaults to `false` (`docker-compose.yml` passes it through, empty unless you set it), so behind a proxy without it **every caller shares the proxy's address and one rate-limit bucket**: one noisy client can then lock everyone else out of the login and other throttled routes. The server logs a warning at startup when `PUBLIC_BASE_URL` is set and `TRUST_PROXY` is not.

With `TRUST_PROXY=true` the server takes the left-most `X-Forwarded-For` entry as the client, so that header must hold exactly the address the nearest proxy resolved. The web image's Caddy does this: it overwrites the header with `{client_ip}`, which is the TCP peer unless the peer is its trusted proxy (`TRUSTED_PROXIES`; by default the web container's gateway, which is where a reverse proxy on the same host connects from; then the right-most untrusted `X-Forwarded-For` entry, `trusted_proxies_strict`). A proxy in another container or on another machine must be named in `TRUSTED_PROXIES`, and any other client keeps its own address, so a client reaching the port directly cannot choose the address it is rate-limited by. **With two proxies chained** (a TLS edge in front of the web container), the inner Caddy must trust the outer one's address, or `client_ip` is the outer proxy and every user again shares one bucket. Likewise, a plain TCP forwarder (e.g. `systemd-socket-proxyd`, or an SNI router without the PROXY protocol) in front of the first Caddy hides the browser's address from it.

**Rate limits** in production (per client address, per route, per minute; no client is exempt):

| Routes                                                                                                                                                                                                      | Limit                     |
| ----------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- | ------------------------- |
| Every API route (the `default` throttler)                                                                                                                                                                   | 100                       |
| Credential checks (the `auth` throttler, on top): register, login, refresh, TOTP verify/setup/enable/disable, passkey login options/verify, passkey register verify and delete, password change, key export | 10                        |
| Approvals: read one / approve or deny                                                                                                                                                                       | 120 / 30 (instead of 100) |
| Approvals list                                                                                                                                                                                              | not limited               |

Outside production (`NODE_ENV` unset or anything but `production`), requests from localhost and every request with a bearer token skip the limits, so E2E runs do not hit them. Run a real deployment with `NODE_ENV=production`.

## NIP-46 Implementation

This tool implements the full [NIP-46 Nostr Remote Signing](https://nips.nostr.com/46) specification:

- **URI Support**: Parse and generate both `bunker://` and `nostrconnect://` URIs
- **All RPC Methods**: `connect`, `sign_event`, `ping`, `get_public_key`, `nip04_encrypt/decrypt`, `nip44_encrypt/decrypt`, `switch_relays`
- **Fine-grained Permissions**: Per-connection method and event-kind restrictions, enforced default-deny (a connection with no permissions can sign/decrypt nothing). The operator chooses what a connection may do when it is created: a `bunker://` URI you generate starts from the permissions you pick, and a `nostrconnect://` URI you import starts from the conservative default set (common signing kinds, no decryption) unless you change it. Following the NIP-46 model for a non-interactive signer, a connecting client may also declare the scope it needs in its `connect` request and that becomes the connection's permission set, so **only connect clients you trust with the bound key**; operators can tighten any connection's permissions in the dashboard at any time.
- **Hold and ask**: a connection can be set to ask you instead of refusing a request it has no permission for. See [Hold and ask](#hold-and-ask) below.
- **NIP-44 Encryption**: All communication encrypted using NIP-44
- **Auth Challenges**: A held request answers with a NIP-46 `auth_url` reply that points at the Approvals page (see [Hold and ask](#hold-and-ask))
- **Relay Management**: Configurable relays per connection with automatic reconnection

### Hold and ask

By default a request the connection has no permission for is refused at once with
`Permission denied for sign_event kind:N`, and the request is filed in the connection's permissions as pending.

A connection can instead be set to **ask** (`approvalMode: ASK`, "Ask me" when generating or importing a
connection, where it starts on, or "Ask me instead of refusing" on its detail page). The signer then **holds** such a request:

1. It sends the client one interim reply, `{"id": <request id>, "result": "auth_url", "error": "<PUBLIC_BASE_URL>/approvals/<token>"}`, and keeps the request waiting.
2. You open that link (it needs your normal login, and 2FA if you use it) and choose **Allow once**, **Always allow** or **Deny** on the Approvals page. A badge in the navigation shows how many requests are waiting.
3. The signer sends the client the final reply under the same request id: the signed result, or the unchanged `Permission denied for sign_event kind:N`. A request nobody answers within `ASK_APPROVAL_TTL_MS` is refused with that same text.

_Allow once_ signs that one request and stores nothing (and removes the pending permission row it filed, so a later "Approve all" cannot turn it into a
permanent grant). _Always allow_ stores the permission, so the next request needs no answer.

The Approvals page shows what is being asked, as plain text: for a signature the kind, the content (with its full length when cut) and **every tag with its
first values**; for a login (kind 27235, NIP-98 HTTP auth, which is also what confirms deleting an account on many sites) the **host and path** of the
URL it is for, the method and the payload; for an encrypt or decrypt, who it is with (as an npub), the plaintext (encrypt) or the ciphertext length (decrypt).
Whatever is cut is said to be cut: a login URL longer than shown carries a red "URL longer than shown" note and takes a second click even for _Allow once_
(a `u` longer than 2048 characters is not held at all, it is refused). The event's own date is shown, and flagged when it is more than a day from now;
tag values that are not text are counted, not silently dropped. Invisible and look-alike characters (zero-width and bidi characters, the no-break and
other space separators, the braille blank, variation selectors, ...) are replaced, so text cannot pass for something it is not.

**Permanent grants need a confirmation, and the server enforces it.** _Always allow_ for anything but an ordinary kind (`sign_event` 1, 6, 7 and 16) is
refused with `409` unless the request carries `{"mode": "always", "confirm": true}`; the page sends that after its second click. That covers every
encrypt and decrypt and every other kind (a profile, a follow list, a seal, a zap request, wallet connect, Blossom, HTTP auth, deleting events, relay auth,
remote-signer messages, ...): the list of what is dangerous would always be one entry short, so the list is of what is not.
The connection page's pending requests follow the same rule: a client files those rows itself, so **Approve all** (`POST .../permissions/approve-all`)
approves only ordinary kinds and says how many it left, and approving one of the others (`POST .../permissions/approve`, with a non-empty `permissions`
list, never "all") needs `confirm: true` for that row. An empty or malformed list is a `400`.
A nostrconnect:// URI pre-ticks only ordinary kinds; what else it asks for is listed as needing your confirmation and left unticked.

A card whose request has ended stays in place, greyed out, until you dismiss it, and one you answered becomes a line of the same height, so the next card
never moves under your pointer.

Ask mode needs `PUBLIC_BASE_URL`: without it there is no link to send, so such a request is **refused at once** (and the "Ask me" options are switched off
in the web UI, with the reason). A retry that carries the same request id as one still waiting shares that wait (one retry at most; more events under that id are ignored) and is not sent a
second `auth_url` or a second answer;
a request created before the signer started is never held (its client was already answered), so a restart does not re-ask.

Known limits: granting a permission on the connection page (or by editing the list there) does not end the holds already waiting for it; they run out, or
you answer them on the Approvals page.

Only turn ask mode on for clients that understand `auth_url` (BIES and other nostr-tools based clients do). A client that does not
will treat the interim reply as an answer or an error. Revoking, deleting or switching a connection back to refusing cancels its waiting requests.
At most 10 requests wait per connection, 25 per user and 200 in total; past that, requests are refused as before. With open registration (`ALLOW_REGISTRATION`)
the per-user cap is what keeps a few accounts from filling every hold: switch registration off on a deployment that uses ask mode. An encrypt or decrypt whose
peer is not a public key, or whose payload is empty or very large, is refused rather than held. At most 50 pending permission rows are
kept per connection (the oldest go first). Waiting requests live in memory, so a signer
restart refuses them (the client can ask again).

| Variable              | Default  | Meaning                                                                                                                                                                                                                                                                                                                                       |
| --------------------- | -------- | --------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `PUBLIC_BASE_URL`     | unset    | The origin you open the web UI at, e.g. `https://bunker.example.com`. Set it for ask mode: without it there is no link to send the client, so a request it has no permission for is refused at once and ask mode cannot be turned on. `https` (plain `http` only for `localhost`, `127.0.0.1` or `[::1]`), no credentials, query or fragment. |
| `ASK_APPROVAL_TTL_MS` | `100000` | How long a request waits for your answer, 5000 to 200000. Keep it below the client's own wait (BIES waits about 240 s).                                                                                                                                                                                                                       |

## Key export

By default a key that is stored here cannot be taken out again through the app or its API. If you need a backup of a key
you have nowhere else, start the server with `ALLOW_KEY_EXPORT=true` (only that exact word turns it on). The Nsec Keys
page then shows an **Export** button on each of your own keys.

- **Every export asks for your password, and for a code from your authenticator app if you have set one up.** Being
  signed in is not enough, with a passkey either. One code is good for one export. After 5 failed tries, or 20 exports,
  an account has to wait until 15 minutes have passed since the first of them.
- **Encrypted (`ncryptsec`, [NIP-49](https://nips.nostr.com/49)) is the default.** You choose a password of at least 12
  characters for the backup. It cannot be your login password: someone who has a copy can go on guessing for as long as
  they like, and must not find your login that way.
- **Raw (`nsec`) is a separate choice** with its own confirmation. Whoever sees it has the key for good.
- **Each export and each refused password or code is in the activity log** as `key_export` (tries turned away because
  there were too many are not). If an export cannot be recorded, the key is not handed out. The key itself is never
  logged, and never stored unencrypted.

What you give up while it is on: normally someone who steals your session can use a key only until you end that session.
With export on, someone who also gets hold of your login can take the key itself, and a Nostr key cannot be replaced. So
make the backup and turn the setting off again. The server says at startup when it is on.

## Security

- Private keys (nsecs) are encrypted at rest using AES-256-GCM
- Keys cannot be exported unless you turn that on (see [Key export](#key-export))
- Passwords hashed with Argon2
- 2FA via TOTP and WebAuthn/Passkeys
- JWT with short-lived access tokens and refresh token rotation
- **Session management**: list active sessions (with IP and user-agent), revoke a session, or log out all other sessions
- HTTP-only secure cookies option
- Security ESLint rules enforced
- Non-root Docker containers

**CORS / CSRF:** Keep `CORS_ORIGINS` strict: use explicit origins (e.g. `http://localhost:5173` or your frontend URL), never `*` when credentials are used. Avoid overly broad origins to reduce cross-site request risk; consider SameSite cookie attributes and CSRF tokens for critical state-changing actions.

## Dependencies

To check for outdated packages across the monorepo:

```bash
pnpm outdated -r
```

The monorepo tracks current major versions (NestJS 12, TypeScript 6, Vite 8, Prisma 7, Vitest 5, Vue Router 5, Zod 4). Run `pnpm outdated -r` periodically and upgrade deliberately, running the full test suite after each bump.

## License

MIT
