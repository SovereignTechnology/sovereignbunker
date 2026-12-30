# Getting back into an account

There is no "forgot password" link: SovereignBunker sends no mail and holds signing keys, so a way back in
over the network would be a way in for others. There are two ways back, for two cases.

| Lost                                     | Way back                                                       |
| ---------------------------------------- | -------------------------------------------------------------- |
| The authenticator, password still known  | A recovery code, on the sign-in page                           |
| The password, or authenticator and codes | The recovery command, run on the server by whoever operates it |

## Recovery codes

Turning on two-factor sign-in (TOTP) shows ten recovery codes, once. Save them somewhere other than the
authenticator: a password manager entry of their own, or paper.

- **Using one:** sign in with your password, choose _Lost your authenticator?_ and enter a code. Upper or
  lower case, spaces and dashes do not matter. A code works once. It replaces the authenticator's code only,
  never the password.
- **Afterwards:** _Settings → Security_ → disable TOTP and set it up again with the new authenticator. That
  also makes ten new codes and voids the old ones.
- **Running low, or the list may have been seen:** _Settings → Security_ → _New recovery codes_ (asks for the
  password). The old codes stop working at once.
- **TOTP turned on before this version:** the account has no codes yet. Make them the same way.

The server stores only a hash of each code. The codes do not depend on any of the server's keys, so they
keep working when those are rotated.

The account's activity log shows `recovery_code` for each use (`DENIED` for a wrong code: somebody had the
password), `recovery_codes_new`, `totp_on` and `totp_off`.

## The recovery command

For someone with access to the server itself. It sets a new password, turns TOTP off, or both, for one
account. There is no web address for it.

With Docker Compose, in the directory of `docker-compose.yml`:

```bash
# Set a new password; it asks for it twice and does not show it
docker compose exec server ./recover-account.sh --user NAME --reset-password

# Turn two-factor sign-in off, for a lost authenticator without recovery codes
docker compose exec server ./recover-account.sh --user NAME --disable-totp

# Both
docker compose exec server ./recover-account.sh --user NAME --reset-password --disable-totp
```

Under the TPM unit, name its project: `docker compose -p sovereignbunker exec server …` (the unit ignores
`.env`; see `docs/TPM-DEPLOY.md`). From a checkout, after `pnpm build`:
`pnpm --filter @bunker46/server run account:recover --user NAME --reset-password`.

For a script, `--password-stdin` reads the password from standard input (`docker compose exec -T …`). The
password is never an argument, where other users of the host could read it.

What it does:

- **Ends every session of the account.** A page that is already open can go on for as long as its access
  token lasts (`JWT_EXPIRES_IN`, 15 minutes by default). If someone else may be in the account, restart the
  server with a new `JWT_SECRET` to end that at once. To sign everyone out of every account, change
  `JWT_REFRESH_SECRET` as well.
- **Turning TOTP off also deletes the recovery codes.** Set TOTP up again after signing in. A new password
  alone keeps them: if someone else may have the list, make new codes after signing in.
- **Leaves passkeys alone** and says how many there are. A passkey signs in without a password or a TOTP
  code: if one may be in the wrong hands, sign in and delete it under _Settings → Security_.
- **Does not touch keys or connections.** Connected apps keep signing. If someone else may have been in the
  account, look through _Connections_ after signing in and delete any you do not know.
- **Leaves a record**, `account_recovery`, in the account's activity log: that a password was set or TOTP was
  turned off, never the password.

Whoever can run this command can already read the server's keys and database, so it gives away nothing new.
