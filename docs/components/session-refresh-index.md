# Session refresh index

A device stays signed in on its refresh token long after Zitadel's sign-in session expires. auth-ui gives each session a 12 hour lifetime, while a refresh token lasts up to 90 days by Zitadel's default, or less where the instance lowers it. Zitadel's session alone would mark a device that is still signed in as expired, and its change date never moves when the device refreshes.

The apiserver keeps an in-memory index of the refresh tokens issued for each sign-in session, and the `Session` kind reports from it.

## What it changes

For each session Zitadel still returns, on `List` and `Get`:

- `status.expiresAt` becomes the later of Zitadel's expiry and the end of the session's latest working refresh token. The `status.active=true` selector reads this field, so a session a refresh token still holds counts as active.
- `status.lastUpdatedAt` becomes the later of Zitadel's change date and the latest token issue or renewal.

A session without an expiry keeps none. Dates only ever move later. A session deleted in Zitadel is gone from the list, whatever its tokens.

## How it is built

The index reads `oidc_session` events through `admin.ListEvents`, oldest first:

| Event | Used for |
|---|---|
| `oidc_session.added` | the sign-in session (`sessionID`) the OIDC session belongs to |
| `oidc_session.refresh_token.added` | absolute end (event time + `lifetime`) and idle end (event time + `idleLifetime`) |
| `oidc_session.refresh_token.renewed` | a later idle end, and the last use |
| `oidc_session.refresh_token.revoked` | the token stops working |

A refresh token works until the earlier of its absolute and idle end, unless revoked. These are the rules Zitadel applies when it checks one.

On start the index reads the lookback window, then polls from one minute before the last event it saw. Applying an event twice, or out of order, gives the same state. Entries are dropped once their token stops working, or after the lookback window when no token was issued.

## Failure modes

Until the first full read succeeds, the index reports nothing and sessions keep Zitadel's own values. A read that fails later leaves the last state in place and is retried on the next poll; the first failure and the recovery are each logged once. If Zitadel's event retention is shorter than the lookback window, sessions older than the retention keep Zitadel's values.

Reading events needs `events.read` (`IAM_OWNER` or `IAM_OWNER_VIEWER`) on the key given by `--zitadel-key`.

## Flags

| Flag | Default | Meaning |
|---|---|---|
| `--session-refresh-index` | `true` | Turn the index on |
| `--session-refresh-index-lookback` | `2160h` | How far back to read on start; at least the longest refresh token lifetime |
| `--session-refresh-index-poll-interval` | `30s` | How often to read new events |
