# API reference

EagleScope has a web API. The web app uses it, and so can your own scripts. The
list of routes below is generated from the running installation, so it shows
exactly the routes this edition offers.

## Base address

Your installation answers at the address you set. By default that is
`http://127.0.0.1:8099`. Every example below uses that address.

## Signing in

Every route except the sign-in ones needs a signed-in account. There are two ways in.

- **Browser session.** `POST /api/auth/login` with a JSON body that has `username` and
  `password` (and `code` if MFA is on). The server sets a session cookie. A write from a
  browser session must send the `csrf` value from the login response in the `X-CSRF-Token`
  header.
- **API token.** Create a token in **My account**, or `POST /api/tokens` from a web sign-in.
  Send it on every request:

  ```bash
  curl -H "Authorization: Bearer esk_your_token" http://127.0.0.1:8099/api/projects
  ```

  Tokens cannot create other tokens. Each token has a scope:

| Scope | What it may do |
|---|---|
| `full` | Everything the account's role may do. |
| `read` | Read (GET and HEAD) only. |
| `scan` | Read, plus start and manage scans, uploads, re-checks and schedules. |
| `verify` | Read, plus preview and start Nuclei verify runs and cancel them. |

A token expires after at most 365 days. Revoke one from **My account** at any time.

## Roles

Some routes are for admins only. They are marked **Admin** in the table. An
operator's session or token gets `403` on them. Tokens with a scope other than `full`
never reach admin routes or the credential routes (`/api/tokens`, `/api/users`,
`/api/audit`, `/api/settings`, `/api/auth`).

## Responses and errors

| Status | Meaning |
|---|---|
| `200` / `201` | Done. The body is JSON. |
| `400` | The request is wrong. The body names the field. |
| `401` | No valid sign-in or token. |
| `403` | Signed in, but this role or token scope may not do this. |
| `404` | No such item. |
| `429` | Too many failed sign-ins. Wait, then try again. |
| `409` | The item is in a state that does not allow this (for example, a scan is already running). |

Error bodies look like `{"error": "a short reason"}`.

## Example

List the projects, then the runs of one project:

```bash
curl -H "Authorization: Bearer esk_your_token" http://127.0.0.1:8099/api/projects
curl -H "Authorization: Bearer esk_your_token" "http://127.0.0.1:8099/api/runs?project=my-project"
```

## Routes

Each row below is one route of this installation. The description is the first line of
the code's documentation for the route.
