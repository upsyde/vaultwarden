# Upsyde's fork of Vaultwarden

Runs at vault.upsyde.org. Infrastructure: upsyde/infrastructure `terraform/24-vaultwarden` and
`docs/vaultwarden.md`; deployment: upsyde/deploy `services/vaultwarden`.

- **`upsyde`** (default branch): an upstream release tag plus Upsyde's commits. A push builds the
  image (`.github/workflows/upsyde-image.yml`, PostgreSQL + S3) into ECR as `sha-<commit>`.
- **`main`**: a plain mirror of dani-garcia/vaultwarden; never commit here.

Updating to a new release: merge the upstream tag into `upsyde`
(`git fetch https://github.com/dani-garcia/vaultwarden refs/tags/<v>:refs/tags/<v> && git merge <v>`),
keep the upstream workflows deleted, bump `VW_VERSION` in the workflow, push, then set the new tag
in upsyde/deploy.

## Embedded in the super-app

The Upsyde super-app (`upsyde/super-app`, module `passwords`, kind `embedded`) shows this web vault in a frame on
`https://app.upsyde.org`. The Zitadel login page may not be framed, so inside the frame sign-in goes another way:

1. `web-vault/upsyde-frame.js` (from `docker/upsyde-web/`, added to `index.html` at image build) talks to the
   super-app with its embed client (`docker/upsyde-web/upsyde-embed.js`, a copy of `apps/upsyde/embed-client` there)
   and gets the person's Zitadel token, narrowed to the `vaultwarden` project.
2. On the web vault's sign-in page it posts the token to `POST /identity/upsyde/embed` (header `X-Upsyde-Embed: 1`,
   same origin only). `src/upsyde_embed.rs` checks it by introspection with the project's API app: active, our issuer,
   the project in `aud`, issued at most 15 min ago, role `user`. The person goes into a signed, HttpOnly,
   `SameSite=Strict` cookie for 5 minutes.
3. The script opens `#/sso?identifier=upsyde`; the web vault starts its normal SSO. `/identity/connect/authorize`
   (web client only) finds the cookie, drops it, stores the person as an authenticated SSO user (`sso_auth`) and sends
   the browser straight to `sso-connector.html` with a code. From there it is upstream's flow: code exchange with PKCE,
   the same SSO user (issuer + subject), then the master password.

**Native Passwords module (no frame).** The super-app's own Passwords screens call this server through the
super-app's same-origin proxy, so there is no cookie and no redirect: the module posts the same token, its PKCE
`codeChallenge` and a `state` to `POST /identity/upsyde/code` (header `X-Upsyde-Embed: 1`) and gets a one-time
`code` as JSON; it redeems it at `/identity/connect/token` (`grant_type=authorization_code`, `client_id=web`,
`code_verifier`). The token is checked exactly as above; from the code on it is upstream's SSO login. The master
password unlocks the vault on the device, as everywhere.

Every such request comes from the super-app's proxy, so all people share one address. Sign-ins are therefore limited
per person (the token's `sub`, same quota as `LOGIN_RATELIMIT_*`) at `/identity/upsyde/code`, and the codes it issues
(nonce `upsyde-native.…`) are not limited by address at `/identity/connect/token`; every other login still is. A token
without the role gets 403 (other refusals stay 400).

Settings (all needed together; off while `UPSYDE_EMBED_PROJECT_ID` is empty):

| Variable | Value |
|---|---|
| `UPSYDE_EMBED_PROJECT_ID` | Zitadel project id of `vaultwarden` |
| `UPSYDE_EMBED_ROLE` | role required, default `user` |
| `UPSYDE_EMBED_CLIENT_ID`, `UPSYDE_EMBED_CLIENT_SECRET` | API app `vaultwarden-embed` (Basic) in that project |
| `SSO_AUTH_ONLY_NOT_SESSION` | `true`: no IdP token is kept, the session is Vaultwarden's own |
| `ALLOWED_IFRAME_ANCESTORS` | `https://app.upsyde.org`; with it set, `X-Frame-Options` is not sent |

Outside the frame nothing changes: the script finds no super-app and does nothing; mobile and desktop clients use the
normal SSO.
