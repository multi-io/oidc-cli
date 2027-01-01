# oidc-cli

Run a small [OpenID Connect](https://openid.net/specs/openid-connect-core-1_0.html)
(OIDC) client locally to inspect the claims returned by your identity provider.
The client discovers the provider's OAuth 2.0 endpoints from its issuer URL,
exchanges the authorization code and verifies the ID token. You see the claims
in your browser.

## Try it with a test client

Register a client for the authorization code flow with your OIDC provider.
Use `http://127.0.0.1:8080/` as its redirect URI, including the trailing slash.
The root page handles the callback. The legacy `-path` flag has no effect.

Use Go 1.23 or newer. From the root of this checkout, set `OIDC_ISSUER`,
`OIDC_CLIENT_ID` and `OIDC_CLIENT_SECRET` in your shell to the issuer URL
and credentials for your test client, then run

```sh
go run . \
  -issuer "$OIDC_ISSUER" \
  -id "$OIDC_CLIENT_ID" \
  -secret "$OIDC_CLIENT_SECRET" \
  -port 8080 \
  -self http://127.0.0.1:8080/ \
  -scope openid \
  -scope profile
```

Open [the client](http://127.0.0.1:8080/) and choose **Login**.
After signing in at the provider, look for **ID Token Attributes**.
**Logout** clears the local session and redirects to the provider's logout
endpoint if discovery advertises one.

## Configuration

- Pass the issuer URL to `-issuer`. The client discovers the authorization
  and token endpoints, so you do not need separate endpoint flags.
- Include `-scope openid` to request an ID token. Repeat `-scope` for each
  additional scope your provider supports, such as `profile` or `email`.
- `-port` controls the listening port. `-self` is the exact redirect URI sent
  to the provider. If you change the port locally, update both flags and the
  registered redirect URI together.
- Run from the repository root so the client can find `server/templates`
  and `server/assets` and write session data under `sessionstore/`.

Use an isolated development environment and disposable test credentials.
The server listens on all interfaces, and the client secret is passed as a
command-line argument.
