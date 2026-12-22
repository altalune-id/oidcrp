# oidcrp

[![CI](https://github.com/altalune-id/oidcrp/actions/workflows/ci.yml/badge.svg)](https://github.com/altalune-id/oidcrp/actions/workflows/ci.yml)
[![CodeQL](https://github.com/altalune-id/oidcrp/actions/workflows/codeql.yml/badge.svg)](https://github.com/altalune-id/oidcrp/actions/workflows/codeql.yml)
[![Release](https://img.shields.io/github/v/release/altalune-id/oidcrp?sort=semver)](https://github.com/altalune-id/oidcrp/releases/latest)
[![Go Reference](https://pkg.go.dev/badge/github.com/altalune-id/oidcrp.svg)](https://pkg.go.dev/github.com/altalune-id/oidcrp)
[![Go](https://img.shields.io/github/go-mod/go-version/altalune-id/oidcrp)](go.mod)
[![License](https://img.shields.io/github/license/altalune-id/oidcrp)](LICENSE)

A small OpenID Connect relying party for Go.

## Features

- Discovery, plus RFC 8414 authorization server metadata (`Config.OAuthMetadata`)
- Authorization code flow with PKCE, state and nonce
- ID token verification against a cached JWKS that fails closed on stale keys
- Refresh (RFC 6749 Section 6), revocation (RFC 7009) and RP-initiated logout
- Resource indicators (RFC 8707, `Config.Resource`)
- CLI sign-in through a loopback redirect (RFC 8252, `RunLoopback`)
- `oidcrptest`: an in-memory OpenID provider for tests

## Install

```sh
go get github.com/altalune-id/oidcrp
```

## Usage

```go
c := oidcrp.New(oidcrp.Config{
	Issuer:       "https://auth.example/p/acme",
	ClientID:     "notes",
	ClientSecret: secret,
	RedirectURI:  "https://notes.example/callback",
	Scopes:       []string{"openid", "email", "profile"},
})

req, _ := oidcrp.NewAuthRequest("", "") // keep req until the callback
authURL, _ := c.AuthCodeURL(ctx, req)

// On the callback:
tok, err := c.Exchange(ctx, oidcrp.ParseCallback(r.URL.Query()), req)
```

| Need | Use |
| --- | --- |
| Sign a CLI in | `RunLoopback` with `http://127.0.0.1/callback` registered; `OpenBrowser` opens the URL |
| Keep the upstream tokens | `ExchangeTokens` returns the `TokenSet` |
| Renew or revoke | `Refresh`, `Revoke` |
| Test without a real provider | `oidcrptest.New(t)` |

Runnable examples: [pkg.go.dev](https://pkg.go.dev/github.com/altalune-id/oidcrp#pkg-examples).

## Dependencies

The standard library, `golang.org/x/sync` and `go-jose`.

## Versioning

[Semantic versioning](https://semver.org). Before v1.0.0, a minor release may change the API; each change is listed in the [release notes](https://github.com/altalune-id/oidcrp/releases).

## License

[Apache-2.0](LICENSE). See [NOTICE](NOTICE).
