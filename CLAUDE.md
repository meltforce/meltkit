# meltkit

Shared Go library for meltforce services. Provides reusable infrastructure packages so each service focuses on business logic, not boilerplate.

Used by vimmary, FreeReps and other Go services; each pins a tag.

## Packages

```
pkg/config/       # YAML + env var config loading, struct validation
pkg/db/           # pgxpool connection, migrations, optional pgvector registration
pkg/server/       # chi router, SPA frontend serving, HTTP lifecycle
pkg/middleware/    # Tailscale identity, dev identity, request logging, CORS
pkg/mcp/          # MCP server factory, user ID context injection
pkg/secrets/      # setec integration (optional), secret resolution chain
pkg/auth/         # sessions, local passwords, OIDC login, access tokens, auth tables (optional)
```

## Package Details

### pkg/config
- Generic YAML config loading with env var overrides
- Reusable structs: `DatabaseConfig` (with `DSN()` method), `ServerConfig`, `TailscaleConfig`
- Apps embed these structs and add app-specific fields
- Env var prefix is app-defined (e.g. `TOTALRECALL_*`, `VIMMARY_*`)

### pkg/db
- `DB` struct wrapping `pgxpool.Pool`
- `New(ctx, dsn, ...Option)` — connection pool factory
- `WithPgvector()` option — registers pgvector types via `AfterConnect` hook
- `RunMigrations(dsn, migrationsFS)` — golang-migrate with embedded SQL; refuses a database above the last migration
- `Migrate(dsn, migrationsFS)` — the same, but leaves such a database alone and reports `Ahead`, so an older image starts after a rollback. Needs additive migrations
- `Close()` for graceful shutdown

### pkg/server
- `Server` struct with `chi.Router`
- `New(...Option)` factory
- `/healthz` answers `{"status":"ok","sha":"<sha>"}`; `WithBuildSHA(sha)` sets the SHA, unset reports `dev` (homelab `STANDARDS.md` § Image registry & tagging)
- `SetTailscale(lc)` — configure Tailscale local client for auth
- `SetMCP(mcpSrv, injector)` — mount MCP at `/mcp` behind `IdentityMiddleware`, with user ID context injection
- `SetMCPWithAuth(mcpSrv, injector, mw)` — same, behind the given middleware (e.g. `auth.Middleware(auth.WithScope(auth.ScopeMCP))`)
- `SetFrontend(fs.FS)` — serve embedded SPA with cache control
- `ServeHTTP(w, r)` — implements `http.Handler`

### pkg/middleware
- `UserInfo` struct, `UserIDFromContext(r)`, `UserInfoFromContext(r)` helpers
- `TailscaleIdentity(whoisClient, userStore)` — production auth
- `DevIdentity()` — dev mode, falls back to user_id=1
- `RequestLogging()` — structured HTTP request logs
- `CORS()` — permissive CORS for dev

### pkg/mcp
- `UserIDFromContext(ctx)`, `WithUserID(ctx, id)` — context helpers
- `NewServer(name, version, instructions)` — MCP server factory with standard capabilities
- Apps register their own tools via `mcp.AddTools()`

### pkg/secrets
- `InitSetecStore(ctx, httpClient, serverURL)` — connect to setec over Tailscale
- `ResolveSecret(key)` — priority chain: env var → setec → literal config value
- Optional — apps without secrets skip this package entirely

### pkg/auth
- Plan and later stages: `docs/auth-plan.md`
- `Config` — the app's `auth:` block (`base_url`, `methods`, `session_ttl`, `trusted_proxies`, `initial_admin`, `token_prefix`, `oidc`)
- `New(cfg, store, resolver, ...Option)` — no network I/O; the OIDC provider is discovered on first use. `WithTokenPrefix` overrides `token_prefix` (default `meltkit`)
- `Handler()` — `/auth/methods`, `/auth/login`, `/auth/oidc/start`, `/auth/oidc/callback`, `/auth/logout`, `/auth/me`; mount at `/auth/*` without stripping the prefix
- `Middleware(WithFallback(mw), WithScope(s))` — `Authorization: Bearer <pat>` or session cookie → `middleware.UserIDFromContext`. Bearer: no Origin check; invalid token 401 without fallback; missing scope 403. Cookie: Origin check on state-changing requests; satisfies `ScopeAPI`, not `ScopeMCP`. No credentials: 401 or fallback
- `CreateToken(ctx, userID, name, scopes, expiresAt)` returns the secret `<prefix>_pat_<random>` once; `ListTokens`, `RevokeToken`, `TokenFromContext`. Tokens need a Store that implements `TokenStore` (`PgxStore` does), otherwise `ErrTokensUnsupported`
- `UserResolver` (app) maps an `Identity` to an app user; `LoginLookup` is required for `oidc.link_by_email`
- `ListSessions`, `RevokeSession`, `RevokeUserSessions`, `CreatePasswordUser`, `SetPassword`, `ChangePassword` (shares the username login limit, `ErrRateLimited`), `DeleteUser` (also removes tokens), `IsInitialAdmin`
- `StartOIDCLink(w, r, userID, next)` — called from an authenticated app route; links the provider identity to that user. The pending link is stored server-side under the state's hash (`auth_oidc_links`, 10 min, single use). `ListIdentities`, `UnlinkIdentity`
- `NewPgxStore(pool)` implements `Store`; `RunMigrations(dsn)` and `Migrate(dsn)` record versions in `auth_schema_migrations` and accept a schema a newer meltkit has migrated; new auth migrations stay additive

## Patterns

- **No app-specific logic**: meltkit provides infrastructure only. Business logic, storage queries, MCP tool handlers, and service layers stay in each app.
- **Opt-in features**: pgvector registration, setec secrets, frontend serving are all optional. Services use only what they need.
- **Interface-based**: Middleware uses interfaces (`whoisClient`, `userStore`) for testability.
- **Embed and extend**: Apps embed meltkit config structs into their own config, adding app-specific fields.

## Checks

`scripts/setup`, `scripts/test` and `scripts/lint` are the checks; CI, the hooks
in `.claude/settings.json` and sessions call only these. Run `scripts/lint` and
`scripts/test` before committing. A new test carries a doc comment saying which
failure it would catch.

## Git

GitHub `meltforce/meltkit` is canonical and public: no secret, internal address
or production log goes into commits, PRs or issues. Work on a `claude/*` branch
(Codex: `codex/*`), open a PR from the template and enable auto-merge (squash)
when opening it; it merges once `test`, `lint` and `review` are green. No push
to `main`. Stage paths explicitly.

A PR has to be up to date with `main` before it merges. Auto-merge does not
update a branch: after another PR has merged, run
`gh pr update-branch <number>`.

A PR from a fork gets no secrets, so `review` stays red on it. Before its change
is taken over into a branch of this repo, read the diff of `.github/`,
`.claude/` and `scripts/`.

## Releases

The apps import `github.com/meltforce/meltkit` at a tag. A release is a tag
`vX.Y.Z` on a commit of `main`; Renovate raises the requirement in the apps. A
published tag is never moved, because the Go checksum database keeps its first
content. A change that breaks an exported API or the behaviour an app relies on
raises the minor version and is named in the commit message.

Migrations in `pkg/auth/migrations` are additive
(`scripts/check-migrations.sh`), because a rolled-back app runs on the newer
schema.

## Dependencies

- `go-chi/chi/v5` — HTTP router
- `jackc/pgx/v5` — PostgreSQL driver
- `pgvector/pgvector-go` — pgvector type support
- `mark3labs/mcp-go` — MCP server
- `golang-migrate/migrate/v4` — database migrations
- `coreos/go-oidc/v3`, `golang.org/x/oauth2` — OIDC client
- `golang.org/x/crypto/argon2` — password hashing
- `tailscale.com` — tsnet, local client
- `tailscale/setec` — secret management
- `yaml.v3` — config parsing
