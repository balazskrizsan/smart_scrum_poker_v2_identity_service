
## Database

### Run migration

```shell
$env:ConnectionStrings__DefaultConnection='Host=localhost;Port=4050;Database=app_db;Username=admin;Password=admin_pass'; dotnet ef database update -c ApplicationDbContext
```

```shell
$env:ConnectionStrings__DefaultConnection='Host=localhost;Port=4050;Database=app_db;Username=admin;Password=admin_pass'; dotnet ef database update -c PersistedGrantDbContext
```

```shell
$env:ConnectionStrings__DefaultConnection='Host=localhost;Port=4050;Database=app_db;Username=admin;Password=admin_pass'; dotnet ef database update -c ConfigurationDbContext
```

## Atlassian (Jira) external login

External provider registered as `atlassian` (OAuth 2.0 / 3LO) by
`Services/AtlassianAuthenticationExtensions.cs` (`builder.Services.AddAuthentication().AddAtlassian(...)` in `Program.cs`).
On first login the `Pages/ExternalLogin/Callback` auto-provisions a local user with the Atlassian display name,
email and a `nickname` claim; subsequent logins match on `(provider, account_id)`.

### Environment variables

Required (without them the handler is not registered):

```shell
Atlassian__ClientId=<oauth integration client id>
Atlassian__ClientSecret=<oauth integration secret>
```

Endpoints are configurable too (defaults are the canonical Atlassian endpoints):

```shell
Atlassian__CallbackPath=/signin-atlassian
Atlassian__AuthorizationEndpoint=https://auth.atlassian.com/authorize
Atlassian__TokenEndpoint=https://auth.atlassian.com/oauth/token
Atlassian__UserInformationEndpoint=https://api.atlassian.com/me
```

### Atlassian developer console setup

1. `developer.atlassian.com/console/myapps` -> OAuth 2.0 integration
2. Authorization -> OAuth 2.0 (3LO) -> Callback URL must match the IDS host + `/signin-atlassian` exactly —
   note the IDS issuer port is **4040**, not the frontend's 3010:
   `https://localhost.balazskrizsan.com:4040/signin-atlassian`
3. Permissions: User identity API `read:me` only — no `offline_access` is requested since tokens are not
   persisted (`SaveTokens=false`). The handler appends `audience=api.atlassian.com&prompt=none` to the
   authorize redirect so returning users skip the Atlassian consent screen; when Atlassian rejects the
   silent flow the `OnRemoteFailure` handler transparently retries via `/ExternalLogin/Challenge?...&prompt=...`
   with the prompt chosen by the error (`consent_required` -> `consent`, `login_required`/`unauthorized` -> `login`),
   showing interactive Atlassian pages only in that case. The handlers log every step (`[Atlassian]` prefix):
   the full authorize redirect URL, any remote failure message, and retry decisions.

### Testing the flow locally

Open `https://localhost.balazskrizsan.com:4040/Account/Login` -> "Login with Atlassian" button -> consent ->
user is created/logged in. The poker backend provisions its own `ids_user` row on first STOMP connect.

### Jira backlog -> app deep link (bookmarklet draft)

Points at the future frontend `/poker/import` route (frontend part is a later step):

```js
javascript:(()=>{const keys=[...new Set([...document.querySelectorAll('a[href*="/browse/"]')].map(e=>(e.textContent||'').trim()).filter(t=>/^[A-Z]+-\d+$/.test(t)))].join(',');window.open('<FRONTEND_HOST>/poker/import?keys='+encodeURIComponent(keys),'_blank')})()
```