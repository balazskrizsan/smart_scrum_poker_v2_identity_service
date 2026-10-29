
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