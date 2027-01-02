# IdentityServer

OpenID Connect server for Active Directory, Samba AD, and FreeIPA using Windows/Kerberos integrated authentication, built on ASP.NET Core and OpenIddict. *(Not affiliated with Duende IdentityServer.)*

![MIT license](https://raw.githubusercontent.com/auroris/AurorisNet.Build/main/badges/license-mit.svg)
![.NET 10](https://raw.githubusercontent.com/auroris/AurorisNet.Build/main/badges/dotnet-10.svg)
![.NET 11](https://raw.githubusercontent.com/auroris/AurorisNet.Build/main/badges/dotnet-11.svg)
![Windows and IIS](https://raw.githubusercontent.com/auroris/AurorisNet.Build/main/badges/windows-iis.svg)
![Linux](https://raw.githubusercontent.com/auroris/AurorisNet.Build/main/badges/linux.svg)
![Directories: Active Directory, Samba AD, FreeIPA](https://raw.githubusercontent.com/auroris/AurorisNet.Build/main/badges/directories.svg)
![Hosting: Kestrel, IIS, Apache, Nginx](https://raw.githubusercontent.com/auroris/AurorisNet.Build/main/badges/hosting.svg)

```mermaid
sequenceDiagram
    autonumber
    participant App as Your application
    participant Browser
    participant IdS as IdentityServer
    participant Dir as Directory<br>(AD / Samba AD / FreeIPA)
    Browser->>App: Open protected page
    App-->>Browser: Redirect to IdentityServer
    Browser->>IdS: GET /connect/authorize
    IdS-->>Browser: 401 Negotiate
    Browser->>IdS: Kerberos ticket
    IdS->>Dir: LDAP read: profile & direct groups
    Dir-->>IdS: Attributes
    IdS-->>Browser: Redirect to callback with code
    Browser->>App: Callback with code
    Note over App,IdS: Back channel: POST /connect/token -> ID & access tokens
    App->>IdS: #8203;
    IdS-->>App: #8203;
```

Serves OIDC discovery, JWKS, authorization, and token endpoints (authorization code flow with PKCE; implicit and hybrid flows only when turned on; no refresh tokens). Emits durable `sub` claims (Windows SID or FreeIPA `ipaUniqueID`), profile/email claims, and `role` claims for direct groups matching configured regexes.

## Packages and install

**Standalone server:** Download the Windows or Linux archive from [Releases](https://github.com/auroris/AurorisNet.IdentityServer/releases), or publish from source (`dotnet publish IdentityServer.csproj -c Release -o artifacts/publish`). Run locally on Windows with:

```powershell
dotnet run --project IdentityServer.csproj --no-launch-profile -- --urls http://localhost:5000
```

**NuGet packages:**

| Package | What it adds |
|---|---|
| `AurorisNet.IdentityServer` | Embeddable OIDC server and directory providers for ASP.NET Core 10 and 11 (Windows & Linux). |
| `AurorisNet.IdentityServer.Directory` | Active Directory people and group lookup for address books and pickers (Windows only). |
| `AurorisNet.ActiveDirectory` | `System.DirectoryServices` wrappers for AD users, groups, computers, and printers (Windows only). |

## Key settings (`IdentityServer` section)

| Setting | Default | Effect |
|---|---|---|
| `ServerUri` | `*` | Public issuer URL (set explicitly in production). |
| `Hosts` | none | Allowed callback/CORS origins, matched on scheme, host and port (empty rejects every callback of a client without `RedirectUris`). |
| `Clients` | none | Allowed `ClientId` entries with an optional `ClientSecret` and optional exact `RedirectUris` (empty allows any client ID). |
| `RequirePkce` | `true` | A request for a code must carry a PKCE challenge. |
| `AllowImplicitFlow` / `AllowHybridFlow` | `false` | Turn on the implicit or hybrid flow for clients without a secret; a client entry has the same two switches for itself. |
| `Groups` | none | Regexes matching direct group CNs emitted as `role` claims. |
| `PersistKeys` / `DataPath` | `false` / `keys` | Persist signing/encryption keys (`KeyProtectionPassword` required on Linux; DPAPI on Windows). |
| `Authentication:Mode` | `Auto` | `Negotiate`, `Kerberos`, or `ProxyKerberos`. |
| `Directory` | `Auto` | Directory provider (`Windows` on domain-joined Windows, else LDAP for AD/Samba AD/FreeIPA). |

Replace the demonstration values (`optional`, `localhost`) in `appsettings.json` before deploying.

## Documentation

| Guide | Covers |
|---|---|
| [How it works](docs/how-it-works.md) & [Configuration](docs/configuration.md) | Sign-in flow, every setting, scopes, claims |
| [Directory providers](docs/kerberos-and-ldap.md) | Active Directory, Samba AD, and FreeIPA LDAP setup |
| [Windows and IIS](docs/windows-iis.md) | IIS / Kestrel deployment, SPNs, browser trust |
| [Linux](docs/linux-deployment.md) & [Apache and Nginx](docs/apache-and-nginx.md) | Keytabs, systemd, reverse-proxy auth, `deploy/` templates |
| [Embedding the core](docs/embedding.md) | Using the NuGet packages in your own app |
| [Verification](docs/verification.md) & [Troubleshooting](docs/troubleshooting.md) | Deployment checks, log walkthrough, common errors |
| [Developing](docs/developing.md) & [Release assets](docs/releasing.md) | Building, tests, packing, and release automation |

## License

[MIT](LICENSE)
