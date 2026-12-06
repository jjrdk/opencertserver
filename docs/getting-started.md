# Getting started with OpenCertServer

This guide takes you from a fresh checkout to a running certificate authority and an enrolled
certificate in five steps. Every code sample below is drawn from the OpenCertServer source and its
client libraries, so you can copy and adapt it directly.

> **What this page is.** A practical "how" — the commands and the code to run the server and use the
> clients. For *what* each protocol does and the standards OpenCertServer conforms to, read
> [Implemented standards](standards.md). For the full endpoint list, read the
> [Documentation index](documentation.md).

---

## 1. Build the projects

```sh
# macOS / Linux
./build.sh

# Windows
./build.ps1
```

This produces the `opencert` CLI, the `certserver` HTTP server, and the NuGet packages under
`artifacts/`.

### Run the tests

The tests target .NET 10 and .NET 11 and require both runtimes as well as an SDK.
SDK roll-forward in `global.json` does not install missing runtimes or allow tests
to run on a newer runtime automatically. Check `dotnet --list-runtimes` if test executables cannot start.
Docker must also be running for the relational and IQ scenarios.

On Windows, Docker must use **Linux containers**: the PostgreSQL, SQL Server and
IQ client images cannot run on a Windows Docker daemon. Locally, select Linux
containers in Docker Desktop before running the tests.

The [CI workflow](../.github/workflows/github.yml) uses `windows-2025` with
Ubuntu 24.04 in WSL2 to host Linux Docker. Build and test commands still run
**natively on Windows**, not inside WSL. The setup script exposes the Docker API
only on loopback (`DOCKER_HOST=tcp://127.0.0.1:2375`) and sets
`TESTCONTAINERS_HOST_OVERRIDE` to the WSL VM's IPv4 address for published ports.
CI checks the daemon's OS and an HTTP container's published port before running
the unfiltered suite. Both .NET 10 and .NET 11 SDKs/runtimes are installed for the
multi-targeted tests. The WSL setup is intended only for ephemeral hosted runners;
it replaces their `.wslconfig` and requires WSL2/nested virtualization.

```sh
dotnet test
```

In Rider, use **Settings > Build, Execution, Deployment > Toolset and Build** to
select an installed .NET CLI executable. After a Homebrew upgrade, a cached
versioned `Cellar` path may no longer exist. For a `dotnet@10` installation, the
stable path is `/opt/homebrew/opt/dotnet@10/libexec/dotnet` on Apple Silicon.

---

## 2. Run the cert server

### PostgreSQL persistence

Memory remains the default. To retain ACME accounts/orders and the CA inventory across
restarts, deploy PostgreSQL and supply its connection through your deployment secret
provider as `ConnectionStrings__OpenCertServer` (the standard `ConnectionStrings:OpenCertServer`
entry). Do not put credentials in checked-in JSON or shell
history. Then select:

```sh
export AcmeServer__Persistence=relational
export Ca__Persistence=relational
```

For a regular **untrimmed JIT** deployment:

```sh
dotnet publish src/opencertserver.certserver -c Release -p:PublishAot=false -p:PublishTrimmed=false
```

Use untrimmed JIT for relational storage. Native AOT qualification does not carry over
to the provider-separated implementation: compiled models and query interceptors need
provider-specific generation and runtime integration. The shared data project deliberately
does not select a database engine at build time.

Apply migrations **once, before starting/upgrading the server**, with a regular .NET SDK
process (not the Native AOT server):

```sh
dotnet ef database update --project src/opencertserver.data.postgresql
```

The design-time context reads `ConnectionStrings__OpenCertServer` from the environment.
For another connection name, pass it after `--`, for example
`dotnet ef database update --project src/opencertserver.data.postgresql -- MyDatabase`
with `ConnectionStrings__MyDatabase` supplied by your secret provider.
Missing or blank connections fail explicitly. Use an EF CLI matching the centrally pinned EF Core
version. Back up the database before upgrades; generate/review a migration SQL script for
controlled deployments:

```sh
dotnet ef migrations script --idempotent --project src/opencertserver.data.postgresql
```

Embedded JIT hosts can instead run
`await CaStoreMigration.MigrateAsync(connection, cancellationToken)` in a deployment tool.
Do not grant routine server credentials schema-modification permissions.

After migrations, start `certserver` with the same CA profiles and authentication arguments
as below. The host registers the PostgreSQL dependency before selecting the shared stores.
Embedded hosts reference `opencertserver.data.postgresql` and register it **after** default
store registrations and **before** building the container:

```csharp
using OpenCertServer.Data;
using OpenCertServer.Data.PostgreSql;

services.AddPostgreSqlStore()
    .AddAcmeRelationalStore(configuration, "OpenCertServer")
    .AddCaRelationalStore(configuration, "OpenCertServer");
```

Each registration only installs relational stores and reads the named entry using
`configuration.GetConnectionString(name)`. Embedded hosts select their own connection name
and which stores to register; the standalone host retains its existing persistence-mode
settings and uses the name `OpenCertServer`. The old per-section relational connection
keys and `OCS_RELATIONAL_CONN` fallback are no longer read.
`AddAcmeRelationalStore(connection)` and `AddCaRelationalStore(connection)` remain available
when the connection is supplied directly. The shared `opencertserver.data`
project has no database-engine dependency; another adapter can implement
`IRelationalStoreProvider` and supply its own EF configuration, migrations and atomic
operations. See [the data module](../src/opencertserver.data/README.md). Do not confuse
these server stores with ASP.NET ACME client certificate/challenge persistence strategies.

Use persistent CA signing-key files/your existing key provider across replicas and restarts:
the database contains public certificates, not CA private keys. Protect database connections,
backups and EAB MAC keys using TLS, access controls and storage encryption. Configure EAB with
`AcmeServer__Eab__Accounts__<keyId>__MacKey` and optionally `__MacAlgorithm`; keep these values
in a secret provider rather than source-controlled configuration. EAB keys are single-use.
Tenant isolation
is not implemented: use separate databases/deployments for separate trust domains. This task
does not add cleanup/retention jobs, a distributed validation-worker lease, or cluster-wide
CRL-number allocation. Retain certificate/revocation records according to your CA policy;
plan nonce/account/order retention separately. Do not interpret shared persistence alone as
qualification of unrestricted multi-writer CA operation.

For an embedded SQL Server host, reference `opencertserver.data.mssql`, import
`OpenCertServer.Data.MsSql` and replace `AddPostgreSqlStore()` with `AddMsSqlStore()`.
Supply a SQL Server connection through the same standard named connection-string entry.
Use `--project src/opencertserver.data.mssql` for its separate EF migration commands.
The standalone host remains wired to PostgreSQL. See [the MSSQL adapter](../src/opencertserver.data.mssql/README.md).

Run the PostgreSQL and MSSQL contract scenarios (Docker required):

```sh
dotnet test --project tests/opencertserver.data.tests
dotnet test --project tests/opencertserver.certserver.tests --filter-class '*Relational*'
```

Scenario outlines select PostgreSQL and MSSQL through their `Examples` tables.
SQL Server containers require an x86-64 Docker runtime (or working AMD64 emulation).
Further providers and Redis are left for later sessions.
See the [configuration reference](documentation.md#optional-postgresql-persistence).

The `certserver` application accepts JSON configuration files, environment variables, and command-line
arguments. For production, use the [hardened appliance](docker.md): mount a versioned configuration
file read-only at `/config/appsettings.json`, keys separately, and persistent storage at
`/var/lib/opencertserver`. No certificate command-line arguments are needed.

### Mode 1 — Self-signed CA (fastest way to try it)

Pass a Distinguished Name and the server generates its own RSA and ECDSA root CA certificates at
startup:

```sh
dotnet opencertserver.certserver.dll \
   --dn "CN=My Internal CA" \
   --authority https://identity.example.com \
   --audience opencertserver \
   --port 5001 \
   --ocsp http://localhost:5001/ca/ocsp \
   --ca-issuer http://localhost:5001/ca/certificate
```

| Argument | Description |
|---|---|
| `--dn <name>` | Distinguished Name for the self-signed CA root. A `CN=` prefix is added automatically if omitted. |
| `--port <n>` | HTTPS port to listen on (default: `5001`). |
| `--ocsp <url>` | Repeatable. OCSP responder URL embedded in issued certificates' AIA extension. |
| `--ca-issuer <url>` | Repeatable. CA Issuer URL embedded in the AIA extension of issued certificates. |
| `--authority <url>` | JWT token authority for bearer-token authentication (Required). |

### Mode 2 — Existing CA certificates

Supply PEM-encoded certificate and private key files when you already have a root CA:

```sh
dotnet opencertserver.certserver.dll \
   --rsa    /path/to/rsa-ca.pem \
   --rsa-key /path/to/rsa-ca-key.pem \
   --ec     /path/to/ec-ca.pem \
   --ec-key  /path/to/ec-ca-key.pem \
   --authority https://identity.example.com \
   --audience opencertserver \
   --port 5001 \
   --ocsp   http://pki.example.com/ocsp \
   --ca-issuer http://pki.example.com/ca/certificate
```

| Argument | Description |
|---|---|
| `--rsa <path>` | Path to the RSA CA certificate PEM file. |
| `--rsa-key <path>` | Path to the RSA CA private key PEM file (optional if the key is embedded in the cert file). |
| `--ec <path>` | Path to the ECDSA CA certificate PEM file. |
| `--ec-key <path>` | Path to the ECDSA CA private key PEM file (optional if the key is embedded in the cert file). |
| `--ml-dsa <path>` | ML-DSA CA PKCS#12 bundle (private issuing key plus public certificate chain). |
| `--slh-dsa <path>` | SLH-DSA CA PKCS#12 bundle (private issuing key plus public certificate chain). |

Supply `--dn` or at least one configured profile; the server throws on startup otherwise.
Post-quantum profiles may instead use `ml-dsa:Pfx` / `slh-dsa:Pfx` configuration.
Read PKCS#12 passwords from `ml-dsa:Password` / `slh-dsa:Password` through a protected
configuration provider, or override with `--ml-dsa-password` / `--slh-dsa-password`.
Do not combine post-quantum profiles with `--dn`.
The development listener accepts TLS 1.2/1.3. Appliance images enforce **TLS 1.3 only** for all
roles and reject ephemeral `--dn` CAs; provision persistent CA certificates and keys instead.

### Post-quantum CA keys

Use .NET 10 with native PQ X.509 support (tested on Linux/OpenSSL 3.5+; macOS is
unsupported). An embedded host can create a profile and persist its key as follows:

```csharp
using var profile = CertificateAuthority.CreateSelfSignedPostQuantum(
    "ml-dsa", new X500DistinguishedName("CN=ML-DSA Root"),
    TimeSpan.FromDays(365), "ML-DSA-65");
File.WriteAllBytes("ml-dsa.pfx",
    profile.CertificateChain[0].Export(X509ContentType.Pkcs12, password));
```

`password` must come from a protected secret source. Persist the PFX securely, then configure
`ml-dsa:Pfx=ml-dsa.pfx` and `ml-dsa:Password` to reload it in `certserver`.
For an embedded CA, pass the profile into `new CaProfileSet("ml-dsa", profile)` and
`new CaConfiguration(profiles, [], [], [])`, then `AddCertificateAuthority(configuration)`.
The configuration owns the profile; do not dispose it until the host has stopped.
Import `OpenCertServer.Ca`, `OpenCertServer.Ca.Utils.Ca` and
`System.Security.Cryptography.X509Certificates`.

Profiles hold native `RSA`, `ECDsa`, `MLDsa`, or `SlhDsa` keys directly, without
a wrapper. `PrivateKey` and `OcspSigningKey` use their common `IDisposable` lifetime
contract because the native PQ types do not derive from `AsymmetricAlgorithm`.
Use pattern matching to access the algorithm-specific APIs. For example, an ML-DSA
profile's key is available as `(MLDsa)profile.PrivateKey` (import
`System.Security.Cryptography`). The profile owns and disposes that key.

The same API accepts ML-DSA-44/65/87 and every
SLH-DSA-{SHA2,SHAKE}-{128,192,256}{s,f} parameter set. Both PEM CSR and direct request APIs
support PQ-to-RSA/ECDSA, RSA/ECDSA-to-PQ and PQ-to-PQ issuance without changing the
subject public key. Configure `Fips__Enabled=true` to apply the FIPS-oriented algorithm
policy; this is not a FIPS 140 validated-module claim. See
[profile configuration and limitations](documentation.md#profile-configuration-certserver).

For a containerized deployment, start with the [headless appliance operator guide](appliance.md).
The equivalent Docker smoke test is:

```sh
curl --cacert tls-root.pem https://pki.example.com:5001/.well-known/est/cacerts
```

### Appliance roles and upgrades

Build `Dockerfile.unified` for CA + EST + ACME, `Dockerfile.ca` for the existing CA endpoints
and health check only, or `Dockerfile.ra` for the authenticated operator RA API backed by the
outbound `RaPeerClient` library. The RA image exposes `/ra/enroll`, `/ra/renew`, `/ra/revoke`,
and liveness `/health`; it does not expose EST, ACME, or CA endpoints and never loads an issuing
CA private key. `Dockerfile.appliance` is an alias for the unified role. Start with the sample
configuration for the selected role under [`deploy/appliance/`](../deploy/appliance/), then
follow the [headless appliance operator guide](appliance.md) for role-specific trust, endpoint,
backup, upgrade, and rollback details.

For a relational backend instead of the in-container file store, build the matching engine variant
— `Dockerfile.<role>.postgres` or `Dockerfile.<role>.mssql` — which bakes `Appliance:Engine` and the
`relational` persistence choices and reads its connection string from
`ConnectionStrings:OpenCertServer` at runtime. The postgres variant is chiseled; the mssql variant
builds on the full `runtime-deps` base because the SQL Server EF Core provider requires ICU.
Schema migrations are an out-of-band step. See the
[operator guide's relational-storage section](appliance.md#relational-storage).

On the host (without a container), the same file is accepted:

```sh
ASPNETCORE_ENVIRONMENT=Hardened \
  dotnet run --project src/opencertserver.certserver -- --config /absolute/path/appsettings.json
```

Set `Appliance:DataDirectory` to an existing writable host location outside a container.
Stop the server and back up configuration, CA keys, certificate inventory/revocations, and
ACME account/order files before upgrading. Use the **new** image to migrate a copy:

```sh
docker run --rm --user "$(id -u):$(id -g)" \
  --mount type=bind,src="$PWD/config",dst=/config \
  opencertserver-unified:local configload /config/v1.json /config/v2.json
docker run --rm --user "$(id -u):$(id -g)" \
  --mount type=bind,src="$PWD/config",dst=/config \
  opencertserver-unified:local configdump /config/v2.json /config/export.json
```

`configload` migrates version 1 (`authority`, comma-separated `audience`) to version 2
(`Jwt:Authority`, `Jwt:Audiences`). `configdump` exports a current-version file; both preserve
all other JSON settings, refuse existing destinations, and create owner-only files on Unix.
These exports contain any secrets already in the source: store them securely. They do not export
environment-variable secrets or certificate private keys. Startup rejects old/newer schemas unless
`Migration:AutoApply=true` opts into supported older-version upgrades **in memory**, never rewriting
a read-only mount. An unsupported future version is always rejected. See the operator guide for
rollback and image digest pinning.

---

## 3. ACME server configuration

ACME behaviour is driven by the `AcmeServer` section of `appsettings.json`:

```json
{
  "AcmeServer": {
    "WebsiteUrl": "https://pki.example.com",
    "UrlRetrievalTimeout": "00:01:40",
    "DohServers": [
      "https://cloudflare-dns.com/dns-query",
      "https://dns.google/dns-query",
      "https://dns.quad9.net/dns-query"
    ],
    "DnsQueryTimeout": "00:00:10",
    "TOS": {
      "RequireAgreement": false,
      "Url": "https://pki.example.com/tos",
      "LastUpdate": "2024-01-01T00:00:00Z"
    },
    "HostedWorkers": {
      "EnableValidationService": true,
      "EnableIssuanceService": false,
      "ValidationCheckInterval": 1,
      "IssuanceCheckInterval": 1
    }
  },
  "Cors": {
    "TrustedOrigins": [ "https://app.example.com" ]
  }
}
```

The server registers a background `HostedValidationService` that processes pending `http-01` /
`dns-01` challenge validations asynchronously, and (optionally) an issuance worker.

`DohServers` is the list of DNS-over-HTTPS resolvers used as independent **Network Perspectives**
for CA/Browser Forum TLS Baseline Requirements §3.2.2.9. Every entry is queried separately for
`dns-01` TXT records, `http-01` address records, and CAA records; a challenge is rejected with a
`dns` error when any perspective fails or when the answers differ. Entries may be absolute DoH URLs
or `DnsEndpoint` names such as `Cloudflare`. Configure at least three perspectives in different RIR
service regions for a production CA. When `DohServers` is empty, the legacy single
`AcmeServer:DnsEndpoint` value (default `Cloudflare`) is used, which preserves single-perspective
deployments but does **not** satisfy the multi-perspective requirement.

---

## 4. Use the `opencert` CLI

The `opencert` tool covers key generation, CSR creation, local signing, and EST enrollment. It is
built as an executable named `opencert` (project `opencertserver.cli`), with sub-commands
`generate-keys`, `create-csr`, `create-csr-from-keys`, `sign-csr`, `est-enroll`, `est-reenroll`,
`hash-password` (for `Est:BasicAuth:Users`, password from standard input),
`est-server-certificates`, and `print-cert`.

```sh
# Inspect a certificate (PEM or DER)
opencert print-cert --cert test.crt

# Generate a key pair (RSA 3072 by default, or ECDSA nistP256/nistP384/nistP521)
opencert generate-keys --algorithm rsa --out keys/my-key

# Create a CSR from an existing key pair (non-interactive).
# Subject / usage options match the CLI: --C --ST --L --O --OU --CN --E --san
# plus --key-usage --eku --basic-ca --rsa-padding.
opencert create-csr-from-keys \
    --private-key ca.key --public-key ca.crt --out server.csr.pem \
    --C US --ST CA --L "San Francisco" \
    --O "Example Corp" --OU "Security" --CN server.example.com \
    --E admin@example.com --san "server.example.com,alt.example.com" \
    --key-usage "digitalSignature,keyEncipherment" \
    --eku "serverAuth,clientAuth"

# Sign a CSR with a local CA key/cert pair (offline workflow, default one-year validity)
opencert sign-csr --csr request.csr.pem --ca-cert ca.crt --ca-key ca.key --out issued.pem

# Enroll a certificate via EST (JWT bearer auth).
# est-enroll takes the same subject / SAN options as create-csr-from-keys,
# plus --client-cert / --auth / --user / --est-ca / --ta-mode for EST-side configuration
# (--user name:password sends HTTP Basic, RFC 7030 section 3.2.3).
opencert est-enroll \
    --url https://pki.example.com \
    --private-key private.pem \
    --C US --O "Example Corp" --CN client.example.com \
    --san client.example.com \
    --auth "Bearer <token>" \
    --out enrolled.pem

# Re-enroll an existing certificate pair via EST (mTLS or JWT auth)
opencert est-reenroll \
    --url         https://pki.example.com \
    --private-key private.pem \
    --cert        current-cert.pem \
    --out         renewed.pem

# Fetch the EST CA trust anchors (RFC 7030 /cacerts)
opencert est-server-certificates --url https://pki.example.com
```

For mTLS enrollment pass a client certificate file with `--client-cert`; for JWT bearer
authentication pass the Bearer string with `--auth`. The two EST trust-anchor behaviours are
selected with `--ta-mode { ImplicitOnly | ExplicitThenImplicit | RejectBootstrapTrust |
AcceptBootstrapTrust }` (see `EstClientOptions.cs`). The exact flag surface is exercised by the
BDD scenarios in `tests/opencertserver.cli.tests`
(`GenerateKeys`, `CreateCsrFromKeys`, `CreateCsrNonInteractive`, `OpenCertServerCli`).

---

## 5. Use the client libraries from code

### EST client

`opencertserver.est.client` (`OpenCertServer.Est.Client`) enrolls and re-enrolls certificates over
EST. The constructor requires an HTTPS host and returns a `(string? error, X509Certificate2Collection? certs)`
tuple.

```csharp
using OpenCertServer.Est.Client;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
var estHost = new Uri("https://pki.example.com");

// Trust anchors for the EST CA. Implicit trust uses the OS store; explicit trust pins specific roots
// (RFC 7030 §3.1). Bootstrap helpers (AcceptBootstrapTrust / RejectBootstrapTrust) let you decide at
// runtime whether to trust CA material fetched from the server.
var options = new EstClientOptions
{
    TrustAnchorMode  = EstTrustAnchorMode.ImplicitOnly, // or ExplicitThenImplicit
    RevocationMode   = X509RevocationMode.NoCheck,
    RevocationFlag   = X509RevocationFlag.ExcludeRoot,
};

using var key = RSA.Create(); // or ECDSA.Create(); the generic <TAlgorithm> is RSA or ECDsa

using var estClient = new EstClient(estHost, options, profileName: "rsa");

// 1. Bootstrap trust from the server's /cacerts, then decide.
var cacerts = await estClient.ServerCertificates();

// 2. Enroll a brand-new certificate.
// Enroll returns a (error, collection) tuple; the collection is the leaf
// followed by the issuer chain in certificate order, or null on failure.
var (error, certs) = await estClient.Enroll(
     distinguishedName: new X500DistinguishedName("CN=client.example.com"),
     key:              key,
     usageFlags:       X509KeyUsageFlags.DigitalSignature);

if (error is null && certs is not null)
{
     var leaf = certs[0];   // leaf is first; the rest is the issuer chain

     // 3. Re-enroll (renew) the leaf, preserving its subject and key usage.
     var (renewedError, renewed) = await estClient.ReEnroll(key, leaf);
}
```

The CLI wraps exactly these calls; `est-enroll` constructs `estClient.Enroll(...)` and writes the
returned chain to `--out`, while `est-reenroll` calls `estClient.ReEnroll(...)`.

### ACME client (ASP.NET Core, auto-renewal)

`opencertserver.acme.aspNetClient` provisions and renews a site's own certificate against an ACME
server (Let's Encrypt by default), serves the certificate to Kestrel by SNI, and serves `http-01`
challenge tokens. Register it and call `UseAcmeClient()`:

```csharp
using OpenCertServer.Acme.AspNetClient;
using OpenCertServer.Acme.AspNetClient.Certes;

var options = new LetsEncryptOptions
{
   Email = "you@example.com",
   UseStaging = false,                 // true => Let's Encrypt staging server
   AccountPassword = "change-me",
   TimeUntilExpiryBeforeRenewal = TimeSpan.FromDays(30),
   CertificateSigningRequest = new CsrInfo
      {
       CountryName = "US",
       Organization = "Example Corp",
       State = "CA",
       Locality = "San Francisco"
      }
};

var builder = WebApplication.CreateBuilder(args);
builder.Services.AddHttpClient();   // the ACME client factory needs an HttpClient

builder.Services.AddAcmeClient(options)
      .AddAcmeFileCertificatePersistence("acme-certificates")   // password resolved from AccountPassword
      .AddAcmeFileChallengePersistence("acme-challenges");

var app = builder.Build();
app.UseAcmeClient();                // mints/renews the cert and installs the http-01 challenge middleware
app.Run();
```

The lower-level flow is `PlaceOrder` → `FinalizeOrder`, which is what the renewal service calls and
what the conformance tests drive:

```csharp
// IAcmeClient
var placed = await client.PlaceOrder(ChallengeType.Http01, ["localhost"]);
var (cert, keyPem, collection) = await client.FinalizeOrder(placed, "change-me");
// cert        : the issued leaf
// keyPem      : the PEM private key that signed the CSR
// collection : leaf followed by the issuer chain (persist this, not just the leaf)
```

By default the renewal engine answers `http-01` in-process (the
`AcmeChallengeApprovalMiddleware` serves `/.well-known/acme-challenge/{token}`). To answer `dns-01`
instead, set `ChallengeType` on the options and register a provider that publishes the
`_acme-challenge` TXT records into your DNS zone:

```csharp
using OpenCertServer.Acme.AspNetClient.Certes;

var options = new LetsEncryptOptions
{
    // ...
    ChallengeType = ChallengeType.Dns01   // publish _acme-challenge TXT records via a provider
};

builder.Services.AddAcmeClient(options, myDnsProviderFactory)   // Cloudflare / Route53 / Azure DNS / your own
        .AddAcmeFileCertificatePersistence("acme-certificates");  // password resolved from AccountPassword
```

The provider implements `IDnsChallengeProvider` (`PlaceChallengesAsync` writes the TXT records
before the ACME server validates and `RemoveChallengesAsync` clears them afterwards). When no
provider is registered the no-op `NullDnsChallengeProvider` is used, so the `http-01` path is
unaffected unless `ChallengeType.Dns01` is selected.

Persistence strategies are pluggable: `AddAcmeFileCertificatePersistence` /
`AddAcmeFileChallengePersistence` for disk, `AddAcmeInMemoryCertificatesPersistence` /
`AddAcmeMemoryChallengePersistence` for testing, or `AddAcmeCertificatePersistence(...)` /
`AddAcmeChallengePersistence(...)` with your own delegates. `AddAcmeCertificateStorePersistence`
stores the leaf **with** its private key in the OS X.509 store.

> **Security note (file persistence):** `AddAcmeFileCertificatePersistence` encrypts all private-key
> material on disk using AES-256-CBC via PBKDF2-SHA256 (600 000 iterations). It derives the
> encryption key from `AcmeOptions.AccountPassword`, which must be a non-empty secret. If you
> supply an empty password the service will refuse to start. To supply the password explicitly
> (without relying on `AccountPassword`) use the overload:
> ```csharp
> .AddAcmeFileCertificatePersistence(password: myVaultSecret, "acme-certificates")
> ```
> If you upgrade from an older build that stored keys in cleartext, delete the persisted certificate
> directory and let the renewal service re-issue on next startup.

### ACME client per YARP route

`opencertserver.acme.yarp` provisions one ACME certificate per YARP `RouteConfig` on a single HTTPS
listener, with SNI selecting the right leaf and each route renewed independently. Its full sample
(live in the source) is in
[`src/opencertserver.acme.yarp/README.md`](../src/opencertserver.acme.yarp/README.md); the shape is:

```csharp
builder.Services.AddAcmeClient(options)
      .AddAcmeFileCertificatePersistence("acme-certificates")   // password resolved from AccountPassword
      .AddAcmeFileChallengePersistence("acme-challenges");

builder.Services.AddAcmeProxy()
      .WithAcmeRouteFilter()
      .LoadFromMemory(routes, clusters);       // each `acme`-tagged RouteConfig = one order

app.UseAcmeClient();
app.MapReverseProxy();                          // YARP 2.x registers the proxy as an endpoint
app.Run();
```

---

## 6. Embedding the server in your own app

The EST, ACME, and CA server pieces are independent extensions. The minimum to run a self-signed CA
with EST + ACME + the CA endpoints mirrors `opencertserver.certserver/Program.cs`:

```csharp
// 1. Store (in-memory for dev; swap for a persistent implementation in production)
services.AddInMemoryCertificateStore();

// 2a. Self-signed CA — generates RSA + ECDSA roots at startup
services.AddSelfSignedCertificateAuthority(
    new X500DistinguishedName("CN=My Internal CA"),
    ocspUrls:      ["https://pki.example.com/ca/ocsp"],
    crlUrls:       [],
    caIssuersUrls: ["https://pki.example.com/ca/certificate"],
    certificateValidity: TimeSpan.FromDays(90));

// 2b. — OR — bring your own CA certificates
// services.AddCertificateAuthority(new CaConfiguration(
//     new CaProfileSet("default", rsaProfile, ecdsaProfile),
//     ocspUrls, crlUrls, caIssuersUrls));

// 3. EST server (supply a CSR template loader implementation for RFC 9908 /csrattrs)
services.AddEstServer<MyCsrTemplateLoader>();

// 4. ACME server + store
services.AddAcmeServer(configuration)
        .AddAcmeInMemoryStore();           // or .AddAcmeFileStore(configuration)

// 5. Authentication — both certificate (mTLS) and JWT bearer are supported
services.AddAuthentication()
        .AddJwtBearer()
        .AddCertificate();

// 6. Authorization — registers the default "ca_revoke" policy for DELETE /ca/revoke.
//    Pass a configure action to tighten the policy further (e.g. require a specific scheme).
//    Users with the "ca_admin" role claim may revoke any certificate; all others are limited to
//    self-service revocation (revoking the certificate they hold).
services.AddCertificateAuthorityAuthorization();
//    — or — with an additional restriction:
// services.AddCertificateAuthorityAuthorization(p => p.RequireAuthenticatedUser()
//     .AddAuthenticationSchemes(CertificateAuthenticationDefaults.AuthenticationScheme));
```

For profile-specific EST client trust, configure `CaProfile.TrustAnchors` and
`CaProfile.AdditionalChainCertificates`; the latter supplies intermediates, not trust roots.
Use `AddEstTrustAnchors(...)` only for certificates common to every EST profile.
The `certserver` certificate-authentication configuration resolves the selected profile on
each request. Do not add a route-independent certificate-authentication cache to that setup:
an authentication result for one profile must not be reused for another.
See [EST client-certificate trust anchors](documentation.md#est-client-certificate-trust-anchors)
for PEM and environment configuration and the distinction from `/cacerts` publication.

```csharp
app.UseHttpsRedirection()
    .UseForwardedHeaders()
    .UseRouting()
    .UseAuthentication()      // must run before any UseEndpoints-based Use…Server()
    .UseAuthorization()
    .UseAcmeServer()          // maps ACME endpoints
    .UseEstServer()           // maps EST endpoints
    .UseCertificateAuthorityServer(); // maps /ca/* (CSR, OCSP, CRL, revocation, inventory)
```

> **Pipeline ordering (important).** In a `WebApplication` all `Use…Server()` calls share a single
> endpoint data source, and each one ends in `UseEndpoints`. The *first* `UseEndpoints` in the
> pipeline therefore executes **every** mapped endpoint, including EST and `/ca/*` endpoints that
> carry authorization metadata. If `UseAuthentication()`/`UseAuthorization()` have not run by then,
> requests fail with `InvalidOperationException: Endpoint … contains authorization metadata, but a
> middleware was not found that supports authorization` (HTTP 500). Always place
> `UseRouting()`, `UseAuthentication()` and `UseAuthorization()`
> **before** the first `Use…Server()` call, and never put endpoint-executing middleware
> ahead of them. When composing your own pipeline, you can alternatively call
> `MapEstServer()` / `MapCertificateAuthorityServer()` inside a single `app.UseEndpoints(...)` placed
> after `UseAuthorization()`.
>
> ACME endpoints are explicitly `AllowAnonymous()`: ACME clients authenticate with RFC 8555 JWS
> signatures, not ASP.NET credentials, so they remain reachable even if you configure a
> `FallbackPolicy` requiring authenticated users.

**Client certificate transport.** Direct connections use mTLS, not certificate headers.
Configure Kestrel to request client certificates (`ClientCertificateMode.AllowCertificate`);
the certificate authentication handler validates the certificate after the TLS handshake
proves possession of its private key. `UseEstServer()` does not enable certificate forwarding.
`EstClient.ReEnroll(key, certificate)` uses the certificate's private key for mTLS; when
the certificate is public-only, `key` must match it. To renew with a new key, supply the
old certificate with its old private key attached and pass the new key as `key`.

For a TLS-terminating proxy, explicitly register
`services.AddTrustedCertificateForwarding("X-Client-Cert", options =>
options.KnownProxies.Add(IPAddress.Parse("192.0.2.10")))` and call
`app.UseTrustedCertificateForwarding()` **before** `UseForwardedHeaders()` and authentication.
Only use this when the proxy verifies mTLS and strips and replaces the header on every request.
Never add an unconditional `UseCertificateForwarding()`: certificates are public data,
and a header alone does not prove private-key possession.
See [trusted proxy configuration](documentation.md#trusted-client-certificate-forwarding) for the
standalone host's opt-in settings.

**Endpoint summary**

| Protocol | Path | Method | Auth |
|---|---|---|---|
| EST | `/.well-known/est/cacerts` | GET | No (allow-anon, cached 30d) |
| EST | `/.well-known/est/csrattrs` | GET | No (authorization optional — default anon) |
| EST | `/.well-known/est/simpleenroll` | POST | Yes (JWT or mTLS) |
| EST | `/.well-known/est/simplereenroll` | POST | Yes (JWT or mTLS) |
| EST | `/.well-known/est/serverkeygen` | POST | Yes (JWT or mTLS) |
| EST | `/.well-known/est/{profile}/*` | — | As the matching base endpoint above |
| ACME | `/directory` | GET | No |
| ACME | `/new-nonce` | HEAD/GET | No |
| ACME | `/new-account` | POST | JWS |
| ACME | `/new-order` | POST | JWS |
| ACME | `/order/{id}/finalize` | POST | JWS |
| ACME | `/order/{id}/certificate` | POST | JWS |
| CA | `/ca/csr`, `/ca/{profile}/csr` | POST | Yes |
| CA | `/ca/profiles` | GET | Yes (lists supported profile names; RA/ACME discovery + refresh) |
| CA | `/ca/revoke` | DELETE | Yes (mTLS + signature; self-service or `ca_admin` role) |
| CA | `/ca/crl`, `/ca/{profile}/crl` | GET | No |
| CA | `/ca/ocsp`, `/ca/ocsp/{requestEncoded}` | POST/GET | No |

See the [Documentation index](documentation.md) for request/response detail and
[Implemented standards](standards.md) for the behaviour each endpoint guarantees.

### Adding a validator to the pipeline

The CA issuance path runs a **phased validator pipeline** before (and, for `Post`, after) signing
(see [Implemented standards → Validators framework](standards.md#validators-framework-phased-pipeline)).
Add your own check by implementing `IValidateCertificateRequests` and registering it at a phase:

```csharp
public sealed class RequireCnValidator : IValidateCertificateRequests
{
    public Task<ValidationResult> Validate(ValidatorContext ctx, CancellationToken ct = default)
    {
        var hasCommonName = ctx.Request.SubjectName.EnumerateRelativeDistinguishedNames()
            .Any(rdn => rdn.GetSingleElementType().Value == "2.5.4.3"
                && !string.IsNullOrWhiteSpace(rdn.GetSingleElementValue()));
        return Task.FromResult(hasCommonName
            ? ValidationResult.Passed
            : ValidationResult.Reject("Common name is required"));
    }
}

// in your Add*Server wiring, before AddValidatorPipeline():
services.AddSingleton<RequireCnValidator>();
services.AddValidator<RequireCnValidator>(ValidatorPhase.Data, order: 10);
services.AddValidatorPipeline();   // assembles IValidatorPipeline from all registrations
```

Registering is additive: the five existing request validators run in the `Issuance` phase in aggregate
mode. The interface's default pipeline overload maps their existing error-string result to
`ValidationResult`, so adding a validator does not change their behaviour. A
`ValidationResult.Reject` stops the pipeline (short-circuit); `ValidationResult.Error` records the
rejection and continues; `ValidationResult.NeedsApproval` tags the request for human approval.
Until an approval workflow is installed, the CA refuses issuance when approval is required.
`Post` validators receive the signed certificate before it is stored or replaces a prior certificate;
their rejection or approval requirement also prevents successful issuance.

Existing validators that implement the `Task<string?> Validate(CertificateRequest, ...)` overload
can still be registered with `services.AddSingleton<IValidateCertificateRequests, MyValidator>()`.
`AddValidatorPipeline()` includes these registrations automatically in `Issuance`, including
`RaScopeValidator` and the opt-in `PublicRaValidation`. Both contracts receive the same profile,
caller, re-enrollment certificate, and cancellation token. Do not register the same validator through
both helpers unless you intend it to run twice.

`AddCertificateAuthority` / `AddSelfSignedCertificateAuthority` and the TPM CA wiring already
assemble the pipeline. For a manually constructed CA, pass an `IValidatorPipeline` to its constructor,
or pass request validators to the existing constructor to adapt them into the same framework.
See [ValidatorPipeline.feature](../tests/opencertserver.ca.tests/Features/ValidatorPipeline.feature)
and [CertificateRequestPipeline.feature](../tests/opencertserver.ca.tests/Features/CertificateRequestPipeline.feature).

---

## 7. Device attestation (`device-attest-01`)

OpenCertServer adds a `device-attest-01` ACME challenge type (see
[`ChallengeTypes`](../src/CertesSlim/Acme/Resource/ChallengeTypes.cs)) so a certificate can be
issued to a hardware-backed device rather than a domain.

**Default behaviour (fail-closed).** `AddAcmeServer(...)` registers an empty
`StaticAttestationTrustProvider`. With an empty trust provider, `DefaultAuthorizationFactory` does
**not** create `device-attest-01` challenges for any order — the challenge type is not advertised
to clients. If a client submits attestation evidence regardless, `DeviceAttestChallengeValidator`
rejects it immediately. System trust is never used as a fallback.

To enable device attestation, replace the singleton with one that contains your manufacturer root CAs:

```csharp
// Supply your manufacturer trust roots (e.g. Apple Attestation CA, Intel ME, AMD PSP):
services.AddSingleton<OpenCertServer.Acme.Abstractions.Services.IAttestationTrustProvider>(
    _ => new OpenCertServer.Acme.Server.Services.StaticAttestationTrustProvider(
        new X509Certificate2Collection { /* manufacturer root CAs */ }));
```

Once a non-empty trust provider is registered, `device-attest-01` challenges are advertised on orders
and validated with three checks (mirrored by
`tests/opencertserver.certserver.tests/Features/device-attest-validation.feature`): **chain
verification** (the submitted AIK certificate must chain to an injected trusted root — a self-signed
AIK is rejected; AIK revocation is checked online), **proof verification** (a TPM proof with the
correct magic value/attestation type matching the challenge nonce — garbage or wrong-magic fails), and
**anti-replay** (a consumed nonce is rejected on second use with `replay_nonce`).

For the hardware attestation providers themselves (AMD SEV-SNP, Intel SGX, Apple Secure Element),
see [Implemented standards → Device attestation](standards.md#device-attestation-device-attest-01).

---

## 8. MCP server (expose the CA to an AI agent)

`opencertserver.mcp` runs a stdio Model Context Protocol server that exposes ten CA tools
(`get_server_metadata`, `list_certificates`, `search_certificates`, `get_certificate`,
`get_ca_certificates`, `sign_certificate`, `revoke_certificate`, `get_revocation_status`,
`check_ocsp_status`, `get_crl`). Build and run it as the entry point of
`opencertserver.mcp/Program.cs`; it reads JSON-RPC from stdin and writes to stdout, and takes its
CA configuration from the `MCP_`-prefixed environment variables (`CA_DN`, …). See
[`src/opencertserver.mcp/README.md`](../src/opencertserver.mcp/README.md) and the coverage in
`tests/opencertserver.mcp.tests`.

From an MCP client, the tools behave like this — for example, list certificates and check one's
status:

```csharp
// Using the official ModelContextProtocol .NET client (stdio transport)
using ModelContextProtocol.Server; // client side: the client SDK / your MCP host

// List every certificate the CA has issued
var listed = await client.CallToolAsync("list_certificates",
     JsonSerializer.SerializeToNode(new { /* no required parameters */ }));

// Check the revocation status of a single subject
var status = await client.CallToolAsync("check_ocsp_status",
     JsonSerializer.SerializeToNode(new { serialNumber = "0A1B2C3D" }));
// ReadOnly tools (list_/get_/check_/search_) are marked Idempotent; sign_certificate and
// revoke_certificate are the two Destructive tools and are the only ones a well-formed client
// should confirm before calling.
```

Each tool has a unique name, a non-empty description, and a JSON Schema input schema, and an
unknown tool name returns a failed result with error code
`McpErrorCode.ToolNotFound` (the JSON-RPC "method not found" code, `-32601`) — all asserted by
`McpServerTools.feature` and the per-tool features in `tests/opencertserver.mcp.tests`.

---

## 9. Operational tooling

* **Telemetry.** EST, ACME, SCEP, Intune, OCSP, CRL, and CA operations emit OpenTelemetry
  counters/successes/failures/durations under the `opencertserver.*` namespace. See
  [OpenTelemetry metrics & traces](../OpenTelemetryMetricsTraces.md).
* **TPM-backed CA keys.** `opencertserver.tpm` / `opencertserver.tss.net` can provision the CA
  private key *inside* a TPM so it never leaves the hardware. See [Implemented standards → TPM](standards.md#tpm-backed-ca-keys).
* **Lambda / serverless.** `opencertserver.lambda2` is the AWS Lambda entry point.

---

## Registration authorities

The central CA accepts a peer RA only when the RA is explicitly bound to profiles and DNS scopes.
For example, configure the CA with:

```text
Ca__AcceptRa=true
Ca__RaBindings__0__RaId=ra-tenant-a
Ca__RaBindings__0__Scopes__0=tenant-a.example.com
Ca__RaBindings__0__Profiles__0=default
Ca__RaBindings__0__CertificateSha256Thumbprints__0=<64-hex SHA-256 fingerprint of the RA client certificate>
```

The fingerprint is required for mTLS RA identity; a matching certificate CN alone is not sufficient.
JWT-based RAs do not need this fingerprint.

The RA process initiates every connection; no inbound listener or CA-to-RA route is needed. Its
configuration uses `Ra:PeerUrl` (HTTPS only), `Ra:Scope`, optional `Ra:Profile`, and optionally
`Ra:BearerToken`. Keep tokens in a secret provider, not source-controlled settings. For mTLS, load
the RA's CA-issued client certificate from a secure store and configure the outbound handler:

```csharp
using System.Security.Cryptography.X509Certificates;
using OpenCertServer.Ra;

var builder = WebApplication.CreateBuilder(args);
var raCertificate = X509CertificateLoader.LoadPkcs12FromFile(
    certificatePathFromSecretStore,
    certificatePasswordFromSecretStore);
builder.Services.AddRaPeerClient(builder.Configuration, handler =>
{
    handler.ClientCertificateOptions = ClientCertificateOption.Manual;
    handler.ClientCertificates.Add(raCertificate);
});
```

The CA maps an mTLS certificate's CN to a configured `RaId`; a JWT peer instead supplies the `ra`
claim. The CA must trust the mTLS certificate under its client-certificate policy. In either case,
the request's delegated DNS suffix and selected profile are checked against the CA binding.
`RaPeerClient.EnrollAsync(csrPem)` and `RenewAsync(replacementCsrPem)` submit PKCS#10 requests;
`RevokeAsync(raIdentityCertificate, serialNumberHex, reason)` sends a signed revocation request.
Renewal is a new CSR submission, so the central CA's configured protocol and profile policy are
reapplied.

This client library is distinct from the `Dockerfile.ra` appliance role. The RA appliance hosts
the JWT-protected operator API and uses `RaPeerClient` to make outbound requests to the CA; its
routes, credentials, and deployment configuration are documented in the
[headless appliance operator guide](appliance.md#endpoints).

### Public self-service RA

Public enrollment is disabled in the base configuration. To enable it, explicitly enable ACME for
the selected profile as well as listing that profile in `PublicRa:Profiles`:

```text
PublicRa__Enabled=true
PublicRa__RateLimit=60
PublicRa__RequireEab=true
PublicRa__Profiles__0=default
default__AllowPublicEnrollment=true
```

ACME still requires account-based JWS requests and successful domain challenges; it is not an
anonymous `/ca/csr` endpoint. Provision EAB keys through the existing ACME EAB configuration and
store key material in a secret provider. Rate-limit rejections return HTTP 429. Human approval is
not yet supported: setting `PublicRa:RequireApproval=true` intentionally fails startup until the T04
approval workflow is implemented. See [Implemented standards → Registration authorities](standards.md#registration-authorities-scoped-peer-and-public-self-service)
and the full [configuration reference](documentation.md#registration-authority-configuration).

## 10. SCEP and Intune

SCEP (RFC 8894) is the enrollment protocol of device management: Windows, macOS, iOS and Android
ship a client, and Intune deploys certificates through it. `certserver` serves it under `/scep`.

### A shared challenge (to try it)

```sh
export Scep__Challenge='a-long-random-secret'   # never on the command line
dotnet opencertserver.certserver.dll --dn "CN=My Internal CA" --port 5001 \
   --scep-ra /path/to/scep-ra.pem --scep-ra-key /path/to/scep-ra-key.pem

curl -k "https://localhost:5001/scep?operation=GetCACaps"
# POSTPKIOperation SHA-256 AES SCEPStandard Renewal
```

The RA certificate must carry an **RSA** key, even for an ECDSA CA; without `--scep-ra` a temporary
RA is created at every start. Any SCEP client can now enroll with the challenge, for example with
the UPN of a user in the subjectAltName. `/scep` serves the default profile, `/scep/{profile}` a named
one.

### Intune-managed Windows devices

1. **App registration in Entra.** Application permissions: Intune `scep_challenge_provider`; for
   the revocation sync also Microsoft Graph `User.Read.All`, `Device.Read.All` and
   `DeviceManagementManagedDevices.Read.All`. Grant admin consent. Give the app a certificate
   credential (preferred - only the public half goes to Entra) or a secret.
2. **Configure `certserver`** - instead of `Scep__Challenge`:

   ```sh
   export Scep__Intune__TenantId='contoso.onmicrosoft.com'
   export Scep__Intune__ClientId='00000000-0000-0000-0000-000000000000'
   export Scep__Intune__ClientCertificateFile=/run/secrets/intune-app.pem
   export Scep__Intune__ClientCertificateKeyFile=/run/secrets/intune-app-key.pem
   export Scep__Intune__SyncProfiles=rsa    # the profile(s) Intune issues through
   ```

   Every `PKCSReq` is now checked with Intune; if Intune refuses, cannot be reached or throttles,
   nothing is issued.
   To require an additional policy decision, configure `Scep__DynamicChallenge__Enabled=true`,
   `Scep__DynamicChallenge__Webhook` with the HTTPS webhook URL, and
   `Scep__DynamicChallenge__Secret` with its bearer credential. See the
   [webhook contract](documentation.md#dynamic-scep-authorization); Intune continues to
   generate and validate the device challenge.
3. **Trusted certificate profiles in Intune** for the CA chain - the root into the computer's root
   store, an issuing CA into the intermediate store. `GetCACert` publishes the root as well, and
   Windows compares it with the root of its Intune profile before it sends a request.
4. **SCEP certificate profile in Intune.** SCEP server URL `https://pki.example.com/scep` (or
   `…/scep/{profile}`) **without a trailing slash** - Windows appends `/pkiclient.exe`. Subject name
   format e.g. `CN={{UserPrincipalName}}` with the UPN as subjectAltName; key usage, extended key
   usage and validity as the profile of the CA expects them; the trusted certificate profile from
   step 3 as root. Intune adds the device as an `IntuneDeviceId://` URI.
5. **A reverse proxy or WAF in front** has to pass `application/x-pki-message` in both directions
   on `/scep`; rule sets that restrict request content types block `PKIOperation` otherwise.
6. **Revocation sync.** Call `POST /scep/intune/sync?dryRun=true` with a client that holds the
   `ca_admin` role, read the report, then schedule the run without `dryRun` - once a day is a
   reasonable start. It judges only certificates issued through `Scep:Intune:SyncProfiles`,
   revokes those of disabled or deleted users and of retired devices, and never revokes when
   Graph is unreachable.
   The same role can call `GET /scep/intune/devices` for certificate-backed device reporting.

**Renewal on Windows.** Windows renews by enrolling again with a fresh Intune challenge, not with a
`RenewalReq`. The previous certificate stays valid at the CA until it expires; see
[Implemented standards → SCEP](standards.md#scep--rfc-8894) for what that means and what an
operator can do about it.

---

## 11. Registration authorities

The central CA accepts a peer RA only when the RA is explicitly bound to profiles and DNS scopes.
For example, configure the CA with:

```text
Ca__AcceptRa=true
Ca__RaBindings__0__RaId=ra-tenant-a
Ca__RaBindings__0__Scopes__0=tenant-a.example.com
Ca__RaBindings__0__Profiles__0=default
Ca__RaBindings__0__CertificateSha256Thumbprints__0=<64-hex SHA-256 fingerprint of the RA client certificate>
```

The fingerprint is required for mTLS RA identity; a matching certificate CN alone is not sufficient.
JWT-based RAs do not need this fingerprint.

The RA process initiates every connection; no inbound listener or CA-to-RA route is needed. Its
configuration uses `Ra:PeerUrl` (HTTPS only), `Ra:Scope`, optional `Ra:Profile`, optional
`Ra:Profiles` (a comma-separated delegated profile set; empty means *all* profiles the CA supports),
and optionally `Ra:BearerToken`. Keep tokens in a secret provider, not source-controlled settings. For
mTLS, load the RA's CA-issued client certificate from a secure store and configure the outbound handler:

```csharp
using System.Security.Cryptography.X509Certificates;
using OpenCertServer.Ra;

var builder = WebApplication.CreateBuilder(args);
var raCertificate = X509CertificateLoader.LoadPkcs12FromFile(
    certificatePathFromSecretStore,
    certificatePasswordFromSecretStore);
builder.Services.AddRaPeerClient(builder.Configuration, handler =>
{
    handler.ClientCertificateOptions = ClientCertificateOption.Manual;
    handler.ClientCertificates.Add(raCertificate);
});
```

The CA maps an mTLS certificate's CN to a configured `RaId`; a JWT peer instead supplies the `ra`
claim. The CA must trust the mTLS certificate under its client-certificate policy. In either case,
the request's delegated DNS suffix and selected profile are checked against the CA binding.
`RaPeerClient.EnrollAsync(csrPem, profile)` (the `profile` selects a CA profile and defaults to
`Ra:Profile`) and `RenewAsync(replacementCsrPem)` submit PKCS#10 requests;
`RevokeAsync(raIdentityCertificate, serialNumberHex, reason)` sends a signed revocation request;
`GetSupportedProfiles()` asks the CA for its current profile set so the RA can offer, and refresh,
the full set of profiles the CA supports.
Renewal is a new CSR submission, so the central CA's configured protocol and profile policy are
reapplied.

### Public self-service RA

Public enrollment is disabled in the base configuration. To enable it, explicitly enable ACME for
the selected profile as well as listing that profile in `PublicRa:Profiles`:

```text
PublicRa__Enabled=true
PublicRa__RateLimit=60
PublicRa__RequireEab=true
PublicRa__Profiles__0=default
default__AllowPublicEnrollment=true
```

ACME still requires account-based JWS requests and successful domain challenges; it is not an
anonymous `/ca/csr` endpoint. Provision EAB keys through the existing ACME EAB configuration and
store key material in a secret provider. Rate-limit rejections return HTTP 429. Human approval is
not yet supported: setting `PublicRa:RequireApproval=true` intentionally fails startup until the T04
approval workflow is implemented. See [Implemented standards → Registration authorities](standards.md#registration-authorities-scoped-peer-and-public-self-service)
and the full [configuration reference](documentation.md#registration-authority-configuration).

## Separating RA / CA / ACME

By default `opencertserver.certserver` runs everything in one process: the CA core,
EST, ACME (with an in-process issuer), RA acceptance, and the public RA. The roles
can be split across hosts that talk to each other over **trusted HTTPS connections**;
the CA stays authoritative for scope and identity.

- **CA that validates its own clients and acts as an ACME server** — the default
  monolith (in-process `DefaultIssuer`).
- **Separate ACME server → backing CA** — run the `opencertserver.acme` host, or set
  `AcmeServer:Issuer=remote` in `certserver`. It issues through a `CaClient` to
  `Ca:RemoteUrl` over HTTPS (bearer/mTLS). The ACME process never loads a CA key.
- **RA → backing CA** — run the `opencertserver.ra.server` host. It forwards CSR to a
  backing CA (`Ca:RemoteUrl`) and, when configured, RA peers (`Ra:PeerUrl`).

See [Architecture: separating RA/CA/ACME](architecture-separation.md) for the full
topology map, project boundaries, trusted-connection details, and the `Ca`/`Ra`/
`AcmeServer` configuration keys.

## Next steps

* [Separating RA/CA/ACME](architecture-separation.md) — deploy the roles as one process or split them over trusted HTTPS connections.
* [Implemented standards](standards.md) — every RFC, what OpenCertServer does, and the tests that prove it.
* [Documentation index](documentation.md) — the endpoint reference.
* [Certification Practice Statement](opencertserver_cps.md) and
   [Certificate Policy](opencertserver_cp.md) — the trust model and operational rules.
