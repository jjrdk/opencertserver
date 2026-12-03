using System.Runtime.CompilerServices;
#pragma warning disable SYSLIB5006 // Native .NET SLH-DSA APIs are experimental.
using OpenCertServer.Est.Server.TrustAnchor;
using OpenCertServer.Data;
using OpenCertServer.Data.PostgreSql;
using OpenCertServer.Data.MsSql;

[assembly: InternalsVisibleTo("opencertserver.certserver.tests")]

namespace OpenCertServer.CertServer;

using System.Security.Cryptography;
using OpenCertServer.Ca.Utils;
using OpenCertServer.Ca.Utils.Ca;
using System.Linq;
using System.Numerics;
using System.Net.Security;
using System.Security.Cryptography.X509Certificates;
using Acme.Abstractions.IssuanceServices;
using Est.Server;
using Est.Server.BasicAuthentication;
using Microsoft.AspNetCore.Authentication.Certificate;
using Microsoft.AspNetCore.Authentication.JwtBearer;
using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.HttpOverrides;
using Microsoft.AspNetCore.Server.Kestrel.Https;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.DependencyInjection.Extensions;
using Acme.Server;
using Acme.Server.Extensions;
using OpenCertServer.Acme.Remote;
using Acme.Server.Services;
using OpenCertServer.Acme.Server.Stores;
using Acme.Abstractions.Storage;
using Acme.Abstractions.Model;
using Acme.Abstractions.Services;
using Ca;
using Ca.Server;
using OpenTelemetry.Metrics;
using OpenTelemetry.Resources;
using OpenTelemetry.Trace;
using Contrib.Intune;
using Scep.Server;

internal static class Program
{
    public static async Task Main(string[] args)
    {
        if (ApplianceConfiguration.RunCommand(args))
        {
            return;
        }

        var builder = WebApplication.CreateBuilder(args);
        builder.Services.ConfigureHttpJsonOptions(options =>
            options.SerializerOptions.TypeInfoResolverChain.Insert(0, ApplianceJsonContext.Default));
        ApplianceConfiguration.AddMountedConfiguration(builder.Configuration, args);
        builder.Configuration.AddEnvironmentVariables().AddCommandLine(args);
        var appliance = ApplianceOptions.Read(builder.Configuration);
        if (appliance.Role == "Ra")
        {
            await RaApplianceHost.Run(builder, appliance).ConfigureAwait(false);
            return;
        }

        var hasEnrollment = appliance.Role != "Ca";
        var services = builder.Services
            .AddCors(options =>
            {
                options.AddPolicy("TrustedClients", pb =>
                {
                    pb
                        .WithOrigins(
                            builder
                                .Configuration.GetSection("Cors:TrustedOrigins")
                                .GetChildren()
                                .Select(origin => origin.Value)
                                .OfType<string>()
                                .ToArray())
                        .AllowCredentials()
                        .AllowAnyHeader()
                        .AllowAnyMethod();
                });
            });
        services = services
            .AddRa(builder.Configuration)
            .AddPublicRa(builder.Configuration);
        // A persistent store wins. The appliance store is created below when a DataDirectory is
        // mounted; the relational store is wired when Ca:Persistence is "relational". The in-memory
        // store is only the fallback for both — registering it unconditionally would shadow a
        // relational store and, next to the appliance store, hand out two IStoreCertificates whose
        // FileShare.None lease collides on the certificate lock file.
        var relationalCa =
            builder.Configuration["Ca:Persistence"]?.ToLowerInvariant() == "relational";
        if (!relationalCa && string.IsNullOrWhiteSpace(appliance.DataDirectory))
        {
            services = services.AddInMemoryCertificateStore();
        }
        if (!string.IsNullOrWhiteSpace(appliance.DataDirectory))
        {
            services.AddSingleton<IStoreCertificates>(_ => new ApplianceCertificateStore(appliance.DataDirectory));
        }

        var port = int.TryParse(builder.Configuration.GetSection("port").Value, out var p)
            ? p
            : 5001; //portIndex >= 0 ? int.Parse(args[portIndex + 1]) : 5001;
        var index = 0;
        List<string> ocspUrls = [];
        List<string> caIssuerUrls = [];
        List<string> crlUrls = [];

        // Seed the authority information access (AIA) and CRL distribution point (CDP) defaults from
        // configuration so that, in a hardened deployment, every issued certificate names the responder
        // URLs of this server (OCSP, AIA caIssuers, CRL distribution point). Command-line values still
        // append, and the localhost development default still applies when neither source supplies OCSP.
        caIssuerUrls.AddRange(ListConfigValues(builder.Configuration.GetSection("CaServer:CaIssuers")));
        crlUrls.AddRange(ListConfigValues(builder.Configuration.GetSection("CaServer:CrlDistributionPoints")));
        var configuredOcsp = ListConfigValues(builder.Configuration.GetSection("CaServer:OCSP"));
        if (configuredOcsp.Count > 0)
        {
            ocspUrls = configuredOcsp;
        }

        while (index >= 0)
        {
            index = Array.IndexOf(args, "--ocsp", index);
            if (index < 0)
            {
                continue;
            }

            ocspUrls.Add(args[index + 1]);
            index++;
        }

        if (ocspUrls.Count == 0)
        {
            // The development default. It used to be the first entry whatever --ocsp said, so every
            // issued certificate pointed relying parties at localhost:6001 before the real responder.
            ocspUrls.Add("http://localhost:6001/ocsp");
        }

        index = 0;
        while (index >= 0)
        {
            index = Array.IndexOf(args, "--ca-issuer", index);
            if (index < 0)
            {
                continue;
            }

            caIssuerUrls.Add(args[index + 1]);
            index++;
        }

        index = 0;
        while (index >= 0)
        {
            index = Array.IndexOf(args, "--crl", index);
            if (index < 0)
            {
                continue;
            }

            if (index + 1 < args.Length)
            {
                crlUrls.Add(args[index + 1]);
            }

            index++;
        }

        var dn = builder.Configuration.GetSection("dn");
        var fipsSection = builder.Configuration.GetSection("Fips");
        var fipsEnabled = fipsSection.GetValue<bool>(nameof(FipsConfig.Enabled));
        var profile = FipsProfile.FipsOriented;
        var fipsProfile = fipsSection[nameof(FipsConfig.Profile)];
        if (fipsProfile is not null)
        {
            if (!Enum.TryParse<FipsProfile>(fipsProfile, ignoreCase: true, out var parsedProfile)
                || !Enum.IsDefined(parsedProfile))
            {
                throw new InvalidOperationException($"Unsupported FIPS profile '{fipsProfile}'.");
            }

            profile = parsedProfile;
        }
        var fips = new FipsConfig { Enabled = fipsEnabled, Profile = profile };

        if (dn.Value is not null)
        {
            if (IsPostQuantumProfileConfigured(args, builder.Configuration, "ml-dsa")
             || IsPostQuantumProfileConfigured(args, builder.Configuration, "slh-dsa"))
            {
                throw new InvalidOperationException(
                    "A configured post-quantum CA profile cannot be combined with the classical self-signed dn option.");
            }

            services = services.AddSelfSignedCertificateAuthority(
                    new X500DistinguishedName(
                        dn.Value.StartsWith("CN=") ? dn.Value : $"CN={dn.Value}"),
                    ocspUrls.ToArray(),
                    crlUrls.ToArray(),
                    caIssuerUrls.ToArray(),
                    TimeSpan.FromDays(90),
                    fips: fips)
                .AddEstServer<ConfiguredCsrTemplateLoader>();
        }
        else
        {
            var profiles = await CreateConfiguredProfiles(args, builder.Configuration).ConfigureAwait(false);
            services = services
                .AddCertificateAuthority(
                    new StaticCaConfiguration(
                        profiles,
                        ocspUrls.ToArray(),
                        crlUrls.ToArray(),
                        caIssuerUrls.ToArray(),
                        strictOcspHttpBinding: appliance.Hardened,
                        fips: fips))
                .AddEstServer<ConfiguredCsrTemplateLoader>();
        }

        services = services.AddEstTrustAnchors(options => ReadEstTrustAnchors(builder.Configuration, options));
        // WP9: SCEP is a per-host surface. The monolith enables it by default (any SCEP
        // configuration - a RA cert, a shared secret, or the Intune validation - turns it on),
        // but a CA-only host sets Scep:Enabled=false to run /ca/*, /est, /acme with no /scep.
        if (IsScepEnabled(args, builder.Configuration))
        {
            services = await AddScep(services, args, builder.Configuration).ConfigureAwait(false);
        }

        var authority = builder.Configuration["Jwt:Authority"] ?? builder.Configuration["authority"]
         ?? throw new InvalidOperationException("Set Jwt:Authority in configuration or use --authority.");
        var audiences = ListConfigValues(builder.Configuration.GetSection("Jwt:Audiences"));
        if (audiences.Count == 0)
        {
            audiences = ListConfigValues(builder.Configuration.GetSection("audience"));
        }

        if (audiences.Count == 0)
        {
            throw new InvalidOperationException("Set Jwt:Audiences in configuration or use --audience.");
        }

        var forwardedHeadersOptions = CreateForwardedHeaderOptions(appliance.Hardened);
        const string caAuthenticationScheme = "CaAuthentication";

        _ = services.AddAuthentication(options =>
            {
                options.DefaultScheme = caAuthenticationScheme;
                options.DefaultChallengeScheme = JwtBearerDefaults.AuthenticationScheme;
            })
            .AddPolicyScheme(caAuthenticationScheme, null, options =>
            {
                options.ForwardDefaultSelector = context =>
                    context.Request.Headers.Authorization.ToString()
                        .StartsWith("Bearer ", StringComparison.OrdinalIgnoreCase)
                        ? JwtBearerDefaults.AuthenticationScheme
                        : CertificateAuthenticationDefaults.AuthenticationScheme;
            })
            .AddJwtBearer()
            .AddCertificate()
            // Certificate-authentication results are route-independent; do not cache them because
            // EST trust anchors must not authorize the same certificate on CA endpoints.
            // User name and password for EST (RFC 7030 §3.2.3): off until Est:BasicAuth:Users or
            // Est:BasicAuth:UsersFile is set. Hashes only - `opencert hash-password` makes them.
            .AddEstBasicAuthentication(options => ReadBasicAuthentication(builder.Configuration, options))
            .Services
            .AddSingleton(new JwtParameters { Authority = authority, Audiences = audiences.ToArray() })
            .AddSingleton<ICsrValidator, DefaultCsrValidator>()
            .ConfigureOptions<ConfigureJwtBearerOptions>()
            .ConfigureOptions<ConfigureCertificateAuthenticationOptions>()
            .AddAuthorization(options => options.AddPolicy(
                ContribIntuneExtensions.SyncPolicyName,
                policy => policy
                    .AddAuthenticationSchemes(
                        JwtBearerDefaults.AuthenticationScheme,
                        CertificateAuthenticationDefaults.AuthenticationScheme)
                    .RequireAuthenticatedUser()
                    .RequireRole(RevocationAuthorizationConstants.CaAdminRole)))
            .AddCertificateAuthorityAuthorization(policy => policy.AddAuthenticationSchemes(
                JwtBearerDefaults.AuthenticationScheme,
                CertificateAuthenticationDefaults.AuthenticationScheme))
            .AddHealthChecks();

        // WP5 config gate: the ACME issuer is selectable. Default (empty or "inproc") preserves
        // today's monolith behavior (the in-process CA issues ACME certificates). "remote" runs a
        // remote ACME server that issues through a backing certificate authority over a trusted
        // HTTPS connection (mTLS/bearer + PoP); it registers the remote issuer plus the CA client.
        var acmeIssuer = builder.Configuration.GetSection("AcmeServer")["Issuer"];
        if (string.Equals(acmeIssuer, "remote", StringComparison.OrdinalIgnoreCase))
        {
            services.AddAcmeRemoteCa(builder.Configuration);
        }
        else
        {
            services.AddScoped<IIssueCertificates, DefaultIssuer>();
        }

        if (hasEnrollment)
        {
            services.AddAcmeServer(builder.Configuration);
            if (!string.IsNullOrWhiteSpace(appliance.DataDirectory))
            {
                builder.Configuration["AcmeFileStore:BasePath"] = Path.Combine(appliance.DataDirectory, "acme");
                services.AddAcmeFileStore(builder.Configuration);
            }
            else
            {
                services.AddAcmeInMemoryStore();
            }
        }

        services.AddHsts(options =>
        {
            options.MaxAge = TimeSpan.FromDays(180);
            options.ExcludedHosts.Clear();
        });
        services.AddHostFiltering(options =>
        {
            options.AllowedHosts = (builder.Configuration["AllowedHosts"] ?? "localhost")
                .Split(';', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries);
            options.AllowEmptyHosts = false;
            options.IncludeFailureMessage = false;
        });

        // --- Hardened-deployment registrations, each config-gated and fail-closed when unset ---

        // The relational engine (postgres or mssql) is chosen by Appliance__Engine so the same image can
        // target either backend; the connection is read from ConnectionStrings:OpenCertServer. Schema
        // migrations are an out-of-band step (dotnet ef / the adapter's MigrateAsync) — never applied at
        // startup.
        var relationalEngine =
            builder.Configuration["Appliance:Engine"]?.Trim()?.ToLowerInvariant();
        switch (builder.Configuration["AcmeServer:Persistence"]?.ToLowerInvariant())
        {
            case null:
            case "memory":
                break;
            case "file":
                services.AddAcmeFileStore(builder.Configuration);
                break;
            case "relational":
                AddRelationalEngine(services, relationalEngine)
                    .AddAcmeRelationalStore(builder.Configuration, "OpenCertServer");
                break;
            default:
                throw new InvalidOperationException("Unsupported AcmeServer:Persistence.");
        }
        switch (builder.Configuration["Ca:Persistence"]?.ToLowerInvariant())
        {
            case null:
            case "memory":
                break;
            case "relational":
                AddRelationalEngine(services, relationalEngine)
                    .AddCaRelationalStore(builder.Configuration, "OpenCertServer");
                break;
            default:
                throw new InvalidOperationException("Unsupported Ca:Persistence.");
        }
        // Configured EAB keys override the selected empty or relational key store.
        if (hasEnrollment)
        {
            RegisterExternalAccountKeys(services, builder.Configuration);

            // Attestation remains fail-closed when no trust roots are configured.
            RegisterAttestationTrustAnchors(services, builder.Configuration);
        }

        // OpenTelemetry metrics and traces: exported over OTLP when enabled, so a deployment's
        // instrumentation (the opencertserver.acme / .est / .scep / .intune / .ca meters and activity sources)
        // is scrapeable.
        RegisterTelemetry(builder.Services, builder.Configuration);

        builder.WebHost.UseKestrel(options =>
            {
                options.AddServerHeader = false;
                options.ConfigureHttpsDefaults(httpsOptions =>
                {
                    // RFC 7030 requires TLS 1.1 or later for EST; prefer TLS 1.2+ in practice.
                    httpsOptions.SslProtocols = appliance.Protocols;
                    httpsOptions.OnAuthenticate = (_, authentication) =>
                        authentication.EnabledSslProtocols = appliance.Protocols;
                    if (OperatingSystem.IsLinux())
                    {
                        var cipherPolicy = new CipherSuitesPolicy(
                        [
                            TlsCipherSuite.TLS_AES_128_GCM_SHA256,
                            TlsCipherSuite.TLS_AES_256_GCM_SHA384,
                            TlsCipherSuite.TLS_CHACHA20_POLY1305_SHA256,
                            TlsCipherSuite.TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256,
                            TlsCipherSuite.TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384,
                            TlsCipherSuite.TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256,
                            TlsCipherSuite.TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256,
                            TlsCipherSuite.TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384,
                            TlsCipherSuite.TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256
                        ]);
                        httpsOptions.OnAuthenticate = (_, authentication) =>
                        {
                            authentication.EnabledSslProtocols = appliance.Protocols;
                            authentication.CipherSuitesPolicy = cipherPolicy;
                        };
                    }

                    // Kestrel presents an X.509 server certificate that is expected to conform to RFC5280.
                    // Leave TLS session resumption enabled (the default) because RFC 7030 recommends session resumption support.
                    // Ask the client for a certificate: EST re-enrollment and self-service revocation
                    // authenticate with one. Kestrel only transports it; the authentication handler
                    // validates it against the CA chain and, for EST routes only, configured client anchors.
                    httpsOptions.ClientCertificateMode = ClientCertificateMode.AllowCertificate;
                    httpsOptions.AllowAnyClientCertificate();
                });
            })
            .UseUrls($"https://*:{port}");
        var certificateForwardingEnabled = ConfigureCertificateForwarding(builder.Services, builder.Configuration);
        var app = builder.Build();
        if (certificateForwardingEnabled)
        {
            app.UseTrustedCertificateForwarding();
        }

        if (!OperatingSystem.IsLinux())
        {
            app.Logger.LogWarning(
                "The TLS cipher allow-list requires Linux/OpenSSL; this host uses the operating system cipher policy");
        }

        if (appliance.Hardened)
        {
            app.Use(next => context =>
            {
                // This profile terminates mTLS itself; never accept an asserted certificate from a header.
                context.Request.Headers.Remove("X-Client-Cert");
                return next(context);
            });
        }

        app.UseHsts()
            .UseHostFiltering()
            .Use(next => context =>
            {
                // Kestrel renames Content-Length to X-Content-Length when normalizing CL+TE.
                if (!context.Request.Headers.ContainsKey("X-Content-Length") &&
                    (!context.Request.Headers.ContainsKey("Content-Length") ||
                        !context.Request.Headers.ContainsKey("Transfer-Encoding")))
                {
                    return next(context);
                }

                app.Logger.LogWarning("Rejected ambiguous request framing on connection {ConnectionId}",
                    context.Connection.Id);
                context.Response.StatusCode = StatusCodes.Status400BadRequest;
                if (context.Request.Protocol.StartsWith("HTTP/1.", StringComparison.Ordinal))
                {
                    context.Response.Headers.Connection = "close";
                }

                return Task.CompletedTask;

            })
            .UseHttpsRedirection()
            .UseCors("TrustedClients")
            .UseForwardedHeaders(forwardedHeadersOptions)
            .UseHealthChecks("/health")
            .UseRouting()
            .Use(next => async context =>
            {
                if (!appliance.Hardened)
                {
                    await next(context);
                    return;
                }

                context.Response.OnCompleted(() =>
                {
                    app.Logger.LogWarning("Appliance audit {TraceId} {StatusCode} {Authenticated}",
                        context.TraceIdentifier,
                        context.Response.StatusCode, context.User.Identity?.IsAuthenticated == true);
                    return Task.CompletedTask;
                });
                await next(context);
            })
            .UseAuthentication()
            .UseAuthorization();
        if (hasEnrollment)
        {
            app.UseAcmeServer().UseEstServer(
                enrollPolicy: EstPolicy(),
                reEnrollPolicy: EstPolicy(),
                serverKeyGenPolicy: EstPolicy());
        }

        app.UseCertificateAuthorityServer();
        // WP9: the SCEP surface (and the Intune revocation sync that rides on it) maps only when
        // the host enables SCEP. The monolith enables it by default, so a fresh monolith maps /scep
        // exactly as before; a CA-only host sets Scep:Enabled=false to run /ca/* with no /scep.
        if (IsScepEnabled(args, builder.Configuration))
        {
            app.MapScepServer();
            // Intune revocation sync maps only when the Intune validation is configured - the
            // CA-side surface a device-management platform calls after enrollment.
            if (builder.Configuration.GetSection(IntuneOptions.SectionName).Exists())
            {
                app.MapIntuneSync();
                app.MapIntuneDeviceReport();
            }
        }
        await app.RunAsync().ConfigureAwait(false);
    }

    /// <summary>
    /// Est:BasicAuth from configuration, read by hand - the project is built for AOT, and binding a
    /// typed object needs code generated at run time.
    /// </summary>
    private static void ReadBasicAuthentication(IConfiguration configuration, EstBasicAuthenticationOptions options)
    {
        var section = configuration.GetSection("Est:BasicAuth");
        options.UsersFile = section["UsersFile"];
        options.Realm = section["Realm"] ?? options.Realm;
        foreach (var user in section.GetSection("Users").GetChildren())
        {
            if (!string.IsNullOrWhiteSpace(user.Value))
            {
                options.Users[user.Key] = user.Value;
            }
        }
    }

    private static void ReadEstTrustAnchors(IConfiguration configuration, EstTrustAnchorOptions options)
    {
        var configuredPaths = new[]
            {
                configuration.GetSection("Est:ExplicitTrustAnchors"),
                configuration.GetSection("Est:TrustedClientCerts")
            }
            .SelectMany(section =>
            {
                var values = section.GetChildren().Select(child => child.Value).OfType<string>().ToArray();
                return values.Length == 0 && section.Value is { } value ? [value] : values;
            })
            .Where(path => !string.IsNullOrWhiteSpace(path))
            .Distinct(StringComparer.Ordinal)
            .ToArray();

        foreach (var path in configuredPaths)
        {
            var certificates = new X509Certificate2Collection();
            certificates.ImportFromPem(File.ReadAllText(path));
            if (certificates.Count == 0)
            {
                throw new InvalidOperationException(
                    $"EST client trust-anchor file '{path}' contains no PEM certificates.");
            }

            try
            {
                for (var index = 0; index < certificates.Count - 1; index++)
                {
                    options.AdditionalChainCertificates.Add(
                        X509CertificateLoader.LoadCertificate(certificates[index].RawData));
                }

                options.TrustAnchors.Add(
                    X509CertificateLoader.LoadCertificate(certificates[^1].RawData));
            }
            finally
            {
                foreach (var certificate in certificates)
                {
                    certificate.Dispose();
                }
            }
        }
    }

    /// <summary>
    /// Who may enroll: a token, a client certificate, or - where users are configured - a user name and
    /// password. The Basic scheme is always registered, so listing it costs nothing when it is off.
    /// </summary>
    private static AuthorizationPolicy EstPolicy()
    {
        return new AuthorizationPolicyBuilder()
            .AddAuthenticationSchemes(
                JwtBearerDefaults.AuthenticationScheme,
                CertificateAuthenticationDefaults.AuthenticationScheme,
                EstBasicAuthenticationDefaults.AuthenticationScheme)
            .RequireAuthenticatedUser()
            .Build();
    }

    /// <summary>
    /// Selects the relational store engine (PostgreSQL or MSSQL) that subsequent relational-store
    /// registrations bind to. The engine is chosen by <c>Appliance:Engine</c> so a single image can target
    /// either backend; PostgreSQL is the default when the key is absent. The connection string is read from
    /// <c>ConnectionStrings:OpenCertServer</c>. Schema migrations are an out-of-band step, not applied here.
    /// </summary>
    private static IServiceCollection AddRelationalEngine(IServiceCollection services, string? engine)
        => engine switch
        {
            null or "postgres" or "postgresql" => services.AddPostgreSqlStore(),
            "mssql" or "sqlserver" => services.AddMsSqlStore(),
            var other => throw new InvalidOperationException(
                $"Unsupported Appliance:Engine '{other}'. Expected 'postgres' or 'mssql'.")
        };

    /// <summary>
    /// External account keys configured under <c>AcmeServer:Eab:Accounts:{keyId}</c> or the legacy
    /// <c>AcmeServer:ExternalAccountKey:{keyId}</c> section. Each key has a base64url <c>MacKey</c>
    /// and optional <c>MacAlgorithm</c> (default HS256).
    /// </summary>
    private static IServiceCollection RegisterExternalAccountKeys(
        IServiceCollection services,
        IConfiguration configuration)
    {
        var sections = new[]
        {
            configuration.GetSection("AcmeServer:ExternalAccountKey"),
            configuration.GetSection("AcmeServer:Eab:Accounts")
        };
        var configuredKeys = sections.SelectMany(section => section.GetChildren()).ToArray();
        var duplicateKeyId = configuredKeys.GroupBy(child => child.Key, StringComparer.Ordinal)
            .FirstOrDefault(group => group.Count() > 1);
        if (duplicateKeyId is not null)
        {
            throw new InvalidOperationException(
                $"External account key identifier '{duplicateKeyId.Key}' is configured more than once.");
        }

        var keys = configuredKeys
            .Select(child => new ExternalAccountKey(
                child.Key,
                child["MacKey"] ?? throw new InvalidOperationException(
                    $"'{child.Path}' is missing its 'MacKey'."),
                child["MacAlgorithm"] ?? "HS256"))
            .ToArray();
        if (keys.Length == 0)
        {
            return services;
        }

        // Keep configured HMAC secrets in memory; persist only whether each key was consumed.
        var consumedKeyPath = Path.Combine(
            configuration["AcmeFileStore:BasePath"] ?? "./",
            "ExternalAccountKeyUsage");
        services.RemoveAll<IStoreExternalAccountKeys>();
        return services.AddSingleton<IStoreExternalAccountKeys>(
            new ConfiguredExternalAccountKeyStore(keys, consumedKeyPath));
    }

    /// <summary>
    /// Attestation trust roots configured as PEM bundles under <c>Attestation:TrustAnchors</c> (paths).
    /// When none are configured the ACME server's empty trust provider is retained, which rejects every
    /// device-attest-01 proof - the fail-closed default for a hardened deployment.
    /// </summary>
    private static IServiceCollection RegisterAttestationTrustAnchors(
        IServiceCollection services,
        IConfiguration configuration)
    {
        var paths = ListConfigValues(configuration.GetSection("Attestation:TrustAnchors"));
        if (paths.Count == 0)
        {
            return services;
        }

        var roots = new X509Certificate2Collection();
        foreach (var path in paths)
        {
            roots.ImportFromPem(File.ReadAllText(path));
        }

        if (roots.Count == 0)
        {
            throw new InvalidOperationException(
                "The configured attestation trust anchors contain no PEM certificates; the device-attest-01 " +
                "challenge cannot authenticate any device.");
        }

        // Registered after AddAcmeServer so the static provider overrides the server's empty default.
        return services.AddSingleton<IAttestationTrustProvider>(new StaticAttestationTrustProvider(roots));
    }

    /// <summary>
    /// OpenTelemetry export over OTLP, enabled only when <c>Telemetry:Enabled</c> is set. The
    /// <c>opencertserver.acme</c>, <c>opencertserver.est</c>, <c>opencertserver.scep</c>,
    /// <c>opencertserver.intune</c> and <c>opencertserver.ca</c> meters and activity sources feed a
    /// single metric and a single trace provider, both exported to the endpoint in
    /// <c>Telemetry:OtlpEndpoint</c> (default http://localhost:4317). When disabled nothing is
    /// registered, so the in-process behaviour and the in-process metrics tests are unchanged.
    /// </summary>
    private static IServiceCollection RegisterTelemetry(IServiceCollection services, IConfiguration configuration)
    {
        var telemetry = configuration.GetSection("Telemetry");
        if (!string.Equals(telemetry["Enabled"], "true", StringComparison.OrdinalIgnoreCase))
        {
            return services;
        }

        var otlpEndpoint = telemetry["OtlpEndpoint"] ?? "http://localhost:4317";
        var endpoint = new Uri(otlpEndpoint, UriKind.Absolute);
        var serviceName = telemetry["ServiceName"] ?? "opencertserver";

        services
            .AddOpenTelemetry()
            .ConfigureResource(builder => builder
                .AddService(serviceName: serviceName)
                .AddTelemetrySdk())
            .WithMetrics(meter =>
            {
                meter
                    .AddMeter("opencertserver.acme")
                    .AddMeter("opencertserver.est")
                    .AddMeter("opencertserver.scep")
                    .AddMeter("opencertserver.intune")
                    .AddMeter("opencertserver.ca")
                    .AddMeter("opencertserver.ca.core")
                    .AddMeter("opencertserver.ca.client")
                    .AddMeter("opencertserver.data")
                    .AddMeter("opencertserver.data.postgresql")
                    .AddMeter("opencertserver.data.mssql")
                    .AddOtlpExporter(options => options.Endpoint = endpoint);
            })
            .WithTracing(tracer =>
            {
                tracer
                    .AddSource("opencertserver.acme")
                    .AddSource("opencertserver.est")
                    .AddSource("opencertserver.scep")
                    .AddSource("opencertserver.intune")
                    .AddSource("opencertserver.ca")
                    .AddSource("opencertserver.ca.core")
                    .AddSource("opencertserver.ca.client")
                    .AddSource("opencertserver.data")
                    .AddSource("opencertserver.data.postgresql")
                    .AddSource("opencertserver.data.mssql")
                    .AddOtlpExporter(options => options.Endpoint = endpoint);
            });

        return services;
    }

    /// <summary>
    /// Reads a configuration section as a list of values: either an array sub-section (<c>0</c>, <c>1</c>,
    /// ...) or a single value whose entries are separated by commas, semicolons or whitespace.
    /// </summary>
    private static List<string> ListConfigValues(IConfigurationSection section)
    {
        var values = section.GetChildren()
            .Select(child => child.Value)
            .OfType<string>()
            .Where(value => !string.IsNullOrWhiteSpace(value))
            .ToList();
        if (values.Count == 0 && section.Value is { } lone)
        {
            values.AddRange(lone.Split([',', ';', ' ', '\t', '\n'],
                StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries));
        }

        return values;
    }

    /// <summary>
    /// Whether the host maps the SCEP surface. The monolith enables it by default, so a fresh
    /// monolith behaves exactly as before: any SCEP configuration (a pinned RA certificate via
    /// <c>--scep-ra</c>, a shared secret via <c>Scep:Challenge</c>, or the Intune validation via
    /// <c>Scep:Intune</c>) turns SCEP on. A CA-only host sets <c>Scep:Enabled=false</c> to run
    /// <c>/ca/*</c> with no <c>/scep</c>; <c>Scep:Enabled=true</c> forces it on regardless.
    /// </summary>
    internal static bool IsScepEnabled(string[] args, IConfiguration configuration)
    {
        var section = configuration.GetSection("Scep");
        var explicitValue = section["Enabled"];
        // The flag is opt-out: "Scep:Enabled=false" is the only way to turn SCEP off on the
        // monolith (a CA-only host). "true" is explicit on; absent, SCEP stays on to preserve T1.
        if (string.Equals(explicitValue, "false", StringComparison.OrdinalIgnoreCase))
        {
            return false;
        }
        if (string.Equals(explicitValue, "true", StringComparison.OrdinalIgnoreCase))
        {
            return true;
        }
        // Default (T1): SCEP is on, exactly as before. A challenge / Intune config / --scep-ra
        // simply reinforce that; their presence is not what turns SCEP on.
        return true;
    }

    /// <summary>
    /// Wires SCEP like EST and ACME. GetCACaps and GetCACert only publish public information;
    /// PKIOperation issues nothing until a challenge is configured (<c>Scep:Challenge</c>,
    /// e.g. the environment variable <c>Scep__Challenge</c> - not a command line argument,
    /// where it would show in the process list).
    /// </summary>
    private static async Task<IServiceCollection> AddScep(
        IServiceCollection services,
        string[] args,
        IConfiguration configuration)
    {
        // The RA decrypts requests and signs responses; SCEP defines the envelope for RSA
        // key transport only, so the RA is RSA even for an ECDSA CA.
        var raCertificate = GetArgumentValue(args, "--scep-ra") is not null
            ? await CreateCert(args, configuration, "Scep", "--scep-ra", "--scep-ra-key").ConfigureAwait(false)
            : CreateTransientRaCertificate();
        if (raCertificate.GetRSAPrivateKey() is null)
        {
            throw new InvalidOperationException("The SCEP RA certificate (--scep-ra) needs an RSA private key.");
        }

        var options = new ScepServerOptions
        {
            RaCertificate = raCertificate,
            DefaultProfile = configuration["Scep:DefaultProfile"]
        };
        // Intune takes precedence over a shared secret: with <c>Scep:Intune</c> configured,
        // every request is validated by Intune's SCEP validation service, and the revocation
        // sync is mapped (see opencertserver.contrib.intune).
        if (configuration.GetSection(IntuneOptions.SectionName).Exists())
        {
            services.AddIntune(configuration).AddScepServer(options);
            if (configuration.GetValue<bool>("Scep:DynamicChallenge:Enabled"))
            {
                var webhook = configuration["Scep:DynamicChallenge:Webhook"];
                var secret = configuration["Scep:DynamicChallenge:Secret"];
                if (!Uri.TryCreate(webhook, UriKind.Absolute, out var address) || secret is null)
                {
                    throw new InvalidOperationException("Scep:DynamicChallenge requires Webhook and Secret.");
                }

                services.AddIntuneDynamicChallenge(new DynamicChallengeOptions { Webhook = address, Secret = secret });
            }

            return services;
        }

        if (configuration.GetValue<bool>("Scep:DynamicChallenge:Enabled"))
        {
            throw new InvalidOperationException("Scep:DynamicChallenge requires Scep:Intune.");
        }
        var challenge = configuration["Scep:Challenge"];
        return string.IsNullOrEmpty(challenge)
            ? services.AddScepServer(options)
            : services.AddScepServer(options, new SharedSecretChallengeValidator(challenge));
    }

    /// <summary>
    /// Without a configured RA, a self-signed one is created at start-up. It changes with
    /// every restart, which SCEP clients tolerate because they fetch GetCACert before each
    /// enrollment; a deployment that pins the RA configures <c>--scep-ra</c>.
    /// </summary>
    private static X509Certificate2 CreateTransientRaCertificate()
    {
        using var key = RSA.Create(2048);
        var request = new CertificateRequest("CN=OpenCertServer SCEP RA", key, HashAlgorithmName.SHA256,
            RSASignaturePadding.Pkcs1);
        request.CertificateExtensions.Add(new X509KeyUsageExtension(
            X509KeyUsageFlags.DigitalSignature | X509KeyUsageFlags.KeyEncipherment, true));
        using var certificate = request.CreateSelfSigned(DateTimeOffset.UtcNow.AddMinutes(-5),
            DateTimeOffset.UtcNow.AddYears(1));
        // Round-trip through PKCS#12 so the key outlives the RSA instance above on every platform.
        return X509CertificateLoader.LoadPkcs12(certificate.Export(X509ContentType.Pkcs12), null);
    }

    internal static bool ConfigureCertificateForwarding(
        IServiceCollection services,
        IConfiguration configuration)
    {
        var section = configuration.GetSection("CertificateForwarding");
        if (!section.GetValue<bool>("Enabled"))
        {
            return false;
        }

        var header = section["CertificateHeader"]
         ?? throw new InvalidOperationException(
                "CertificateForwarding:CertificateHeader is required when forwarding is enabled.");
        services.AddTrustedCertificateForwarding(header, options =>
        {
            foreach (var address in ListConfigValues(section.GetSection("KnownProxies")))
            {
                options.KnownProxies.Add(System.Net.IPAddress.Parse(address));
            }

            foreach (var network in ListConfigValues(section.GetSection("KnownNetworks")))
            {
                options.KnownIPNetworks.Add(System.Net.IPNetwork.Parse(network));
            }
        });
        return true;
    }

    private static ForwardedHeadersOptions CreateForwardedHeaderOptions(bool hardened)
    {
        var forwardedHeadersOptions = new ForwardedHeadersOptions
        {
            ForwardedHeaders = ForwardedHeaders.All,
            ForwardLimit = null,
            AllowedHosts = []
        };
        if (!hardened)
        {
            forwardedHeadersOptions.KnownIPNetworks.Clear();
            forwardedHeadersOptions.KnownProxies.Clear();
        }

        return forwardedHeadersOptions;
    }

    private static bool IsPostQuantumProfileConfigured(string[] args, IConfiguration configuration, string family) =>
        Array.IndexOf(args, $"--{family}") >= 0 || configuration[$"{family}:Pfx"] is not null;

    internal static async Task<CaProfileSet> CreateConfiguredProfiles(string[] args, IConfiguration configuration)
    {
        List<CaProfile> profiles = [];
        try
        {
            if (GetArgumentValue(args, "--rsa") is not null)
            {
                profiles.Add(await CreateProfile(args, configuration, "rsa", "--rsa", "--rsa-key",
                    "--rsa-published", certificate => certificate.GetRSAPrivateKey()).ConfigureAwait(false));
            }

            if (GetArgumentValue(args, "--ec") is not null)
            {
                profiles.Add(await CreateProfile(args, configuration, "ecdsa", "--ec", "--ec-key",
                    "--ec-published", certificate => certificate.GetECDsaPrivateKey()).ConfigureAwait(false));
            }

            foreach (var family in new[] { "ml-dsa", "slh-dsa" })
            {
                if (IsPostQuantumProfileConfigured(args, configuration, family))
                {
                    profiles.Add(await CreateProfile(args, configuration, family, $"--{family}", $"--{family}-key",
                        $"--{family}-published", certificate => GetPostQuantumPrivateKey(certificate, family),
                        pkcs12: true).ConfigureAwait(false));
                }
            }

            if (profiles.Count == 0)
            {
                throw new InvalidOperationException(
                    "No CA profiles configured. Configure --rsa, --ec, --ml-dsa or --slh-dsa.");
            }

            return new CaProfileSet(profiles[0].Name, profiles.ToArray());
        }
        catch
        {
            foreach (var profile in profiles)
            {
                profile.Dispose();
            }

            throw;
        }
    }

    private static IDisposable GetPostQuantumPrivateKey(X509Certificate2 certificate, string family)
    {
        IDisposable? key = family switch
        {
            "ml-dsa" => certificate.GetMLDsaPrivateKey(),
            "slh-dsa" => certificate.GetSlhDsaPrivateKey(),
            _ => throw new ArgumentException($"Unsupported post-quantum profile family '{family}'.", nameof(family))
        };
        return key ?? throw new InvalidOperationException(
            $"The certificate configured for profile '{family}' has an incompatible private key.");
    }

    internal static async Task<CaProfile> CreateProfile(
        string[] args,
        IConfiguration configuration,
        string profileName,
        string certArgument,
        string keyArgument,
        string publishedArgument,
        Func<X509Certificate2, IDisposable?> getPrivateKey,
        bool pkcs12 = false)
    {
        var certificatePath = GetArgumentValue(args, certArgument) ?? configuration[$"{profileName}:Pfx"];
        X509Certificate2Collection persistedCertificates = [];
        try
        {
            if (pkcs12)
            {
                var algorithm = profileName == "ml-dsa" ? "ML-DSA-44" : "SLH-DSA-SHA2-128s";
                if (OperatingSystem.IsMacOS() || !CaKeyOperations.IsPostQuantumSupported(algorithm))
                {
                    throw new PlatformNotSupportedException(
                        $"Profile '{profileName}' requires native post-quantum X.509 support on Windows or Linux with OpenSSL 3.5 or later.");
                }

                persistedCertificates = X509CertificateLoader.LoadPkcs12CollectionFromFile(
                    certificatePath ??
                    throw new InvalidOperationException($"No PFX configured for profile '{profileName}'."),
                    GetArgumentValue(args, $"--{profileName}-password") ?? configuration[$"{profileName}:Password"],
                    X509KeyStorageFlags.EphemeralKeySet | X509KeyStorageFlags.Exportable);
            }

            using var certificate = pkcs12
                ? persistedCertificates.Cast<X509Certificate2>().Single(c => c.HasPrivateKey)
                : await CreateCert(args, configuration, profileName, certArgument, keyArgument)
            .ConfigureAwait(false);
            var privateKey = getPrivateKey(certificate)
             ?? throw new InvalidOperationException(
                    $"The certificate configured for profile '{profileName}' does not expose a compatible private key.");
            using var activeCertificate = X509Certificate2.CreateFromPem(certificate.ExportCertificatePem());
            var publishedCertificatePath =
                GetArgumentValue(args, publishedArgument) ?? configuration[$"{profileName}:PublishedPem"];

            try
            {
                var issuingChain = pkcs12
                    ? new X509Certificate2Collection(
                        X509Certificate2.CreateFromPem(activeCertificate.ExportCertificatePem()))
                    : await LoadCertificateBundle(certificatePath, activeCertificate).ConfigureAwait(false);
                if (pkcs12)
                {
                    foreach (var persistedCertificate in persistedCertificates)
                    {
                        AddUniqueCertificate(issuingChain,
                            X509Certificate2.CreateFromPem(persistedCertificate.ExportCertificatePem()));
                    }
                }

                return new CaProfile
                {
                    Name = profileName,
                    CertificateChain = issuingChain,
                    PublishedCertificateChain = await LoadCertificateBundle(publishedCertificatePath, activeCertificate)
                        .ConfigureAwait(false),
                    CertificateValidity = TimeSpan.FromDays(90),
                    CrlNumber = BigInteger.Zero,
                    PrivateKey = privateKey,
                    CertificatePolicies = ReadList(configuration, $"{profileName}:CertificatePolicies") ?? [],
                    KeyUsage = ReadKeyUsage(configuration[$"{profileName}:KeyUsage"]),
                    ExtendedKeyUsages = ReadList(configuration, $"{profileName}:ExtendedKeyUsages"),
                    TrustAnchors = ReadProfileCaCertificates(configuration, $"{profileName}:TrustAnchors"),
                    AdditionalChainCertificates = ReadProfileCaCertificates(
                        configuration, $"{profileName}:AdditionalChainCertificates")
                };
            }
            catch
            {
                privateKey.Dispose();
                throw;
            }
        }
        finally
        {
            foreach (var persistedCertificate in persistedCertificates)
            {
                persistedCertificate.Dispose();
            }
        }
        // The active certificate's bundle path comes from the CLI cert argument when present, otherwise
        // from the JSON '<profile>:Pem' path. Resolving it like CreateCert does means a purely JSON
        // appliance configuration (no CLI args, as the container uses) no longer dereferences an
        // absent array index.
        var activeCertificatePath = GetArgumentValue(args, certArgument) ?? configuration[$"{profileName}:Pem"];

        return new CaProfile
        {
            Name = profileName,
            CertificateChain = await LoadCertificateBundle(
                activeCertificatePath, activeCertificate).ConfigureAwait(false),
            PublishedCertificateChain = await LoadCertificateBundle(publishedCertificatePath, activeCertificate)
                .ConfigureAwait(false),
            CertificateValidity = TimeSpan.FromDays(90),
            CrlNumber = BigInteger.Zero,
            PrivateKey = privateKey,
            AllowPublicEnrollment =
                bool.TryParse(configuration[$"{profileName}:AllowPublicEnrollment"], out var allowPublicEnrollment)
                && allowPublicEnrollment,
            CertificatePolicies = ReadList(configuration, $"{profileName}:CertificatePolicies") ?? [],
            KeyUsage = ReadKeyUsage(configuration[$"{profileName}:KeyUsage"]),
            ExtendedKeyUsages = ReadList(configuration, $"{profileName}:ExtendedKeyUsages"),
            TrustAnchors = ReadProfileCaCertificates(configuration, $"{profileName}:TrustAnchors"),
            AdditionalChainCertificates = ReadProfileCaCertificates(
                configuration, $"{profileName}:AdditionalChainCertificates")
        };
    }

    private static X509Certificate2Collection ReadProfileCaCertificates(IConfiguration configuration, string key)
    {
        var section = configuration.GetSection(key);
        var paths = section.GetChildren().Select(child => child.Value).OfType<string>().ToArray();
        if (paths.Length == 0 && section.Value is { } path)
        {
            paths = [path];
        }

        X509Certificate2Collection certificates = [];
        foreach (var certificatePath in paths)
        {
            X509Certificate2Collection imported = [];
            imported.ImportFromPem(File.ReadAllText(certificatePath));
            if (imported.Count == 0)
            {
                throw new InvalidOperationException(
                    $"CA profile setting '{key}' file '{certificatePath}' contains no PEM certificates.");
            }

            foreach (var certificate in imported)
            {
                certificate.ValidateCertificateAuthority();
                AddUniqueCertificate(certificates, certificate);
            }
        }

        return certificates;
    }

    /// <summary>
    /// Reads a list from configuration, either as an array section (<c>rsa:CertificatePolicies:0</c>,
    /// <c>rsa__CertificatePolicies__0</c> in the environment) or as one value with the entries
    /// separated by commas, semicolons or whitespace. Null when the key is absent, so a profile
    /// property that distinguishes "not set" from "empty" keeps that distinction.
    /// </summary>
    private static IReadOnlyList<string>? ReadList(IConfiguration configuration, string key)
    {
        var section = configuration.GetSection(key);
        var children = section.GetChildren().Select(c => c.Value).OfType<string>().ToArray();
        if (children.Length > 0)
        {
            return children;
        }

        return section.Value is { } value
            ? value.Split([',', ';', ' ', '\t', '\n'],
                StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries)
            : null;
    }

    /// <summary>
    /// Reads key usage flags by name, several separated by commas (<c>DigitalSignature, KeyEncipherment</c>).
    /// </summary>
    private static X509KeyUsageFlags? ReadKeyUsage(string? value)
    {
        return string.IsNullOrWhiteSpace(value)
            ? null
            : Enum.Parse<X509KeyUsageFlags>(value, ignoreCase: true);
    }

    private static string? GetArgumentValue(string[] args, string argumentName)
    {
        var index = Array.IndexOf(args, argumentName);
        return index >= 0 && index + 1 < args.Length
            ? args[index + 1]
            : null;
    }

    private static async Task<X509Certificate2Collection> LoadCertificateBundle(
        string? certificateBundlePath,
        X509Certificate2 activeCertificate)
    {
        if (string.IsNullOrWhiteSpace(certificateBundlePath))
        {
            return [];
        }

        var pem = await File.ReadAllTextAsync(certificateBundlePath).ConfigureAwait(false);
        X509Certificate2Collection importedCertificates = [];
        importedCertificates.ImportFromPem(pem);
        if (importedCertificates.Count == 0)
        {
            throw new InvalidOperationException(
                $"The CA certificate bundle '{certificateBundlePath}' did not contain any PEM certificates.");
        }

        X509Certificate2Collection publishedCertificates = [];
        AddUniqueCertificate(publishedCertificates,
            X509Certificate2.CreateFromPem(activeCertificate.ExportCertificatePem()));
        foreach (var certificate in importedCertificates)
        {
            AddUniqueCertificate(publishedCertificates, certificate);
        }

        return publishedCertificates;
    }

    private static void AddUniqueCertificate(
        X509Certificate2Collection collection,
        X509Certificate2 certificate)
    {
        if (collection.Any(existing =>
            string.Equals(existing.Thumbprint, certificate.Thumbprint, StringComparison.OrdinalIgnoreCase)))
        {
            certificate.Dispose();
            return;
        }

        collection.Add(certificate);
    }

    private static async Task<X509Certificate2> CreateCert(
        string[] args,
        IConfiguration configuration,
        string profileName,
        string cert,
        string certKey)
    {
        var path = GetArgumentValue(args, cert) ?? configuration[$"{profileName}:Pem"]
         ?? throw new InvalidOperationException($"Set {profileName}:Pem or {cert} to a CA certificate file.");
        var key = GetArgumentValue(args, certKey) ?? configuration[$"{profileName}:KeyPem"];
        using var file = File.OpenText(path);
        using var keyFile = key == null ? TextReader.Null : File.OpenText(key);
        var pem = await file.ReadToEndAsync().ConfigureAwait(false);
        var keyPem = await keyFile.ReadToEndAsync().ConfigureAwait(false);
        var x509 = key == null
            ? X509Certificate2.CreateFromPem(pem)
            : X509Certificate2.CreateFromPem(pem, keyPem);
        return x509;
    }
}
