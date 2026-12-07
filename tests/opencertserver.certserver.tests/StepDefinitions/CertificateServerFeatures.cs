using OpenCertServer.Ca.Protocol;

namespace OpenCertServer.CertServer.Tests.StepDefinitions;

using System.Security.Claims;
using System.Security.Cryptography.X509Certificates;
using CertesSlim.Extensions;
using Microsoft.AspNetCore.Authentication.JwtBearer;
using Microsoft.AspNetCore.Authentication.Certificate;
using Microsoft.AspNetCore.Authentication.OAuth;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Hosting;
using Microsoft.AspNetCore.TestHost;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.DependencyInjection.Extensions;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Logging.Abstractions;
using System.Diagnostics.CodeAnalysis;
using Acme.Abstractions.IssuanceServices;
using Acme.Abstractions.Services;
using Acme.AspNetClient.Certes;
using Acme.AspNetClient.Persistence;
using Acme.Server;
using Acme.Server.Configuration;
using Acme.Server.Extensions;
using Ca.Server;
using OpenCertServer.Ca.Utils.Ca;
using OpenCertServer.Ca.Server.PublicRa;
using OpenCertServer.Ca.Server.RegistrationAuthority;
using Ca.Utils.Ocsp;
using Est.Server;
using Reqnroll;
using Xunit;

[Binding]
public partial class CertificateServerFeatures
{
    private TestServer _server = null!;
    private IHost? _host;
    private IAcmeClient _acmeClient = null!;
    private bool _strictOcspHttpBinding;
    private TimeSpan _ocspFreshnessWindow = TimeSpan.FromHours(1);
    private string[] _crlUrls = [];
    private bool _enablePublicRa;
    private int _publicRaRateLimit = 60;
    private bool _publicRaRequireEab;
    private MutableTestRaStore _raStore = null!;

    [UnconditionalSuppressMessage("Trimming", "IL2111",
        Justification = "The test host registers known concrete services in the regular test runtime and is not trimmed.")]
    [UnconditionalSuppressMessage("AOT", "IL3050",
        Justification = "These certserver tests do not target AOT publishing.")]
    [Given(@"a certificate server")]
    public async Task GivenACertificateServer()
    {
        var storage = await CertificateServerStorage.Create(_scenarioContext, TestContext.Current.CancellationToken);
        var host = new HostBuilder().ConfigureWebHost(builder =>
        {
            builder
                .UseTestServer()
                .UseUrls("http://localhost")
                .ConfigureAppConfiguration(c =>
                {
                    c.AddEnvironmentVariables();
                    if (_enablePublicRa)
                    {
                        c.AddInMemoryCollection(new Dictionary<string, string?>
                        {
                            ["PublicRa:Enabled"] = "true",
                            ["PublicRa:RateLimit"] = _publicRaRateLimit.ToString(),
                            ["PublicRa:RequireEab"] = _publicRaRequireEab.ToString(),
                            ["PublicRa:Profiles:0"] = "default",
                            ["PublicRa:Profiles:1"] = "ecdsa"
                        });
                    }
                })
                .ConfigureServices(ConfigureServices)
                .Configure(ConfigureApp);
        }).Build();
        await storage.SeedProfilesAsync(host.Services, TestContext.Current.CancellationToken);
        await host.StartAsync(TestContext.Current.CancellationToken);
        _host = host;
        _server = host.GetTestServer();
        return;

        void ConfigureApp(IApplicationBuilder app) =>
            app.UseCertificateForwarding()
                .UseRouting()
                .UseAuthentication()
                .UseAuthorization()
                .UseAcmeServer()
                .UseEstServer()
                .UseEndpoints(e =>
            {
                e.MapCertificateAuthorityServer();
            });

        [UnconditionalSuppressMessage("Trimming", "IL2067",
            Justification = "The certserver test host registers known concrete services only for the non-trimmed test runtime.")]
        [UnconditionalSuppressMessage("Trimming", "IL2111",
            Justification = "The certserver test host registers known concrete services only for the non-trimmed test runtime.")]
        [UnconditionalSuppressMessage("AOT", "IL3050",
            Justification = "These certserver tests do not target AOT publishing.")]
        void ConfigureServices(WebHostBuilderContext ctx, IServiceCollection services)
        {
            var raBinding = new RaBinding(
                "ra-tenant-a",
                new HashSet<string>(["tenant-a.example.com"], StringComparer.OrdinalIgnoreCase),
                new HashSet<string>(["default", "ecdsa"], StringComparer.OrdinalIgnoreCase));
            _raStore = new MutableTestRaStore(raBinding);
            services
                .AddSingleton<IResponderId>(new ResponderIdByKey([.. "test"u8]))
                .AddInMemoryCertificateStore()
                .AddSingleton<IStoreRas>(_raStore)
                .AddRa(new RaServerOptions
                {
                    AcceptRa = true,
                    Bindings = [raBinding]
                })
                .AddPublicRa(PublicRaOptions.FromConfiguration(ctx.Configuration))
                .AddSelfSignedCertificateAuthority(
                    new X500DistinguishedName("CN=reimers.io"),
                    ocspUrls: ["test"],
                    crlUrls: _crlUrls,
                    strictOcspHttpBinding: _strictOcspHttpBinding,
                    ocspFreshnessWindow: _ocspFreshnessWindow,
                    allowPublicEnrollment: _enablePublicRa)
                .AddSingleton<TestCsrAttributesHostConfiguration>()
                .AddEstServer<TestCsrAttributesLoader>()
                .AddSingleton<TestManualAuthorizationStrategy>()
                .Replace(ServiceDescriptor.Singleton<Est.Server.Handlers.IManualAuthorizationStrategy>(sp =>
                    sp.GetRequiredService<TestManualAuthorizationStrategy>()))
                .AddSingleton(sp => sp.GetRequiredService<ICertificateAuthority>().GetRootCertificates())
                .AddAcmeServer(ctx.Configuration, _ => _server.CreateClient(),
                    new AcmeServerOptions
                    { HostedWorkers = new BackgroundServiceOptions { EnableIssuanceService = false } })
                .Replace(ServiceDescriptor.Singleton<IAllowedIdentifiersPolicy>(new TestAllowedIdentifiersPolicy()))
                .AddSingleton<ICsrValidator, DefaultCsrValidator>()
                .AddAcmeInMemoryStore()
                .ConfigureOptions<ConfigureTestCertificateAuthenticationOptions>()
                .AddRouting()
                .AddAuthorization()
                .AddCertificateAuthorityAuthorization()
                .AddAuthentication(options =>
                {
                    options.DefaultScheme = "CaAuthentication";
                    options.DefaultChallengeScheme = JwtBearerDefaults.AuthenticationScheme;
                })
                .AddPolicyScheme("CaAuthentication", null, options =>
                {
                    options.ForwardDefaultSelector = context =>
                        context.Request.Headers.Authorization.ToString()
                            .StartsWith("Bearer ", StringComparison.OrdinalIgnoreCase)
                            ? JwtBearerDefaults.AuthenticationScheme
                            : CertificateAuthenticationDefaults.AuthenticationScheme;
                })
                .AddJwtBearer(JwtBearerDefaults.AuthenticationScheme, o =>
                {
                    o.SaveToken = true;
                    o.Events = new JwtBearerEvents
                    {
                        OnAuthenticationFailed = c =>
                        {
                            if (!c.Request.Headers.ContainsKey("Authorization"))
                            {
                                c.NoResult();
                                return Task.CompletedTask;
                            }

                            // Grant the CaAdmin role when the test token explicitly requests it.
                            var authHeader = c.Request.Headers.Authorization.ToString();
                            var claims = authHeader.Contains("ra-token", StringComparison.OrdinalIgnoreCase)
                                ? new[]
                                {
                                    new Claim("ra", "ra-tenant-a"),
                                    new Claim("role", "user")
                                }
                                : [
                                    new Claim("role", authHeader.Contains("admin-token", StringComparison.OrdinalIgnoreCase)
                                        ? RevocationAuthorizationConstants.CaAdminRole
                                        : "user")
                                ];

                            c.Principal =
                                new ClaimsPrincipal(
                                    new ClaimsIdentity(claims, JwtBearerDefaults.AuthenticationScheme));
                            c.Properties = new OAuthChallengeProperties
                            {
                                AllowRefresh = false,
                                RedirectUri = "http://localhost",
                                ExpiresUtc = DateTimeOffset.UtcNow.AddDays(1),
                                IssuedUtc = DateTimeOffset.UtcNow,
                                IsPersistent = false,
                                Scope = ["openid"]
                            };
                            c.Success();

                            return Task.CompletedTask;
                        }
                    };
                })
                .AddCertificate();

            services.AddSingleton(sp => new DefaultIssuer(sp.GetRequiredService<ICertificateAuthority>()));
            services.AddSingleton(sp => new TestAcmeIssuer(sp.GetRequiredService<DefaultIssuer>()));
            services.AddSingleton<TestAcmeChallengeValidationState>();
            // The factory resolves IValidateChallenges as a collection and routes by AppliesTo,
            // so remove the production validator registrations and add the test doubles instead
            // (one per challenge type) so the test controls validation via TestAcmeChallengeValidationState.
            for (var i = services.Count - 1; i >= 0; i--)
            {
                if (services[i].ServiceType == typeof(IValidateChallenges))
                {
                    services.RemoveAt(i);
                }
            }

            services.Add(ServiceDescriptor.Singleton<IValidateChallenges, TestAcmeHttp01ChallengeValidator>());
            services.Add(ServiceDescriptor.Singleton<IValidateChallenges, TestAcmeDns01ChallengeValidator>());
            services.Add(ServiceDescriptor.Singleton<IValidateChallenges, TestAcmeDeviceAttestChallengeValidator>());
            services.Replace(ServiceDescriptor.Singleton<IIssueCertificates>(sp => sp.GetRequiredService<TestAcmeIssuer>()));
            storage.Register(services);
        }
    }

    [AfterScenario]
    public async Task StopCertificateServer()
    {
        if (_host is null)
        {
            return;
        }

        await _host.StopAsync();
        _host.Dispose();
        _host = null;
    }

    [Given(@"an ACME client for (.+)")]
    public async Task GivenAnAcmeClientFor(string keyAlgorithm)
    {
        var factory = new AcmeClientFactory(
            new PersistenceService(
                new List<ICertificatePersistenceStrategy> { new InMemoryCertificatePersistenceStrategy() },
                new List<IChallengePersistenceStrategy> { new InMemoryChallengePersistenceStrategy() },
                NullLogger<PersistenceService>.Instance),
            new TestAcmeOptions
            {
                Profile = keyAlgorithm.StartsWith("RS") ? "rsa" : "ecdsa",
                Email = "test@test.com",
                Domains = ["localhost"],
                KeyAlgorithm = keyAlgorithm,
                CertificateSigningRequest = new CsrInfo { CommonName = "test", CountryName = "DK" },
                AccountPassword = "test"
            },
            _server.CreateClient(),
            NullLoggerFactory.Instance);

        _acmeClient = await factory.GetClient().ConfigureAwait(false);
    }

    [When(@"the client requests a certificate")]
    public async Task WhenTheClientRequestsACertificate()
    {
        var placedOrder = await _acmeClient.PlaceOrder(ChallengeType.Http01, ["localhost"]).ConfigureAwait(false);

        Assert.NotNull(placedOrder);

        _scenarioContext["placedOrder"] = placedOrder;
    }

    [Then(@"the client receives a certificate")]
    public async Task ThenTheClientReceivesACertificate()
    {
        var (cert, _, _) = await _acmeClient.FinalizeOrder(_scenarioContext["placedOrder"]! as PlacedOrder
         ?? throw new InvalidOperationException()).ConfigureAwait(false);

        Assert.NotNull(cert);
    }

    [BeforeScenario("@strict-ocsp")]
    public void EnableStrictOcspHttpBinding()
    {
        _strictOcspHttpBinding = true;
    }

    [BeforeScenario("@custom-ocsp-freshness")]
    public void SetCustomOcspFreshnessWindow()
    {
        _ocspFreshnessWindow = TimeSpan.FromHours(2);
    }

    [Given(@"a certificate server with Public RA enabled and rate limit (\d+)")]
    public async Task GivenACertificateServerWithPublicRaEnabledAndRateLimit(int rateLimit)
    {
        _enablePublicRa = true;
        _publicRaRateLimit = rateLimit;
        await GivenACertificateServer().ConfigureAwait(false);
    }

    [Given(@"a certificate server with Public RA enabled, EAB required, and rate limit (\d+)")]
    public async Task GivenACertificateServerWithPublicRaEnabledEabRequiredAndRateLimit(int rateLimit)
    {
        _enablePublicRa = true;
        _publicRaRequireEab = true;
        _publicRaRateLimit = rateLimit;
        await GivenACertificateServer().ConfigureAwait(false);
    }
}
