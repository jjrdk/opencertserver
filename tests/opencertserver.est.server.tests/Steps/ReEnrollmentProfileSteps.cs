namespace OpenCertServer.Est.Tests.Steps;

using System.Net;
using System.Security.Claims;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using Microsoft.AspNetCore.Authentication.Certificate;
using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Hosting;
using Microsoft.AspNetCore.TestHost;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging.Abstractions;
using Microsoft.Extensions.Hosting;
using OpenCertServer.Ca;
using OpenCertServer.Ca.Server;
using OpenCertServer.Ca.Utils;
using OpenCertServer.Ca.Utils.Ca;
using OpenCertServer.Ca.Utils.Ocsp;
using OpenCertServer.Est.Server;
using Reqnroll;
using Xunit;

[Binding]
public sealed class ReEnrollmentProfileSteps
{
    private TestServer _server = null!;
    private IHost _host = null!;
    private CaProfileSet _profiles = null!;
    private IStoreCertificates _store = null!;
    private X509Certificate2 _original = null!;
    private HttpStatusCode _status;
    private string _body = "";
    private int _inventoryCount;
    private string _targetProfile = "";
    private CertificateStatus _originalStatus;

    [Given("EST profiles sharing one issuer with {string} permissions")]
    public async Task GivenProfilesSharingOneIssuer(string permissions)
    {
        var samePermissions = permissions == "identical";
        var issuer = CertificateAuthority.CreateSelfSignedRsa(
            "issuer", new X500DistinguishedName("CN=Shared issuer"), TimeSpan.FromDays(365));

        CaProfile Profile(string name, bool server) => new()
        {
            Name = name,
            PrivateKey = issuer.PrivateKey,
            CertificateChain = issuer.CertificateChain,
            CertificateValidity = TimeSpan.FromDays(server ? 90 : 30),
            KeyUsage = X509KeyUsageFlags.DigitalSignature,
            ExtendedKeyUsages =
                server ? [Oids.ServerAuthenticationPurpose, Oids.ClientAuthenticationPurpose] : ["1.3.6.1.5.5.7.3.2"],
            CertificatePolicies = server ? [] : ["1.3.6.1.4.1.67091.10.1"]
        };

        _profiles = new CaProfileSet("vpn-server",
            Profile("vpn-user", samePermissions), Profile("vpn-server", true));
        _store = permissions == "legacy store" ? new LegacyStore() : new InMemoryCertificateStore();
        _host = await new HostBuilder().ConfigureWebHost(builder => builder.UseTestServer()
            .ConfigureServices(services =>
            {
                services.AddRouting();
                services.AddAuthorization();
                services.AddAuthentication(CertificateAuthenticationDefaults.AuthenticationScheme)
                    .AddCertificate(options =>
                    {
                        options.ChainTrustValidationMode = X509ChainTrustMode.CustomRootTrust;
                        options.CustomTrustStore.AddRange(issuer.CertificateChain);
                        options.RevocationMode = X509RevocationMode.NoCheck;
                    });
                services.AddSingleton(_store);
                services.AddCertificateAuthority(new StaticCaConfiguration(_profiles, [], [], []));
                services.AddEstServer<TestCsrAttributesLoader>();
            })
            .Configure(app => app.UseEstServer(reEnrollPolicy:
                new AuthorizationPolicyBuilder(CertificateAuthenticationDefaults.AuthenticationScheme)
                    .RequireAuthenticatedUser().Build()))).StartAsync();
        _server = _host.GetTestServer();
    }

    [When("a certificate from {string} with {string} issuance records is renewed through {string} using {string}")]
    public async Task WhenRenewed(string source, string records, string target, string transport)
    {
        var authority = _server.Services.GetRequiredService<ICertificateAuthority>();
        ICertificateAuthority issuingAuthority = records is "present" or "revoked" or "collision"
            ? authority
            : new CertificateAuthority(
                new StaticCaConfiguration(_profiles, [], [], []), new InMemoryCertificateStore(),
                new AcceptTestChain(), new RandomNumberCertificateIdGenerator(),
                NullLogger<CertificateAuthority>.Instance);
        using var key = RSA.Create(2048);
        var issued = Assert.IsType<SignCertificateResponse.Success>(
            await issuingAuthority.SignCertificateRequest(Request(), source == "default" ? null : source));
        _original = issued.Certificate;
        switch (records)
        {
            case "expired" or "not yet valid":
                {
                    using var issuedCertificate = _original;
                    var profile = await _profiles.GetProfile(source);
                    var now = DateTimeOffset.UtcNow;
                    var notBefore = records == "expired" ? now.AddDays(-2) : now.AddDays(1);
                    var notAfter = records == "expired" ? now.AddDays(-1) : now.AddDays(2);
                    _original = Request().Create(profile.CertificateChain[0].SubjectName,
                        X509SignatureGenerator.CreateForRSA((RSA)profile.PrivateKey, RSASignaturePadding.Pkcs1),
                        notBefore, notAfter, RandomNumberGenerator.GetBytes(16));
                    await _store.AddCertificate(_original, profile.Name);
                    break;
                }
            case "imported":
                await _store.AddCertificate(_original, issuingProfile: null,
                    TestContext.Current.CancellationToken);
                Assert.Null(await _store.GetIssuingProfile(_original.Thumbprint,
                    TestContext.Current.CancellationToken));
                Assert.Equal(CertificateStatus.Good,
                    (await _store.GetCertificateStatus(CertId.Create(_original, HashAlgorithmName.SHA256),
                        TestContext.Current.CancellationToken)).Item2);
                break;
            case "collision":
                {
                    using var recorded = _original;
                    var profile = await _profiles.GetProfile(source);
                    _original = Request().Create(profile.CertificateChain[0].SubjectName,
                        X509SignatureGenerator.CreateForRSA((RSA)profile.PrivateKey, RSASignaturePadding.Pkcs1),
                        recorded.NotBefore, recorded.NotAfter, recorded.GetSerialNumber().Reverse().ToArray());
                    Assert.NotEqual(recorded.Thumbprint, _original.Thumbprint);
                    break;
                }
            case "revoked":
                Assert.True(await authority.RevokeCertificate(_original.SerialNumber,
                    source == "default" ? "vpn-server" : source,
                    X509RevocationReason.KeyCompromise));
                break;
        }

        _inventoryCount = await _store.GetInventory(cancellationToken: TestContext.Current.CancellationToken)
            .CountAsync(TestContext.Current.CancellationToken);
        _targetProfile = target == "default" ? "vpn-server" : target;
        (_, _originalStatus, _) = await _store.GetCertificateStatus(
            CertId.Create(_original, HashAlgorithmName.SHA256));
        if (records is "present" or "revoked")
        {
            Assert.Equal(records == "revoked" ? CertificateStatus.Revoked : CertificateStatus.Good,
                _originalStatus);
        }
        if (transport == "EST")
        {
            using var client = new HttpClient(new TestMessageHandler(_server, _original));
            var route = target == "default" ? "" : $"{target}/";
            using var response = await client.PostAsync(
                $"https://localhost/.well-known/est/{route}simplereenroll",
                new StringContent(Request().ToPkcs10Base64(), System.Text.Encoding.UTF8, "application/pkcs10"));
            _status = response.StatusCode;
            _body = await response.Content.ReadAsStringAsync();
        }
        else
        {
            var result = await authority.SignCertificateRequest(
                Request(), target == "default" ? null : target,
                requestor: records is "expired" or "not yet valid"
                    ? new ClaimsIdentity([new Claim(ClaimTypes.Name, "test")], "JWT")
                    : null,
                reenrollingFrom: _original);
            _status = result is SignCertificateResponse.Success ? HttpStatusCode.OK : HttpStatusCode.BadRequest;
            _body = result is SignCertificateResponse.Error error ? string.Join("\n", error.Errors) : "";
        }

        return;

        CertificateRequest Request() => new("CN=test", key, HashAlgorithmName.SHA256, RSASignaturePadding.Pss);
    }

    [Then("profile-bound renewal is {string}")]
    public async Task ThenRenewalIs(string outcome)
    {
        Assert.Equal(outcome == "accepted" ? HttpStatusCode.OK : HttpStatusCode.BadRequest, _status);
        if (outcome != "accepted")
        {
            Assert.Contains(outcome switch
            {
                "revoked" => "revoked",
                "invalid validity" => "validity period",
                _ => "issuing profile"
            }, _body);
            Assert.Equal(_inventoryCount,
                await _store.GetInventory().CountAsync(TestContext.Current.CancellationToken));
            var (_, status, _) = await _store.GetCertificateStatus(
                CertId.Create(_original, HashAlgorithmName.SHA256));
            Assert.NotEqual(X509RevocationReason.Superseded,
                (await _store.GetInventory().ToArrayAsync(TestContext.Current.CancellationToken)).SingleOrDefault()
                ?.RevocationReason);
            Assert.Equal(_originalStatus, status);
        }
        else
        {
            var inventory = await _store.GetInventory().ToArrayAsync(TestContext.Current.CancellationToken);
            Assert.Equal(_inventoryCount + 1, inventory.Length);
            Assert.Equal(X509RevocationReason.Superseded,
                inventory.Single(item => item.SerialNumber == _original.SerialNumber).RevocationReason);
            var renewed = inventory.Single(item => item.SerialNumber != _original.SerialNumber);
            Assert.Equal(_targetProfile, await _store.GetIssuingProfile(renewed.Thumbprint));
        }
    }

    [AfterScenario("profile-bound-renewal")]
    public void Cleanup()
    {
        _original.Dispose();
        _host.Dispose();
        _profiles.Dispose();
    }

    private sealed class AcceptTestChain : IValidateX509Chains
    {
        public Task<bool> Validate(X509Chain chain, CancellationToken cancellationToken = default) =>
            Task.FromResult(true);
    }

    // Models an existing custom store that implements only the original persistence contract.
    private sealed class LegacyStore : IStoreCertificates
    {
        private readonly InMemoryCertificateStore _inner = new();

        [Obsolete("Use the overload that includes the issuing profile to support re-enrollment provenance.",
            error: true)]
        public Task AddCertificate(X509Certificate2 certificate, CancellationToken cancellationToken = default) =>
            _inner.AddCertificate(certificate, issuingProfile: null, cancellationToken);

        public Task AddCertificate(
            X509Certificate2 certificate,
            string? issuingProfile,
            CancellationToken cancellationToken = default)
        {
            return _inner.AddCertificate(certificate, issuingProfile, cancellationToken);
        }

        public Task<bool> RemoveCertificate(
            string serialNumber,
            string? issuingProfile,
            X509RevocationReason reason,
            CancellationToken cancellationToken = default) =>
            _inner.RemoveCertificate(serialNumber, issuingProfile, reason, cancellationToken);

        public IAsyncEnumerable<CertificateItemInfo> GetRevocationList(
            string? issuingProfile,
            int page = 0,
            int pageSize = 100,
            CancellationToken cancellationToken = default) =>
            _inner.GetRevocationList(issuingProfile, page, pageSize, cancellationToken);

        public Task<(CertId, CertificateStatus, RevokedInfo?)> GetCertificateStatus(
            CertId certId,
            CancellationToken cancellationToken = default) =>
            _inner.GetCertificateStatus(certId, cancellationToken);

        public IAsyncEnumerable<CertificateItemInfo> GetInventory(
            int page = 0,
            int pageSize = 100,
            CancellationToken cancellationToken = default) =>
            _inner.GetInventory(page, pageSize, cancellationToken);

        public IAsyncEnumerable<X509Certificate2> GetCertificatesById(
            string? issuingProfile,
            CancellationToken cancellationToken,
            params IEnumerable<ReadOnlyMemory<byte>> ids) =>
            _inner.GetCertificatesById(issuingProfile, cancellationToken, ids);

        public IAsyncEnumerable<X509Certificate2> GetCertificatesByThumbprint(
            IEnumerable<ReadOnlyMemory<char>> thumbprint,
            CancellationToken cancellationToken = default) =>
            _inner.GetCertificatesByThumbprint(thumbprint, cancellationToken);
    }
}
