namespace OpenCertServer.CertServer.Tests.StepDefinitions;

using System.Formats.Asn1;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.DependencyInjection;
using OpenCertServer.Ca;
using OpenCertServer.Ca.Server;
using OpenCertServer.Ca.Utils;
using OpenCertServer.Ca.Utils.Ca;
using Reqnroll;
using Xunit;

#pragma warning disable SYSLIB5006 // Native .NET SLH-DSA APIs are experimental.

[Binding]
public sealed class PostQuantumProfileConfigurationSteps
{
    private readonly List<string> _files = [];
    private CaProfileSet? _profiles;
    private string _algorithm = "";
    private string _family = "";
    private string _pfxPath = "";
    private string _bundlePath = "";
    private byte[] _issuerPublicKey = [];
    private Exception? _error;
    private const string Password = "profile-roundtrip-password";

    [Given("a persisted {string} CA profile")]
    public async Task GivenPersistedProfile(string algorithm)
    {
        Assert.SkipUnless(!OperatingSystem.IsMacOS() && CaKeyOperations.IsPostQuantumSupported(algorithm),
            "Native PQ X.509 persistence requires Windows or Linux/OpenSSL 3.5+.");
        _algorithm = algorithm;
        _family = algorithm.StartsWith("ML-", StringComparison.Ordinal) ? "ml-dsa" : "slh-dsa";
        using var rootKey = algorithm.GeneratePostQuantumKey();
        var rootRequest = new X500DistinguishedName("CN=Persisted PQ Root").CreateCertificateRequest(rootKey);
        AddCaExtensions(rootRequest);
        using var root = rootRequest.CreateSelfSigned(DateTimeOffset.UtcNow.AddMinutes(-5),
            DateTimeOffset.UtcNow.AddDays(60));
        using var issuerKey = algorithm.GeneratePostQuantumKey();
        var issuerRequest = new X500DistinguishedName("CN=Persisted PQ Issuer").CreateCertificateRequest(issuerKey);
        AddCaExtensions(issuerRequest);
        using var issuerPublic = issuerRequest.Create(root.SubjectName, CaKeyOperations.CreateSignatureGenerator(rootKey),
            DateTimeOffset.UtcNow.AddMinutes(-1), DateTimeOffset.UtcNow.AddDays(30),
            RandomNumberGenerator.GetBytes(16));
        using var issuer = issuerKey switch
        {
            MLDsa mlDsa => issuerPublic.CopyWithPrivateKey(mlDsa),
            SlhDsa slhDsa => issuerPublic.CopyWithPrivateKey(slhDsa),
            _ => throw new InvalidOperationException("Expected a native post-quantum private key.")
        };
        using var rootPublic = X509Certificate2.CreateFromPem(root.ExportCertificatePem());
        X509Certificate2Collection persisted = [issuer, rootPublic];
        _pfxPath = NewPath(".pfx");
        await File.WriteAllBytesAsync(_pfxPath, persisted.Export(X509ContentType.Pkcs12, Password)!);
        _issuerPublicKey = issuerKey.ExportSubjectPublicKeyInfo();

        using var classicalKey = RSA.Create(2048);
        var supplementRequest = new CertificateRequest("CN=Separate Client Trust", classicalKey,
            HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
        AddCaExtensions(supplementRequest);
        using var supplement = supplementRequest.CreateSelfSigned(DateTimeOffset.UtcNow.AddMinutes(-5),
            DateTimeOffset.UtcNow.AddDays(60));
        _bundlePath = NewPath(".pem");
        await File.WriteAllTextAsync(_bundlePath, supplement.ExportCertificatePem());
    }

    [When("the post-quantum profile is loaded twice through {string} configuration")]
    public async Task WhenReloaded(string source)
    {
        var settings = Settings();
        string[] args = [];
        if (source == "command line")
        {
            settings[$"{_family}:Pfx"] = _pfxPath + ".must-not-load";
            settings[$"{_family}:Password"] = "must-not-use";
            settings[$"{_family}:PublishedPem"] = _bundlePath + ".must-not-load";
            args = [$"--{_family}", _pfxPath, $"--{_family}-password", Password,
                $"--{_family}-published", _bundlePath];
        }

        var configuration = new ConfigurationBuilder().AddInMemoryCollection(settings).Build();
        using (var first = await Program.CreateConfiguredProfiles(args, configuration))
        {
            var profile = Assert.Single(first.Profiles);
            Assert.True(profile.PrivateKey is MLDsa or SlhDsa);
        }

        _profiles = await Program.CreateConfiguredProfiles(args, configuration);
    }

    [Then("the reloaded post-quantum profile preserves its chains and issuance policies")]
    public void ThenConfigurationIsPreserved()
    {
        Assert.NotNull(_profiles);
        var profile = Assert.Single(_profiles.Profiles);
        Assert.Equal(_family, profile.Name);
        var key = profile.PrivateKey;
        var algorithm = _family == "ml-dsa"
            ? Assert.IsAssignableFrom<MLDsa>(key).Algorithm.Name
            : Assert.IsAssignableFrom<SlhDsa>(key).Algorithm.Name;
        Assert.Equal(_algorithm, algorithm);
        Assert.Equal(_issuerPublicKey, key.ExportSubjectPublicKeyInfo());
        Assert.Equal(new[] { "CN=Persisted PQ Issuer", "CN=Persisted PQ Root" },
            profile.CertificateChain.Select(c => c.Subject));
        Assert.Equal(new[] { "CN=Persisted PQ Issuer", "CN=Separate Client Trust" },
            profile.PublishedCertificateChain.Select(c => c.Subject));
        Assert.Equal("CN=Separate Client Trust", Assert.Single(profile.TrustAnchors).Subject);
        Assert.Equal("CN=Separate Client Trust", Assert.Single(profile.AdditionalChainCertificates).Subject);
        Assert.Equal(new[] { "1.2.3.4" }, profile.CertificatePolicies);
        Assert.Equal(X509KeyUsageFlags.DigitalSignature, profile.KeyUsage);
        Assert.Equal(new[] { "1.3.6.1.5.5.7.3.1" }, profile.ExtendedKeyUsages);
    }

    [Then("the reloaded post-quantum private key signs a certificate")]
    public async Task ThenReloadedKeySigns()
    {
        Assert.NotNull(_profiles);
        using var services = new ServiceCollection().AddLogging().AddInMemoryCertificateStore()
            .AddCertificateAuthority(new StaticCaConfiguration(_profiles, [], [], [])).BuildServiceProvider();
        using var subjectKey = RSA.Create(2048);
        var request = new CertificateRequest("CN=Reloaded PQ Issuance", subjectKey,
            HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
        var response = await services.GetRequiredService<ICertificateAuthority>()
            .SignCertificateRequest(request, _family);
        using var certificate = Assert.IsType<SignCertificateResponse.Success>(response).Certificate;
        var key = Assert.Single(_profiles.Profiles).PrivateKey;
        Assert.Equal(Oids.GetSignatureAlgorithmOid(default, key), certificate.SignatureAlgorithm.Value);
        var encoded = new AsnReader(certificate.RawData, AsnEncodingRules.DER).ReadSequence();
        var tbs = encoded.ReadEncodedValue().ToArray();
        _ = encoded.ReadSequence();
        var signature = encoded.ReadBitString(out var unusedBits);
        Assert.Equal(0, unusedBits);
        Assert.True(key.VerifySignature(tbs, signature, default));
    }

    [When("an unsupported native {string} profile is configured")]
    public async Task WhenUnsupportedProfileIsConfigured(string family)
    {
        var algorithm = family == "ml-dsa" ? "ML-DSA-44" : "SLH-DSA-SHA2-128s";
        Assert.SkipUnless(OperatingSystem.IsMacOS() || !CaKeyOperations.IsPostQuantumSupported(algorithm),
            "This scenario exercises unsupported native providers.");
        var configuration = new ConfigurationBuilder().AddInMemoryCollection(
            new Dictionary<string, string?> { [$"{family}:Pfx"] = "not-read-on-unsupported-platform.pfx" }).Build();
        _error = await Record.ExceptionAsync(async () =>
            _profiles = await Program.CreateConfiguredProfiles([], configuration));
    }

    [Then("post-quantum profile loading fails without a classical fallback")]
    public void ThenPlatformFailure()
    {
        Assert.IsType<PlatformNotSupportedException>(_error);
        Assert.Null(_profiles);
    }

    [When("the post-quantum profile is loaded with {string} configuration")]
    public async Task WhenInvalidConfiguration(string invalid)
    {
        var settings = Settings();
        if (invalid == "wrong password")
        {
            settings[$"{_family}:Password"] = "incorrect-password";
        }
        else
        {
            Assert.SkipUnless(CaKeyOperations.IsPostQuantumSupported("SLH-DSA-SHA2-128s"),
                "The wrong-family check requires native SLH-DSA support.");
            settings.Clear();
            settings["slh-dsa:Pfx"] = _pfxPath;
            settings["slh-dsa:Password"] = Password;
        }

        var configuration = new ConfigurationBuilder().AddInMemoryCollection(settings).Build();
        _error = await Record.ExceptionAsync(async () =>
            _profiles = await Program.CreateConfiguredProfiles([], configuration));
    }

    [Then("invalid post-quantum profile configuration is rejected")]
    public void ThenInvalidConfigurationFails()
    {
        Assert.NotNull(_error);
        Assert.True(_error is CryptographicException or InvalidOperationException, _error.ToString());
        Assert.Null(_profiles);
    }

    private Dictionary<string, string?> Settings() => new()
    {
        [$"{_family}:Pfx"] = _pfxPath,
        [$"{_family}:Password"] = Password,
        [$"{_family}:PublishedPem"] = _bundlePath,
        [$"{_family}:TrustAnchors:0"] = _bundlePath,
        [$"{_family}:AdditionalChainCertificates:0"] = _bundlePath,
        [$"{_family}:CertificatePolicies:0"] = "1.2.3.4",
        [$"{_family}:KeyUsage"] = "DigitalSignature",
        [$"{_family}:ExtendedKeyUsages"] = "1.3.6.1.5.5.7.3.1"
    };

    private string NewPath(string extension)
    {
        var path = Path.Combine(Directory.GetCurrentDirectory(), $"pq-profile-{Guid.NewGuid():N}{extension}");
        _files.Add(path);
        return path;
    }

    private static void AddCaExtensions(CertificateRequest request)
    {
        request.CertificateExtensions.Add(new X509BasicConstraintsExtension(true, false, 0, true));
        request.CertificateExtensions.Add(new X509KeyUsageExtension(X509KeyUsageFlags.KeyCertSign, true));
        request.CertificateExtensions.Add(new X509SubjectKeyIdentifierExtension(request.PublicKey, false));
    }

    [AfterScenario("pq-profile-config")]
    public void Cleanup()
    {
        _profiles?.Dispose();
        foreach (var file in _files)
        {
            File.Delete(file);
        }
    }
}
