namespace OpenCertServer.CertServer.Tests.StepDefinitions;

using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Formats.Asn1;
using OpenCertServer.Ca;
using OpenCertServer.Ca.Utils.Ca;
using Reqnroll;
using Xunit;

[Binding]
public sealed class FipsComplianceSteps
{
    private readonly List<CaProfile> _profiles = [];
    private CaProfileSet? _profileSet;
    private CaConfiguration? _configuration;
    private Exception? _error;
    private bool _enabled;

    [Given("FIPS enforcement is {string}")]
    public void GivenFipsEnforcement(string enabled) =>
        _enabled = string.Equals(enabled, "enabled", StringComparison.OrdinalIgnoreCase);

    [Given("a CA profile set with compliant cryptographic material")]
    public void GivenCompliantProfiles()
    {
        _profiles.Add(CreateRsaProfile("rsa", 3072, HashAlgorithmName.SHA256));
        _profiles.Add(CreateEcdsaProfile("ecdsa"));
        _profileSet = new CaProfileSet("rsa", [.. _profiles]);
    }

    [Given("a CA profile set with RSA-2048 cryptographic material")]
    public void GivenRsa2048Profile()
    {
        _profiles.Add(CreateRsaProfile("rsa", 2048, HashAlgorithmName.SHA256));
        _profileSet = new CaProfileSet("rsa", [.. _profiles]);
    }

    [Given("a CA profile set with SHA-1 cryptographic material")]
    public void GivenSha1Profile()
    {
        _profiles.Add(CreateRsaProfile("rsa", 3072, HashAlgorithmName.SHA1));
        _profileSet = new CaProfileSet("rsa", [.. _profiles]);
    }

    [When("the CA configuration is loaded")]
    public void WhenTheCaConfigurationIsLoaded()
    {
        Assert.NotNull(_profileSet);
        _error = Record.Exception(() => _configuration = new CaConfiguration(
            _profileSet,
            [],
            [],
            [],
            fips: new FipsConfig { Enabled = _enabled }));
    }

    [When("a non-FIPS profile is added and the CA configuration is reloaded")]
    public void WhenANonFipsProfileIsAddedAndConfigurationIsReloaded()
    {
        if (_configuration is not null)
        {
            _configuration.Dispose();
        }
        else
        {
            _profileSet?.Dispose();
        }

        _configuration = null;
        _profileSet = null;
        _profiles.Clear();
        _profiles.Add(CreateRsaProfile("rsa", 3072, HashAlgorithmName.SHA256));
        _profiles.Add(CreateEcdsaProfile("ecdsa"));
        _profiles.Add(CreateRsaProfile("new-profile", 2048, HashAlgorithmName.SHA256));
        _profileSet = new CaProfileSet("rsa", [.. _profiles]);
        WhenTheCaConfigurationIsLoaded();
    }

    [Then("FIPS enforcement accepts the profiles")]
    public void ThenFipsEnforcementAcceptsProfiles() => Assert.Null(_error);

    [Then("FIPS enforcement rejects the profiles because {string}")]
    public void ThenFipsEnforcementRejectsProfiles(string messageFragment)
    {
        var error = Assert.IsType<InvalidOperationException>(_error);
        Assert.Contains(messageFragment, error.Message, StringComparison.Ordinal);
    }

    [AfterScenario("fips-compliance")]
    public void Cleanup()
    {
        if (_configuration is not null)
        {
            _configuration.Dispose();
        }
        else
        {
            _profileSet?.Dispose();
        }
    }

    private static CaProfile CreateRsaProfile(string name, int keySize, HashAlgorithmName hashAlgorithm)
    {
        var key = RSA.Create(keySize);
        try
        {
            var request = new CertificateRequest(
                $"CN={name}",
                key,
                hashAlgorithm == HashAlgorithmName.SHA1 ? HashAlgorithmName.SHA256 : hashAlgorithm,
                RSASignaturePadding.Pkcs1);
            request.CertificateExtensions.Add(new X509BasicConstraintsExtension(true, false, 0, true));
            request.CertificateExtensions.Add(new X509KeyUsageExtension(
                X509KeyUsageFlags.KeyCertSign | X509KeyUsageFlags.CrlSign,
                true));
            var notBefore = DateTimeOffset.UtcNow.AddMinutes(-1);
            var notAfter = DateTimeOffset.UtcNow.AddYears(1);
            var certificate = hashAlgorithm == HashAlgorithmName.SHA1
                ? request.Create(
                    new X500DistinguishedName($"CN={name}"),
                    new Sha1RsaSignatureGenerator(key, request.PublicKey),
                    notBefore,
                    notAfter,
                    [1])
                : request.CreateSelfSigned(notBefore, notAfter);
            return new CaProfile
            {
                Name = name,
                PrivateKey = key,
                CertificateChain = [certificate],
                CertificateValidity = TimeSpan.FromDays(90)
            };
        }
        catch
        {
            key.Dispose();
            throw;
        }
    }

    private static CaProfile CreateEcdsaProfile(string name)
    {
        var key = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        try
        {
            var request = new CertificateRequest($"CN={name}", key, HashAlgorithmName.SHA256);
            request.CertificateExtensions.Add(new X509BasicConstraintsExtension(true, false, 0, true));
            request.CertificateExtensions.Add(new X509KeyUsageExtension(
                X509KeyUsageFlags.KeyCertSign | X509KeyUsageFlags.CrlSign,
                true));
            var certificate = request.CreateSelfSigned(
                DateTimeOffset.UtcNow.AddMinutes(-1),
                DateTimeOffset.UtcNow.AddYears(1));
            return new CaProfile
            {
                Name = name,
                PrivateKey = key,
                CertificateChain = [certificate],
                CertificateValidity = TimeSpan.FromDays(90)
            };
        }
        catch
        {
            key.Dispose();
            throw;
        }
    }

    private sealed class Sha1RsaSignatureGenerator(RSA key, PublicKey publicKey) : X509SignatureGenerator
    {
        protected override PublicKey BuildPublicKey() => publicKey;

        public override byte[] GetSignatureAlgorithmIdentifier(HashAlgorithmName hashAlgorithm)
        {
            var writer = new AsnWriter(AsnEncodingRules.DER);
            writer.PushSequence();
            writer.WriteObjectIdentifier("1.2.840.113549.1.1.5");
            writer.WriteNull();
            writer.PopSequence();
            return writer.Encode();
        }

        public override byte[] SignData(byte[] data, HashAlgorithmName hashAlgorithm) =>
            key.SignData(data, HashAlgorithmName.SHA1, RSASignaturePadding.Pkcs1);
    }
}
