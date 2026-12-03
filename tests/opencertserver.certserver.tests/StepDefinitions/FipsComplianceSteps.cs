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
    private StaticCaConfiguration? _configuration;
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

    [Given("a CA profile set with RSA-PSS cryptographic material using a weak MGF hash")]
    public void GivenRsaPssProfileWithWeakMaskHash()
    {
        _profiles.Add(CreateRsaPssProfile("rsa-pss-weak-mgf", includeHash: true, includeMaskHash: true));
        _profileSet = new CaProfileSet("rsa-pss-weak-mgf", [.. _profiles]);
    }

    [Given("a CA profile set with RSA-PSS cryptographic material using default parameters")]
    public void GivenRsaPssProfileWithDefaultParameters()
    {
        _profiles.Add(CreateRsaPssProfile("rsa-pss-defaults", includeHash: false, includeMaskHash: false));
        _profileSet = new CaProfileSet("rsa-pss-defaults", [.. _profiles]);
    }

    [Given("a native post-quantum CA profile using {string}")]
    public void GivenNativePostQuantumProfile(string algorithm)
    {
        Assert.SkipUnless(CaKeyOperations.IsPostQuantumSupported(algorithm),
            $"The native cryptographic provider does not support {algorithm}.");

        var key = algorithm.GeneratePostQuantumKey();
        try
        {
            var request = new X500DistinguishedName("CN=pq-ca").CreateCertificateRequest(key);
            request.CertificateExtensions.Add(new X509BasicConstraintsExtension(true, false, 0, true));
            request.CertificateExtensions.Add(new X509KeyUsageExtension(
                X509KeyUsageFlags.KeyCertSign | X509KeyUsageFlags.CrlSign, true));
            request.CertificateExtensions.Add(new X509SubjectKeyIdentifierExtension(request.PublicKey, false));
            var certificate = request.CreateSelfSigned(
                DateTimeOffset.UtcNow.AddMinutes(-1), DateTimeOffset.UtcNow.AddYears(1));
            _profiles.Add(new CaProfile
            {
                Name = "pq",
                PrivateKey = key,
                CertificateChain = [certificate],
                CertificateValidity = TimeSpan.FromDays(90)
            });
            _profileSet = new CaProfileSet("pq", [.. _profiles]);
        }
        catch
        {
            key.Dispose();
            throw;
        }
    }

    [Given("a CA profile with synthetic post-quantum public key and signature OID {string} without parameters")]
    public void GivenSyntheticPostQuantumProfile(string oid) =>
        AddSyntheticProfile(oid, oid, false, false);

    [Given("^a CA profile with synthetic post-quantum (public key|signature) algorithm parameters$")]
    public void GivenSyntheticPostQuantumParameters(string field) =>
        AddSyntheticProfile("2.16.840.1.101.3.4.3.17", "2.16.840.1.101.3.4.3.17",
            field == "public key", field == "signature");

    [Given("a CA profile with synthetic post-quantum inner signature parameters only")]
    public void GivenSyntheticInnerSignatureParameters() =>
        AddSyntheticProfile("2.16.840.1.101.3.4.3.17", "2.16.840.1.101.3.4.3.17",
            false, false, innerSignatureParameters: true);

    [Given("^a CA profile with synthetic (public key|signature) OID \"([^\"]+)\"$")]
    public void GivenSyntheticUnsupportedOid(string field, string oid) =>
        AddSyntheticProfile(field == "public key" ? oid : null, field == "signature" ? oid : null, false, false);

    [When("the CA configuration is loaded")]
    public void WhenTheCaConfigurationIsLoaded()
    {
        Assert.NotNull(_profileSet);
        _error = Record.Exception(() => _configuration = new StaticCaConfiguration(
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

    [When("the active CA profile is rolled over to a non-FIPS certificate")]
    public void WhenTheActiveProfileIsRolledOverToANonFipsCertificate()
    {
        Assert.NotNull(_configuration);
        var activeProfile = Assert.Single(_profiles, profile => profile.Name == "rsa");
        var originalThumbprint = activeProfile.CertificateChain[0].Thumbprint;
        using var replacement = CreateRsaProfile("replacement", 2048, HashAlgorithmName.SHA256);

        _error = Record.Exception(() =>
            activeProfile.RollOver(replacement.CertificateChain[0], replacement.PrivateKey));

        Assert.Equal(originalThumbprint, activeProfile.CertificateChain[0].Thumbprint);
    }

    [When("the post-quantum CA profile is rolled over to a non-FIPS certificate")]
    public void WhenThePostQuantumProfileIsRolledOverToANonFipsCertificate()
    {
        Assert.NotNull(_configuration);
        var activeProfile = Assert.Single(_profiles, profile => profile.Name == "pq");
        var originalThumbprint = activeProfile.CertificateChain[0].Thumbprint;
        using var replacement = CreateRsaProfile("replacement", 2048, HashAlgorithmName.SHA256);
        _error = Record.Exception(() =>
            activeProfile.RollOver(replacement.CertificateChain[0], replacement.PrivateKey));
        Assert.Equal(originalThumbprint, activeProfile.CertificateChain[0].Thumbprint);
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
            request.CertificateExtensions.Add(new X509SubjectKeyIdentifierExtension(request.PublicKey, false));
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

    private void AddSyntheticProfile(
        string? publicKeyOid, string? signatureOid, bool publicParameters, bool signatureParameters,
        bool innerSignatureParameters = false)
    {
        var key = RSA.Create(3072);
        try
        {
            var request = new CertificateRequest("CN=synthetic", key, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
            request.CertificateExtensions.Add(new X509BasicConstraintsExtension(true, false, 0, true));
            using var original = request.CreateSelfSigned(
                DateTimeOffset.UtcNow.AddMinutes(-1), DateTimeOffset.UtcNow.AddYears(1));
            var certificate = RewriteAlgorithms(
                original, publicKeyOid, signatureOid, publicParameters, signatureParameters, innerSignatureParameters);
            _profiles.Add(new CaProfile
            {
                Name = "synthetic",
                PrivateKey = key,
                CertificateChain = [certificate],
                CertificateValidity = TimeSpan.FromDays(90)
            });
            _profileSet = new CaProfileSet("synthetic", [.. _profiles]);
        }
        catch
        {
            key.Dispose();
            throw;
        }
    }

    // These intentionally unsigned fixtures isolate policy parsing, independently of native provider support.
    private static X509Certificate2 RewriteAlgorithms(
        X509Certificate2 certificate, string? publicKeyOid, string? signatureOid, bool publicParameters,
        bool signatureParameters, bool innerSignatureParameters)
    {
        var outer = new AsnReader(certificate.RawData, AsnEncodingRules.DER).ReadSequence();
        var tbs = outer.ReadSequence();
        var writer = new AsnWriter(AsnEncodingRules.DER);
        writer.PushSequence();
        writer.PushSequence();
        if (tbs.PeekTag().HasSameClassAndValue(new Asn1Tag(TagClass.ContextSpecific, 0)))
        {
            writer.WriteEncodedValue(tbs.ReadEncodedValue().Span);
        }

        writer.WriteEncodedValue(tbs.ReadEncodedValue().Span); // serial
        WriteAlgorithm(writer, tbs.ReadEncodedValue(), signatureOid, signatureParameters || innerSignatureParameters);
        for (var i = 0; i < 3; i++)
        {
            writer.WriteEncodedValue(tbs.ReadEncodedValue().Span); // issuer, validity, subject
        }

        var spki = tbs.ReadSequence();
        writer.PushSequence();
        WriteAlgorithm(writer, spki.ReadEncodedValue(), publicKeyOid, publicParameters);
        while (spki.HasData)
        {
            writer.WriteEncodedValue(spki.ReadEncodedValue().Span);
        }

        writer.PopSequence();
        while (tbs.HasData)
        {
            writer.WriteEncodedValue(tbs.ReadEncodedValue().Span);
        }

        writer.PopSequence();
        WriteAlgorithm(writer, outer.ReadEncodedValue(), signatureOid, signatureParameters);
        writer.WriteEncodedValue(outer.ReadEncodedValue().Span);
        writer.PopSequence();
        return X509CertificateLoader.LoadCertificate(writer.Encode());
    }

    private static void WriteAlgorithm(AsnWriter writer, ReadOnlyMemory<byte> original, string? oid, bool parameters)
    {
        if (oid is null)
        {
            writer.WriteEncodedValue(original.Span);
            return;
        }

        writer.PushSequence();
        writer.WriteObjectIdentifier(oid);
        if (parameters)
        {
            writer.WriteNull();
        }

        writer.PopSequence();
    }

    private static CaProfile CreateRsaPssProfile(string name, bool includeHash, bool includeMaskHash)
    {
        var key = RSA.Create(3072);
        try
        {
            var request = new CertificateRequest(
                $"CN={name}",
                key,
                HashAlgorithmName.SHA256,
                RSASignaturePadding.Pss);
            request.CertificateExtensions.Add(new X509BasicConstraintsExtension(true, false, 0, true));
            request.CertificateExtensions.Add(new X509KeyUsageExtension(
                X509KeyUsageFlags.KeyCertSign | X509KeyUsageFlags.CrlSign,
                true));
            request.CertificateExtensions.Add(new X509SubjectKeyIdentifierExtension(request.PublicKey, false));
            var notBefore = DateTimeOffset.UtcNow.AddMinutes(-1);
            var notAfter = DateTimeOffset.UtcNow.AddYears(1);
            var certificate = request.Create(
                new X500DistinguishedName($"CN={name}"),
                new RsaPssSignatureGenerator(key, request.PublicKey, includeHash, includeMaskHash),
                notBefore,
                notAfter,
                [1]);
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

    private sealed class RsaPssSignatureGenerator(
        RSA key,
        PublicKey publicKey,
        bool includeHash,
        bool includeMaskHash) : X509SignatureGenerator
    {
        protected override PublicKey BuildPublicKey() => publicKey;

        public override byte[] GetSignatureAlgorithmIdentifier(HashAlgorithmName hashAlgorithm)
        {
            const string sha256Oid = "2.16.840.1.101.3.4.2.1";
            const string md5Oid = "1.2.840.113549.2.5";
            const string mgf1Oid = "1.2.840.113549.1.1.8";
            var writer = new AsnWriter(AsnEncodingRules.DER);
            writer.PushSequence();
            writer.WriteObjectIdentifier("1.2.840.113549.1.1.10");
            writer.PushSequence();
            if (includeHash)
            {
                writer.PushSequence(new Asn1Tag(TagClass.ContextSpecific, 0, isConstructed: true));
                WriteHashAlgorithm(writer, sha256Oid);
                writer.PopSequence(new Asn1Tag(TagClass.ContextSpecific, 0, isConstructed: true));
            }

            if (includeMaskHash)
            {
                writer.PushSequence(new Asn1Tag(TagClass.ContextSpecific, 1, isConstructed: true));
                writer.PushSequence();
                writer.WriteObjectIdentifier(mgf1Oid);
                WriteHashAlgorithm(writer, md5Oid);
                writer.PopSequence();
                writer.PopSequence(new Asn1Tag(TagClass.ContextSpecific, 1, isConstructed: true));
            }

            writer.PopSequence();
            writer.PopSequence();
            return writer.Encode();
        }

        public override byte[] SignData(byte[] data, HashAlgorithmName hashAlgorithm) =>
            key.SignData(data, HashAlgorithmName.SHA256, RSASignaturePadding.Pss);

        private static void WriteHashAlgorithm(AsnWriter writer, string oid)
        {
            writer.PushSequence();
            writer.WriteObjectIdentifier(oid);
            writer.WriteNull();
            writer.PopSequence();
        }
    }
}
