namespace OpenCertServer.CertServer.Tests.StepDefinitions;

using System.Formats.Asn1;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using Microsoft.AspNetCore.Http;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging.Abstractions;
using OpenCertServer.Ca;
using OpenCertServer.Ca.Server.Handlers;
using OpenCertServer.Ca.Utils;
using OpenCertServer.Ca.Utils.Ca;
using OpenCertServer.Ca.Utils.Ocsp;
using Reqnroll;
using Xunit;

#pragma warning disable SYSLIB5006 // Native .NET SLH-DSA APIs are experimental.

[Binding]
public sealed class PostQuantumSigningSteps(ScenarioContext scenarioContext) : IDisposable
{
    private CaProfile _profile = null!;
    private StaticCaConfiguration _configuration = null!;
    private CertificateAuthority? _authority;
    private IStoreCertificates _store = new InMemoryCertificateStore();
    private ServiceProvider? _storeServices;
    private IDisposable? _subjectKey;
    private CertificateRequest _request = null!;
    private readonly List<X509Certificate2> _issued = [];
    private Exception? _error;
    private byte[]? _crl;
    private X509Certificate2? _oldCa;
    private X509Certificate2? _reenrolled;

    [Then("post-quantum algorithm {string} has OID {string} and friendly name {string}")]
    public void ThenAlgorithmIsRegistered(string algorithm, string expectedOid, string expectedFriendlyName)
    {
        var oid = Oids.GetPostQuantumSignatureOid(algorithm);
        Assert.Equal(expectedOid, oid.Value);
        Assert.Equal(expectedFriendlyName, oid.FriendlyName);
        Assert.True(Oids.IsPostQuantumSignatureOid(oid.Value));
        Assert.Equal(default, expectedOid.GetHashAlgorithmNameFromOid());
    }

    [Given("a post-quantum certificate store using {string}")]
    public async Task GivenRelationalStorage(string storage)
    {
        RequireSupport("ML-DSA-65");
        RequireSupport("SLH-DSA-SHA2-128f");
        CertificateServerStorage.Select(scenarioContext, storage);
        var persistence = await CertificateServerStorage.Create(scenarioContext, CancellationToken.None);
        var services = new ServiceCollection().AddLogging();
        persistence.Register(services);
        _storeServices = services.BuildServiceProvider();
        _store = _storeServices.GetRequiredService<IStoreCertificates>();
    }

    [Given("a signing CA using {string} and a CSR using {string}")]
    public void GivenSigningAlgorithms(string issuer, string subject)
    {
        RequireSupport(issuer);
        RequireSupport(subject);
        _profile = CreateProfile(issuer);
        _subjectKey = CreateKey(subject);
        AssertNativeKey(issuer, _profile.PrivateKey);
        AssertNativeKey(subject, _subjectKey);
        _request = new X500DistinguishedName("CN=pq.example").CreateCertificateRequest(_subjectKey);
        _configuration = new StaticCaConfiguration(new CaProfileSet("interop", _profile), [], [], []);
        _authority = new CertificateAuthority(
            _configuration,
            _store, new RejectInvalidChain(), new RandomNumberCertificateIdGenerator(),
            NullLogger<CertificateAuthority>.Instance,
            [new SetHashAlgoTransformer(_configuration)]);
    }

    [When("the CA signs the post-quantum interoperability CSR through both APIs")]
    public async Task WhenSigned()
    {
        var pem = _request.CreateSigningRequestPem();
        _issued.Add(Assert.IsType<SignCertificateResponse.Success>(
            await _authority!.SignCertificateRequestPem(pem)).Certificate);
        _issued.Add(Assert.IsType<SignCertificateResponse.Success>(
            await _authority.SignCertificateRequest(_request)).Certificate);
    }

    [When("the CA signs the interoperability CSR after a request transformation")]
    public async Task WhenSignedAfterTransformation()
    {
        _authority!.Dispose();
        _authority = new CertificateAuthority(
            _configuration, _store, new RejectInvalidChain(), new RandomNumberCertificateIdGenerator(),
            NullLogger<CertificateAuthority>.Instance,
            [new InteropTransformer(_subjectKey!), new SetHashAlgoTransformer(_configuration)]);
        await WhenSigned();
    }

    [Then("both certificates retain the transformed subject and sanitized extensions")]
    public void ThenTransformedRequestIsIssued()
    {
        Assert.Equal(2, _issued.Count);
        foreach (var certificate in _issued)
        {
            Assert.Equal("CN=transformed.example", certificate.Subject);
            Assert.Equal(_subjectKey!.ExportSubjectPublicKeyInfo(), certificate.PublicKey.ExportSubjectPublicKeyInfo());
            Assert.Single(certificate.Extensions, extension => extension.Oid?.Value == Oids.SubjectAltName);
            Assert.Single(certificate.Extensions, extension => extension.Oid?.Value == Oids.SubjectKeyIdentifier);
            Assert.Single(certificate.Extensions, extension => extension.Oid?.Value == Oids.AuthorityKeyIdentifier);
            Assert.DoesNotContain(certificate.Extensions, extension => extension.Oid?.Value == "1.2.3.4");
            VerifyChain(certificate, _profile.CertificateChain[0]);
        }
    }

    [When("an interoperability certificate is re-enrolled")]
    public async Task WhenReEnrolled()
    {
        var response = await _authority!.SignCertificateRequest(
            _request,
            profileName: "interop",
            reenrollingFrom: _issued[0]);
        _reenrolled = (response as SignCertificateResponse.Success)?.Certificate;
    }

    [Then("the CA accepts the post-quantum re-enrollment")]
    public void ThenReEnrollmentSucceeds()
    {
        Assert.NotNull(_reenrolled);
        VerifyChain(_reenrolled, _profile.CertificateChain[0]);
    }

    [Then("both interoperability certificates have valid issuer signatures and the requested public key")]
    public void ThenSignaturesVerify()
    {
        Assert.Equal(2, _issued.Count);
        foreach (var certificate in _issued)
        {
            Assert.Equal(_subjectKey!.ExportSubjectPublicKeyInfo(), certificate.PublicKey.ExportSubjectPublicKeyInfo());
            VerifyChain(certificate, _profile.CertificateChain[0]);
            if (_profile.PrivateKey is MLDsa or SlhDsa)
            {
                Assert.Equal(Oids.GetSignatureAlgorithmOid(default, _profile.PrivateKey),
                    certificate.SignatureAlgorithm.Value);
                VerifyPureSignature(certificate, _profile.PrivateKey);
            }
        }
    }

    [Then("both interoperability certificates are persisted with their issuing profile")]
    public async Task ThenCertificatesPersist()
    {
        Assert.Equal(2, await _store.GetInventory().CountAsync());
        foreach (var certificate in _issued)
        {
            Assert.Equal("interop", await _store.GetIssuingProfile(certificate.Thumbprint));
            var stored = Assert.Single(await _store.GetCertificatesByThumbprint([certificate.Thumbprint.AsMemory()])
                .ToListAsync());
            using (stored)
            {
                Assert.Equal(certificate.RawData, stored.RawData);
                VerifyChain(stored, _profile.CertificateChain[0]);
            }
        }
    }

    [When("an interoperability certificate is revoked")]
    public async Task WhenRevoked()
    {
        var authority = _authority ?? throw new InvalidOperationException("The CA has not been configured.");
        Assert.True(await authority.RevokeCertificate(
            _issued[0].SerialNumber, "interop", X509RevocationReason.KeyCompromise));
        _crl = await authority.GetRevocationList("interop");
    }

    [Then("the post-quantum CRL signature verifies and includes the revoked serial")]
    public void ThenCrlVerifies()
    {
        var crl = CertificateRevocationList.Load(_crl!, _profile.PrivateKey);
        Assert.True(CertificateRevocationList.VerifyCrlSignature(_crl!, _profile.PrivateKey));
        Assert.Equal(_issued[0].SerialNumber, Convert.ToHexString(Assert.Single(crl.RevokedCertificates).Serial));
        var corrupted = (byte[])_crl!.Clone();
        corrupted[^1] ^= 1;
        Assert.Throws<CryptographicException>(() => CertificateRevocationList.Load(corrupted, _profile.PrivateKey));
    }

    [Then("post-quantum CRLs reject substituted algorithms and parameters")]
    public void ThenCrlAlgorithmsAreBound()
    {
        var key = _profile.PrivateKey;
        var signatureOid = Oids.GetSignatureAlgorithmOid(default, key);
        foreach (var (oid, parameters) in new[]
            {
                (signatureOid, true),
                (signatureOid == Oids.MLDsa44 ? Oids.MLDsa65 : Oids.MLDsa44, false)
            })
        {
            var original = new AsnReader(_crl!, AsnEncodingRules.DER).ReadSequence();
            var writer = new AsnWriter(AsnEncodingRules.DER);
            using (writer.PushSequence())
            {
                writer.WriteEncodedValue(original.ReadEncodedValue().Span);
                _ = original.ReadSequence();
                using (writer.PushSequence())
                {
                    writer.WriteObjectIdentifier(oid);
                    if (parameters)
                    {
                        writer.WriteNull();
                    }
                }

                writer.WriteEncodedValue(original.ReadEncodedValue().Span);
            }

            var invalid = writer.Encode();
            Assert.Throws<CryptographicException>(() => CertificateRevocationList.Load(invalid, key));
            Assert.Throws<CryptographicException>(() => CertificateRevocationList.VerifyCrlSignature(invalid, key));
        }
    }

    [Then("the post-quantum private key survives PKCS8 persistence")]
    public void ThenPkcs8RoundTrips()
    {
        var key = _profile.PrivateKey;
        var encoded = key switch
        {
            MLDsa mlDsa => mlDsa.ExportPkcs8PrivateKey(),
            SlhDsa slhDsa => slhDsa.ExportPkcs8PrivateKey(),
            _ => throw new InvalidOperationException("Expected a native post-quantum private key.")
        };
        try
        {
            using IDisposable restored = key switch
            {
                MLDsa => MLDsa.ImportPkcs8PrivateKey(encoded),
                SlhDsa => SlhDsa.ImportPkcs8PrivateKey(encoded),
                _ => throw new InvalidOperationException("Expected a native post-quantum private key.")
            };
            Assert.Equal(Oids.GetSignatureAlgorithmOid(default, key), Oids.GetSignatureAlgorithmOid(default, restored));
            Assert.Equal(key.ExportSubjectPublicKeyInfo(), restored.ExportSubjectPublicKeyInfo());
            byte[] data = [1, 2, 3];
            var signature = restored switch
            {
                MLDsa mlDsa => mlDsa.SignData(data),
                SlhDsa slhDsa => slhDsa.SignData(data),
                _ => throw new InvalidOperationException("Expected a native post-quantum private key.")
            };
            Assert.True(key.VerifySignature(data, signature, default));
        }
        finally
        {
            CryptographicOperations.ZeroMemory(encoded);
        }
    }

    [Then("the post-quantum OCSP response signature verifies")]
    public async Task ThenOcspVerifies()
    {
        await using var services = new ServiceCollection()
            .AddSingleton(_store)
            .AddSingleton<IConfigureCa>(_configuration)
            .AddSingleton<IStoreCaProfiles>(new CaProfileSet("interop", _profile))
            .BuildServiceProvider();
        var certId = CertId.Create(_issued[0], _profile.CertificateChain[0], HashAlgorithmName.SHA256);
        var request = new OcspRequest(new TbsRequest(requestList: [new Request(certId)]));
        var context = new DefaultHttpContext
        {
            RequestServices = services,
            Request =
            {
                Method = HttpMethods.Post,
                ContentType = "application/ocsp-request"
            }
        };
        var writer = new AsnWriter(AsnEncodingRules.DER);
        request.Encode(writer);
        context.Request.Body = new MemoryStream(writer.Encode());
        context.Response.Body = new MemoryStream();
        await OcspHandler.Handle(context);
        var response = new OcspResponse(new AsnReader(
            ((MemoryStream)context.Response.Body).ToArray(), AsnEncodingRules.DER));
        Assert.Equal(OcspResponseStatus.Successful, response.ResponseStatus);
        Assert.NotNull(response.ResponseBytes);
        var basic = new OcspBasicResponse(new AsnReader(response.ResponseBytes.Response, AsnEncodingRules.DER));
        try
        {
            var key = _profile.PrivateKey;
            var signatureOid = Oids.GetSignatureAlgorithmOid(default, key);
            Assert.Equal(signatureOid, basic.SignatureAlgorithm.AlgorithmOid.Value);
            var encoded = new AsnReader(response.ResponseBytes.Response, AsnEncodingRules.DER).ReadSequence();
            _ = encoded.ReadSequence();
            var algorithm = encoded.ReadSequence();
            Assert.Equal(signatureOid, algorithm.ReadObjectIdentifier());
            algorithm.ThrowIfNotEmpty();
            Assert.True(key.VerifySignature(basic.TbsResponseDataBytes, basic.Signature, default));
            basic.Signature[^1] ^= 1;
            Assert.False(key.VerifySignature(basic.TbsResponseDataBytes, basic.Signature, default));
        }
        finally
        {
            foreach (var certificate in basic.Certs ?? [])
            {
                certificate.Dispose();
            }
        }
    }

    [When("the interoperability CSR signature is corrupted")]
    public async Task WhenCsrCorrupted()
    {
        var csr = _request.CreateSigningRequest();
        csr[^1] ^= 1;
        _error = await Record.ExceptionAsync(() =>
            _authority!.SignCertificateRequestPem(PemEncoding.WriteString("CERTIFICATE REQUEST", csr)));
    }

    [Then("the CA rejects the interoperability CSR and persists no certificate")]
    public async Task ThenCsrRejected()
    {
        Assert.IsAssignableFrom<CryptographicException>(_error);
        Assert.Empty(await _store.GetInventory().ToListAsync());
    }

    [When("the interoperability CA is rolled over to {string}")]
    public void WhenRolledOver(string algorithm)
    {
        RequireSupport(algorithm);
        _oldCa = X509CertificateLoader.LoadCertificate(_profile.CertificateChain[0].RawData);
        var replacement = CreateProfile(algorithm);
        _profile.RollOver(replacement.CertificateChain[0], replacement.PrivateKey);
        foreach (var certificate in replacement.CertificateChain)
        {
            certificate.Dispose();
        }
    }

    [Then("the interoperability rollover certificates verify under their respective issuers")]
    public void ThenRolloverVerifies()
    {
        Assert.Equal(4, _profile.PublishedCertificateChain.Count);
        var current = _profile.CertificateChain[0];
        VerifyChain(_profile.PublishedCertificateChain[2], current);
        VerifyChain(_profile.PublishedCertificateChain[3], _oldCa!);
        Assert.Equal(current.PublicKey.ExportSubjectPublicKeyInfo(), _profile.PrivateKey.ExportSubjectPublicKeyInfo());
    }

    private static void RequireSupport(string algorithm)
    {
        if (algorithm is not ("RSA" or "ECDSA"))
        {
            var supported = CaKeyOperations.IsPostQuantumSupported(algorithm);
            if (Environment.GetEnvironmentVariable("OPENCERT_REQUIRE_PQ") == "1")
            {
                Assert.True(supported, $"The required native provider for {algorithm} is unavailable.");
            }
            else
            {
                Assert.SkipUnless(supported, $"{algorithm} requires a native PQ-capable provider (OpenSSL 3.5+).");
            }
        }
    }

    private static IDisposable CreateKey(string algorithm) => algorithm switch
    {
        "RSA" => RSA.Create(3072),
        "ECDSA" => ECDsa.Create(ECCurve.NamedCurves.nistP256),
        _ => algorithm.GeneratePostQuantumKey()
    };

    private static void AssertNativeKey(string algorithm, IDisposable key)
    {
        switch (algorithm)
        {
            case "RSA":
                Assert.IsAssignableFrom<RSA>(key);
                break;
            case "ECDSA":
                Assert.IsAssignableFrom<ECDsa>(key);
                break;
            default:
                if (algorithm.StartsWith("ML-DSA-", StringComparison.Ordinal))
                {
                    Assert.Equal(algorithm, Assert.IsAssignableFrom<MLDsa>(key).Algorithm.Name);
                }
                else
                {
                    Assert.Equal(algorithm, Assert.IsAssignableFrom<SlhDsa>(key).Algorithm.Name);
                }

                break;
        }
    }

    private static CaProfile CreateProfile(string algorithm)
    {
        if (algorithm is not ("RSA" or "ECDSA"))
        {
            return CertificateAuthority.CreateSelfSignedPostQuantum(
                "interop", new X500DistinguishedName("CN=Interop CA"), TimeSpan.FromDays(365), algorithm);
        }

        var key = CreateKey(algorithm);
        var request = new X500DistinguishedName("CN=Interop CA").CreateCertificateRequest(key);
        request.CertificateExtensions.Add(new X509BasicConstraintsExtension(true, false, 0, true));
        request.CertificateExtensions.Add(new X509KeyUsageExtension(
            X509KeyUsageFlags.KeyCertSign | X509KeyUsageFlags.CrlSign, true));
        request.CertificateExtensions.Add(new X509SubjectKeyIdentifierExtension(request.PublicKey, false));
        return new CaProfile
        {
            Name = "interop",
            PrivateKey = key,
            CertificateChain =
                [request.CreateSelfSigned(DateTimeOffset.UtcNow.AddDays(-1), DateTimeOffset.UtcNow.AddYears(1))],
            CertificateValidity = TimeSpan.FromDays(30)
        };
    }

    private static void VerifyChain(X509Certificate2 certificate, X509Certificate2 issuer)
    {
        using var chain = new X509Chain();
        chain.ChainPolicy.TrustMode = X509ChainTrustMode.CustomRootTrust;
        chain.ChainPolicy.CustomTrustStore.Add(issuer);
        chain.ChainPolicy.RevocationMode = X509RevocationMode.NoCheck;
        chain.ChainPolicy.DisableCertificateDownloads = true;
        Assert.True(chain.Build(certificate), string.Join("; ", chain.ChainStatus.Select(s => s.StatusInformation)));
    }

    private static void VerifyPureSignature(X509Certificate2 certificate, IDisposable key)
    {
        var sequence = new AsnReader(certificate.RawData, AsnEncodingRules.DER).ReadSequence();
        var tbs = sequence.ReadEncodedValue().ToArray();
        var algorithm = sequence.ReadSequence();
        Assert.Equal(Oids.GetSignatureAlgorithmOid(default, key), algorithm.ReadObjectIdentifier());
        algorithm.ThrowIfNotEmpty();
        var signature = sequence.ReadBitString(out var unusedBits);
        Assert.Equal(0, unusedBits);
        Assert.True(key.VerifySignature(tbs, signature, default));
        tbs[^1] ^= 1;
        Assert.False(key.VerifySignature(tbs, signature, default));
    }

    public void Dispose()
    {
        foreach (var certificate in _issued)
        {
            certificate.Dispose();
        }

        _reenrolled?.Dispose();
        _subjectKey?.Dispose();
        _oldCa?.Dispose();
        _authority?.Dispose();
        _storeServices?.Dispose();
    }

    private sealed class RejectInvalidChain : IValidateX509Chains
    {
        public Task<bool> Validate(X509Chain chain, CancellationToken cancellationToken = default) =>
            Task.FromResult(false);
    }

    private sealed class InteropTransformer(IDisposable key) : ITransformCertificateRequests
    {
        public uint TransformationOrder => 100;

        public Task<TransformResult> Transform(TransformContext context, CancellationToken cancellationToken = default)
        {
            var request = new X500DistinguishedName("CN=transformed.example").CreateCertificateRequest(key);
            var san = new SubjectAlternativeNameBuilder();
            san.AddDnsName("transformed.example");
            request.CertificateExtensions.Add(san.Build());
            request.CertificateExtensions.Add(new X509Extension("1.2.3.4", [0x05, 0x00], false));
            return Task.FromResult(TransformResult.Passed(context.RequestId, request));
        }
    }
}
