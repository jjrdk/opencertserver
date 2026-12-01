namespace OpenCertServer.Ca.Tests;

using System;
using System.IO;
using System.Linq;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Threading.Tasks;
using Microsoft.Extensions.Logging.Abstractions;
using OpenCertServer.Ca.Utils.Ca;
using Utils.X509Extensions;
using Xunit;

public sealed class X509CertificateTests : IDisposable
{
    private readonly CertificateAuthority _ca;
    private readonly RSA _rsa = RSA.Create();

    public X509CertificateTests()
    {
        var profile = CertificateAuthority.CreateSelfSignedRsa(
            "default",
            new X500DistinguishedName("CN=Test"),
            TimeSpan.FromHours(1));
        _ca = new CertificateAuthority(
            new StaticCaConfiguration(
                new CaProfileSet("default", profile),
                ["test"],
                [],
                []),
            new InMemoryCertificateStore(),
            new ValidateAll(),
            new RandomNumberCertificateIdGenerator(),
            new NullLogger<CertificateAuthority>());
    }

    [Fact]
    public async Task CanWritePublicKey()
    {
        using var rsa = RSA.Create();
        var cert = await _ca.SignCertificateRequest(
            new CertificateRequest(
                new X500DistinguishedName("CN=Someone"),
                rsa,
                HashAlgorithmName.SHA256,
                RSASignaturePadding.Pss)
            {
                CertificateExtensions = { new X509KeyUsageExtension(X509KeyUsageFlags.DigitalSignature, false) }
            },
            cancellationToken: TestContext.Current.CancellationToken) as SignCertificateResponse.Success;
        using var ms = new MemoryStream();
        var key = cert!.Certificate.GetRSAPublicKey()!;

        Assert.Equal(rsa.ExportRSAPublicKey(), key.ExportRSAPublicKey());
    }

    [Fact]
    public async Task CanWritePfx()
    {
        var cert = await _ca.SignCertificateRequest(
            new CertificateRequest(
                new X500DistinguishedName("CN=Someone"),
                _rsa,
                HashAlgorithmName.SHA256,
                RSASignaturePadding.Pss)
            {
                CertificateExtensions =
                {
                    new X509KeyUsageExtension(X509KeyUsageFlags.DigitalSignature, false)
                }
            },
            cancellationToken: TestContext.Current.CancellationToken) as SignCertificateResponse.Success;
        var ms = new MemoryStream();
        await using var ms1 = ms.ConfigureAwait(false);
        await cert!.Certificate.WritePfx(ms, TestContext.Current.CancellationToken);

        var newCert = X509CertificateLoader.LoadPkcs12(ms.ToArray(), null);
        Assert.NotNull(newCert.PublicKey);
    }

    [Fact]
    public async Task WhenCertificateRequestIncludesSanThenIncludesInCertificate()
    {
        var builder = new SubjectAlternativeNameBuilder();
        builder.AddDnsName("http://localhost");
        var cert = await _ca.SignCertificateRequest(
            new CertificateRequest(
                new X500DistinguishedName("CN=Someone"),
                _rsa,
                HashAlgorithmName.SHA256,
                RSASignaturePadding.Pss)
            {
                CertificateExtensions =
                {
                    new X509KeyUsageExtension(X509KeyUsageFlags.DigitalSignature, false), builder.Build(true)
                }
            },
            cancellationToken: TestContext.Current.CancellationToken) as SignCertificateResponse.Success;

        var ms = new MemoryStream();
        await using var ms1 = ms.ConfigureAwait(false);
        var san = cert!.Certificate.Extensions
            .FirstOrDefault(e => e.Oid!.Value == "2.5.29.17");

        Assert.NotNull(san);
    }

    /// <inheritdoc />
    public void Dispose()
    {
        GC.SuppressFinalize(this);
        _ca.Dispose();
        _rsa.Dispose();
    }

    ~X509CertificateTests()
    {
        Dispose();
    }
}
