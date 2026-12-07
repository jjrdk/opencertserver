using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using OpenCertServer.Ca.Utils;
using OpenCertServer.Ca.Utils.Ca;
using Reqnroll;
using Xunit;

namespace OpenCertServer.Ca.Tests.Steps;

[Binding]
public sealed class CsrExtensionValidationSteps : IDisposable
{
    private readonly ECDsa _key = ECDsa.Create();
    private CertificateRequest _request = null!;
    private bool _fixedContent;
    private bool _reenrolling;
    private ValidationResult _result;

    [Given("""^a CSR extension validation request with "([^"]+)"$""")]
    public void GivenRequest(string extension)
    {
        _request = new CertificateRequest("CN=example.test", _key, HashAlgorithmName.SHA256);
        switch (extension)
        {
            case "none":
                break;
            case "allowed SAN":
                var san = new SubjectAlternativeNameBuilder();
                san.AddDnsName("example.test");
                _request.CertificateExtensions.Add(san.Build());
                break;
            case "unknown":
                _request.CertificateExtensions.Add(new X509Extension("1.2.3.4", [0x05, 0x00], false));
                break;
            case "CA true":
                _request.CertificateExtensions.Add(new X509BasicConstraintsExtension(true, false, 0, true));
                break;
            case "basic constraints":
                _request.CertificateExtensions.Add(new X509BasicConstraintsExtension(false, false, 0, true));
                break;
            case "noncritical leaf constraints":
                _request.CertificateExtensions.Add(new X509BasicConstraintsExtension(false, false, 0, false));
                break;
            case "leaf path length":
                _request.CertificateExtensions.Add(new X509BasicConstraintsExtension(false, true, 0, true));
                break;
            case "malformed constraints":
                _request.CertificateExtensions.Add(new X509Extension(Oids.BasicConstraints2, [0x30, 0x01, 0x00], false));
                break;
            case "disallowed key usage":
                _request.CertificateExtensions.Add(new X509KeyUsageExtension(X509KeyUsageFlags.DigitalSignature, true));
                break;
            case "managed SKI":
                _request.CertificateExtensions.Add(new X509SubjectKeyIdentifierExtension("01020304", false));
                break;
            default:
                throw new ArgumentOutOfRangeException(nameof(extension), extension, "Unknown CSR extension.");
        }
    }

    [Given("the profile fixes usages and certificate policies")]
    public void GivenFixedContent() => _fixedContent = true;

    [Given("the request re-enrolls from a certificate with a CA-generated leaf constraint")]
    public void GivenReenrollment() => _reenrolling = true;

    [When("the CA enriches and validates the CSR extensions")]
    public async Task WhenValidating()
    {
        var original = new CertificateRequestSnapshot(_request);
        var profile = CertificateAuthority.CreateSelfSignedEcdsa(
            "default", new X500DistinguishedName("CN=issuer"), TimeSpan.FromDays(1));
        if (_fixedContent)
        {
            profile = profile with
            {
                AllowedCsrExtensions = [Oids.SubjectAltName],
                KeyUsage = X509KeyUsageFlags.DigitalSignature,
                ExtendedKeyUsages = ["1.3.6.1.5.5.7.3.2"],
                CertificatePolicies = ["1.2.3.4"]
            };
        }

        using var profiles = new CaProfileSet("default", profile);
        var configuration = new StaticCaConfiguration(profiles,
            ["http://example.test/ocsp"], ["http://example.test/crl"], ["http://example.test/issuer"]);
        var id = new byte[] { 1 };
        await new CleanCsrTransformer(profiles, configuration)
            .Transform(new TransformContext(id, _request, "default", null), CancellationToken.None);
        Assert.Contains(_request.CertificateExtensions, e => e.Oid?.Value == Oids.AuthorityInformationAccess);
        Assert.Contains(_request.CertificateExtensions, e => e.Oid?.Value == Oids.CrlDistributionPoints);
        var previousRequest = new CertificateRequest("CN=example.test", _key, HashAlgorithmName.SHA256);
        previousRequest.CertificateExtensions.Add(new X509BasicConstraintsExtension(false, false, 0, true));
        using var previous = _reenrolling
            ? previousRequest.CreateSelfSigned(DateTimeOffset.UtcNow.AddDays(-1), DateTimeOffset.UtcNow.AddDays(1))
            : null;
        _result = await new DisallowedCsrExtensionsValidator(profiles)
            .Validate(new PreIssuingContext(id, _request, original, "default", null, previous));
    }

    [Then("""^CSR extension validation is "([^"]+)"$""")]
    public void ThenValidation(string outcome)
    {
        Assert.Equal(outcome switch
        {
            "accepted" => ValidationOutcome.Passed,
            "rejected" => ValidationOutcome.Rejected,
            _ => throw new ArgumentOutOfRangeException(nameof(outcome), outcome, "Unknown validation outcome.")
        }, _result.Outcome);
    }

    public void Dispose() => _key.Dispose();
}
