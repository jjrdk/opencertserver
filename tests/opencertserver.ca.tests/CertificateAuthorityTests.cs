namespace OpenCertServer.Ca.Tests;

using System;
using System.Diagnostics;
using System.Collections.Generic;
using System.Diagnostics.Metrics;
using System.Linq;
using System.Security.Claims;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using Microsoft.Extensions.Logging.Abstractions;
using OpenCertServer.Ca.Utils.Ca;
using Utils;
using Xunit;

public sealed class CertificateAuthorityTests : IDisposable
{
    private readonly ICertificateAuthority _authority;

    public CertificateAuthorityTests()
    {
        var ecdsa = ECDsa.Create();
        var ecdsaReq = new CertificateRequest("CN=Test Server", ecdsa, HashAlgorithmName.SHA256);
        ecdsaReq.CertificateExtensions.Add(new X509BasicConstraintsExtension(true, false, 0, false));
        ecdsaReq.CertificateExtensions.Add(new X509SubjectKeyIdentifierExtension(new PublicKey(ecdsa),
            X509SubjectKeyIdentifierHashAlgorithm.Sha256, false));
        var ecdsaCert = ecdsaReq.CreateSelfSigned(
            DateTimeOffset.UtcNow.Date,
            DateTimeOffset.UtcNow.Date.AddYears(1));
        var rsa = RSA.Create(4096);
        var rsaReq = new CertificateRequest(
            "CN=Test Server",
            rsa,
            HashAlgorithmName.SHA256,
            RSASignaturePadding.Pss);
        rsaReq.CertificateExtensions.Add(new X509BasicConstraintsExtension(true, false, 0, false));
        rsaReq.CertificateExtensions.Add(new X509SubjectKeyIdentifierExtension(new PublicKey(rsa),
            X509SubjectKeyIdentifierHashAlgorithm.Sha256, false));
        var rsaCert = rsaReq.CreateSelfSigned(
            DateTimeOffset.UtcNow.Date,
            DateTimeOffset.UtcNow.Date.AddYears(1));
        var caProfileSet = new CaProfileSet(
            "rsa",
            new CaProfile
            {
                CertificateChain = [X509Certificate2.CreateFromPem(rsaCert.ExportCertificatePem())],
                Name = "rsa",
                CertificateValidity = TimeSpan.FromDays(90),
                PrivateKey = rsa
            },
            new CaProfile
            {
                CertificateChain = [X509Certificate2.CreateFromPem(ecdsaCert.ExportCertificatePem())],
                Name = "ecdsa",
                CertificateValidity = TimeSpan.FromDays(90),
                PrivateKey = ecdsa
            }
        );
        var store = new InMemoryCertificateStore();
        _authority = new CertificateAuthority(
            new StaticCaConfiguration(
                caProfileSet,
                ["test"],
                [],
                []),
            store,
            new ValidateAll(),
            new RandomNumberCertificateIdGenerator(),
            new NullLogger<CertificateAuthority>(),
            null,
            new CaExtensionValidation(caProfileSet, NullLogger<CaExtensionValidation>.Instance),
            new DistinguishedNameValidation(NullLogger<DistinguishedNameValidation>.Instance),
            new OwnCertificateValidation(caProfileSet, store, NullLogger<OwnCertificateValidation>.Instance),
            new KeyCrlSignatureValidation(caProfileSet, NullLogger<KeyCrlSignatureValidation>.Instance)
        );
    }

    [Fact]
    public async Task CanSerializeCertificateRequest()
    {
        using var rsa = RSA.Create(2048);

        var req = CreateCertificateRequest(rsa);
        var bytes = req.CreateSigningRequest();
        var cert =
            await _authority.SignCertificateRequestPem(
                PemEncoding.WriteString("CERTIFICATE REQUEST", bytes),
                cancellationToken: TestContext.Current.CancellationToken) as SignCertificateResponse.Success;

        Assert.Equal(GetParts(req.SubjectName), GetParts(cert!.Certificate.SubjectName));
        return;

        static IEnumerable<string> GetParts(X500DistinguishedName name)
        {
            return name.Name.Split(',').Select(x => x.Trim()).OrderBy(x => x, StringComparer.Ordinal);
        }
    }

    [Fact]
    public async Task CoreTelemetryContainsOnlyFixedOperationNames()
    {
        var instruments = new HashSet<string>(StringComparer.Ordinal);
        var metricTags = new List<KeyValuePair<string, string?>>();
        var activities = new List<Activity>();
        var collecting = new AsyncLocal<bool>();
        var telemetryLock = new object();
        var meterListener = new MeterListener
        {
            InstrumentPublished = (instrument, listener) =>
            {
                if (instrument.Meter.Name == "opencertserver.ca.core")
                {
                    listener.EnableMeasurementEvents(instrument);
                }
            }
        };
        using var _ = meterListener;
        meterListener.SetMeasurementEventCallback<long>((instrument, _, tags, _) =>
        {
            if (!collecting.Value)
            {
                return;
            }

            lock (telemetryLock)
            {
                instruments.Add(instrument.Name);
                foreach (var tag in tags)
                {
                    metricTags.Add(new KeyValuePair<string, string?>(tag.Key, tag.Value?.ToString()));
                }
            }
        });
        meterListener.SetMeasurementEventCallback<double>((instrument, _, tags, _) =>
        {
            if (!collecting.Value)
            {
                return;
            }

            lock (telemetryLock)
            {
                instruments.Add(instrument.Name);
                foreach (var tag in tags)
                {
                    metricTags.Add(new KeyValuePair<string, string?>(tag.Key, tag.Value?.ToString()));
                }
            }
        });
        meterListener.Start();

        using var activityListener = new ActivityListener
        {
            ShouldListenTo = source => source.Name == "opencertserver.ca.core",
            Sample = static (ref _) =>
                ActivitySamplingResult.AllDataAndRecorded,
            ActivityStopped = activity =>
            {
                if (collecting.Value)
                {
                    lock (telemetryLock)
                    {
                        activities.Add(activity);
                    }
                }
            }
        };
        ActivitySource.AddActivityListener(activityListener);

        var startOtherTelemetry = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        var otherTelemetry = Task.Run(async () =>
        {
            await startOtherTelemetry.Task;
            using var meter = new Meter("opencertserver.ca.core");
            using var source = new ActivitySource("opencertserver.ca.core");
            var counter = meter.CreateCounter<long>("other.operations");
            var duration = meter.CreateHistogram<double>("other.duration");
            for (var i = 0; i < 100; i++)
            {
                counter.Add(1, new KeyValuePair<string, object?>("other", "value"));
                duration.Record(1, new KeyValuePair<string, object?>("other", "value"));
                using var activity = source.StartActivity("other.operation");
                activity?.SetTag("other", "value");
                await Task.Yield();
            }
        }, TestContext.Current.CancellationToken);

        using var rsa = RSA.Create(2048);
        var request = CreateCertificateRequest(rsa);
        SignCertificateResponse result;
        collecting.Value = true;
        try
        {
            startOtherTelemetry.SetResult();
            result = await _authority.SignCertificateRequestPem(
                request.ToPkcs10Pem(),
                cancellationToken: TestContext.Current.CancellationToken);
            await otherTelemetry;
        }
        finally
        {
            collecting.Value = false;
        }

        Assert.IsType<SignCertificateResponse.Success>(result);
        Assert.Contains(activities, activity => activity.OperationName == "sign_certificate_pem");
        Assert.Contains(activities, activity => activity.OperationName == "sign_certificate");
        Assert.DoesNotContain(activities, activity => activity.OperationName == "other.operation");
        Assert.DoesNotContain("other.operations", instruments);
        Assert.All(activities, activity => Assert.Empty(activity.TagObjects));
        Assert.NotEmpty(metricTags);
        Assert.Contains("opencertserver.ca.core.operations", instruments);
        Assert.Contains("opencertserver.ca.core.successes", instruments);
        Assert.Contains("opencertserver.ca.core.duration", instruments);
        Assert.All(metricTags, tag => Assert.Equal("operation", tag.Key));
        Assert.DoesNotContain(metricTags, tag => tag.Value?.Contains("Test Server", StringComparison.Ordinal) == true);
    }

    [Fact]
    public async Task CanCreateStringCertificateRequest()
    {
        using var rsa = RSA.Create(2048);

        var req = CreateCertificateRequest(rsa);
        var b64 = req.ToPkcs10Pem();
        var cert =
            await _authority.SignCertificateRequestPem(b64, cancellationToken: TestContext.Current.CancellationToken) as
                SignCertificateResponse.Success;

        Assert.Equal(
            string.Join("",
                req.SubjectName.Format(true).Split(Environment.NewLine, StringSplitOptions.RemoveEmptyEntries)
                    .OrderBy(x => x, StringComparer.Ordinal)),
            string.Join("",
                cert!.Certificate.SubjectName.Format(true)
                    .Split(Environment.NewLine, StringSplitOptions.RemoveEmptyEntries)
                    .OrderBy(x => x, StringComparer.Ordinal)));
    }

    [Fact]
    public async Task IssuedCertificateHasAuthorityKeyIdentifierOfIssuer()
    {
        using var rsa = RSA.Create(2048);

        var req = CreateCertificateRequest(rsa);
        var response =
            await _authority.SignCertificateRequestPem(
                req.ToPkcs10Pem(),
                cancellationToken: TestContext.Current.CancellationToken) as SignCertificateResponse.Success;

        var issued = response!.Certificate;
        var issuer = response.Issuers[0];

        var aki = issued.Extensions.OfType<X509AuthorityKeyIdentifierExtension>().Single();
        var ski = issuer.Extensions.OfType<X509SubjectKeyIdentifierExtension>().Single();

        Assert.NotNull(aki.KeyIdentifier);
        Assert.Equal(
            Convert.ToHexString(ski.SubjectKeyIdentifierBytes.Span),
            Convert.ToHexString(aki.KeyIdentifier!.Value.Span));
    }

    [Fact]
    public async Task IssuedCertificateChainsToIssuer()
    {
        using var rsa = RSA.Create(2048);

        var req = CreateCertificateRequest(rsa);
        var response =
            await _authority.SignCertificateRequestPem(
                req.ToPkcs10Pem(),
                cancellationToken: TestContext.Current.CancellationToken) as SignCertificateResponse.Success;

        using var chain = new X509Chain();
        chain.ChainPolicy.TrustMode = X509ChainTrustMode.CustomRootTrust;
        chain.ChainPolicy.RevocationMode = X509RevocationMode.NoCheck;
        chain.ChainPolicy.VerificationFlags = X509VerificationFlags.IgnoreNotTimeValid;
        chain.ChainPolicy.CustomTrustStore.AddRange(response!.Issuers);

        var built = chain.Build(response.Certificate);

        Assert.True(
            built,
            string.Join(", ", chain.ChainStatus.Select(s => s.StatusInformation.Trim())));
    }

    [Fact]
    public async Task CsrWithCaTrueIsRejected()
    {
        using var rsa = RSA.Create(2048);
        var req = new CertificateRequest("CN=Evil CA", rsa, HashAlgorithmName.SHA256, RSASignaturePadding.Pss);
        req.CertificateExtensions.Add(new X509BasicConstraintsExtension(true, false, 0, true));

        var response = await _authority.SignCertificateRequestPem(
            req.ToPkcs10Pem(),
            cancellationToken: TestContext.Current.CancellationToken);

        Assert.IsType<SignCertificateResponse.Error>(response);
    }

    [Fact]
    public async Task CsrWithKeyCertSignIsRejected()
    {
        using var rsa = RSA.Create(2048);
        var req = new CertificateRequest("CN=Evil CA", rsa, HashAlgorithmName.SHA256, RSASignaturePadding.Pss);
        req.CertificateExtensions.Add(
            new X509KeyUsageExtension(X509KeyUsageFlags.KeyCertSign | X509KeyUsageFlags.DigitalSignature, true));

        var response = await _authority.SignCertificateRequestPem(
            req.ToPkcs10Pem(),
            cancellationToken: TestContext.Current.CancellationToken);

        Assert.IsType<SignCertificateResponse.Error>(response);
    }

    [Fact]
    public async Task IssuedCertificateAlwaysHasBasicConstraintsLeafAndSkiRegardlessOfCsr()
    {
        using var rsa = RSA.Create(2048);
        var req = new CertificateRequest("CN=Test Leaf", rsa, HashAlgorithmName.SHA256, RSASignaturePadding.Pss);

        var response = await _authority.SignCertificateRequestPem(
            req.ToPkcs10Pem(),
            cancellationToken: TestContext.Current.CancellationToken) as SignCertificateResponse.Success;

        var issued = response!.Certificate;

        var bc = issued.Extensions.OfType<X509BasicConstraintsExtension>().SingleOrDefault();
        Assert.NotNull(bc);
        Assert.False(bc.CertificateAuthority);
        Assert.True(bc.Critical);

        var ski = issued.Extensions.OfType<X509SubjectKeyIdentifierExtension>().SingleOrDefault();
        Assert.NotNull(ski);
    }

    [Fact]
    public async Task ExtensionsNotInAllowedListAreDroppedFromIssuedCertificate()
    {
        using var rsa = RSA.Create(2048);
        var req = new CertificateRequest("CN=Test Leaf", rsa, HashAlgorithmName.SHA256, RSASignaturePadding.Pss);
        // Certificate policies (2.5.29.32) is not in the default allowed list
        req.CertificateExtensions.Add(
            new X509EnhancedKeyUsageExtension([new Oid("1.3.6.1.5.5.7.3.1")], false));
        req.CertificateExtensions.Add(
            new X509Extension(new Oid("2.5.29.32"), [0x30, 0x00], false));

        var response = await _authority.SignCertificateRequestPem(
            req.ToPkcs10Pem(),
            cancellationToken: TestContext.Current.CancellationToken) as SignCertificateResponse.Success;

        var issued = response!.Certificate;

        // EKU (2.5.29.37) is in the default allowed list — should be present
        Assert.NotNull(issued.Extensions["2.5.29.37"]);
        // Certificate policies (2.5.29.32) is not in the allowed list — should be absent
        Assert.Null(issued.Extensions["2.5.29.32"]);
    }

    [Fact]
    public async Task AuthenticatedSubjectValidationRejectsCsrWhenSanDoesNotMatchIdentity()
    {
        using var rsa = RSA.Create(2048);
        var req = new CertificateRequest("CN=Test Leaf", rsa, HashAlgorithmName.SHA256, RSASignaturePadding.Pss);
        var sanBuilder = new SubjectAlternativeNameBuilder();
        sanBuilder.AddDnsName("www.example.com");
        req.CertificateExtensions.Add(sanBuilder.Build());

        var validator = new AuthenticatedSubjectValidation(
            NullLogger<AuthenticatedSubjectValidation>.Instance,
            new AuthenticatedSubjectRequestValueConverter());

        var result = await validator.Validate(
            new PreIssuingContext(
                new ReadOnlyMemory<byte>([]),
                req,
                originalRequest: new CertificateRequestSnapshot(req),
                profile: null,
                requestor: new ClaimsIdentity([
                    new Claim(ClaimTypes.Name, "alice@example.com")
                ], "test")),
            TestContext.Current.CancellationToken);

        Assert.True(result.IsError);
        Assert.Contains("www.example.com", result.Reason!, StringComparison.OrdinalIgnoreCase);
    }

    [Fact]
    public async Task AuthenticatedSubjectValidationAcceptsCsrWhenUserPrincipalNameSanMatchesIdentity()
    {
        // Regression test: otherName (UPN) SAN entries, as issued by Intune/AD CS,
        // previously threw AsnContentException while parsing the SAN list and
        // surfaced as a generic CSR parse failure rather than being validated.
        // The CN is the identity's name as well: every name the request asserts is bound.
        using var rsa = RSA.Create(2048);
        var req = new CertificateRequest("CN=alice@example.com", rsa, HashAlgorithmName.SHA256,
            RSASignaturePadding.Pss);
        var sanBuilder = new SubjectAlternativeNameBuilder();
        sanBuilder.AddUserPrincipalName("alice@example.com");
        req.CertificateExtensions.Add(sanBuilder.Build());

        var validator = new AuthenticatedSubjectValidation(
            NullLogger<AuthenticatedSubjectValidation>.Instance,
            new AuthenticatedSubjectRequestValueConverter());

        var result = await validator.Validate(
            new PreIssuingContext(
                new ReadOnlyMemory<byte>([]),
                req,
                originalRequest: new CertificateRequestSnapshot(req),
                profile: null,
                requestor: new ClaimsIdentity([
                    new Claim(ClaimTypes.Name, "alice@example.com")
                ], "test")),
            TestContext.Current.CancellationToken);

        Assert.False(result.IsError);
    }

    [Fact]
    public async Task AuthenticatedSubjectValidationRejectsCsrWhenUserPrincipalNameSanDoesNotMatchIdentity()
    {
        using var rsa = RSA.Create(2048);
        var req = new CertificateRequest("CN=Test Leaf", rsa, HashAlgorithmName.SHA256, RSASignaturePadding.Pss);
        var sanBuilder = new SubjectAlternativeNameBuilder();
        sanBuilder.AddUserPrincipalName("bob@example.com");
        req.CertificateExtensions.Add(sanBuilder.Build());

        var validator = new AuthenticatedSubjectValidation(
            NullLogger<AuthenticatedSubjectValidation>.Instance,
            new AuthenticatedSubjectRequestValueConverter());

        var result = await validator.Validate(
            new PreIssuingContext(
                new ReadOnlyMemory<byte>([]),
                req,
                originalRequest: new CertificateRequestSnapshot(req),
                profile: null,
                requestor: new ClaimsIdentity([
                    new Claim(ClaimTypes.Name, "alice@example.com")
                ], "test")),
            TestContext.Current.CancellationToken);

        Assert.True(result.IsError);
        Assert.Contains("bob@example.com", result.Reason!, StringComparison.OrdinalIgnoreCase);
    }

    [Fact]
    public async Task AuthenticatedSubjectValidationRejectsCsrWithForeignRfc822NameNextToMatchingUserPrincipalNameSan()
    {
        // Mixed SAN: a foreign rfc822Name next to a matching UPN otherName is refused. A relying
        // party that authenticates by e-mail address (S/MIME, an EAP identity) would accept the
        // certificate as that address, whatever the UPN next to it says - so every name the
        // request asserts has to be the requestor's, not just one of them.
        using var rsa = RSA.Create(2048);
        var req = new CertificateRequest("CN=alice@example.com", rsa, HashAlgorithmName.SHA256,
            RSASignaturePadding.Pss);
        var sanBuilder = new SubjectAlternativeNameBuilder();
        sanBuilder.AddEmailAddress("no-reply@other-domain.example");
        sanBuilder.AddUserPrincipalName("alice@example.com");
        req.CertificateExtensions.Add(sanBuilder.Build());

        var validator = new AuthenticatedSubjectValidation(
            NullLogger<AuthenticatedSubjectValidation>.Instance,
            new AuthenticatedSubjectRequestValueConverter());

        var result = await validator.Validate(
            new PreIssuingContext(
                new ReadOnlyMemory<byte>([]),
                req,
                originalRequest: new CertificateRequestSnapshot(req),
                profile: null,
                requestor: new ClaimsIdentity([
                    new Claim(ClaimTypes.Name, "alice@example.com")
                ], "test")),
            TestContext.Current.CancellationToken);

        Assert.True(result.IsError);
        Assert.Contains("no-reply@other-domain.example", result.Reason!, StringComparison.OrdinalIgnoreCase);
    }

    [Fact]
    public async Task AuthenticatedSubjectValidationIsNoOpWhenRequestorHasNoNameClaimAndSanHasUserPrincipalName()
    {
        // An authenticated identity with no ClaimTypes.Name claim means subject
        // binding is not enforced, regardless of SAN content (including otherName).
        using var rsa = RSA.Create(2048);
        var req = new CertificateRequest("CN=Test Leaf", rsa, HashAlgorithmName.SHA256, RSASignaturePadding.Pss);
        var sanBuilder = new SubjectAlternativeNameBuilder();
        sanBuilder.AddUserPrincipalName("alice@example.com");
        req.CertificateExtensions.Add(sanBuilder.Build());

        var validator = new AuthenticatedSubjectValidation(
            NullLogger<AuthenticatedSubjectValidation>.Instance,
            new AuthenticatedSubjectRequestValueConverter());

        var result = await validator.Validate(
            new PreIssuingContext(
                new ReadOnlyMemory<byte>([]),
                req,
                originalRequest: new CertificateRequestSnapshot(req),
                profile: null,
                requestor: new ClaimsIdentity([], "test")),
            TestContext.Current.CancellationToken);

        Assert.False(result.IsError);
    }

    [Fact]
    public async Task ProfileWithCaExtensionsAllowedCanIssueCaCertificate()
    {
        using var rsa = RSA.Create(3072);
        var caReq = new CertificateRequest(
            "CN=Intermediate CA",
            rsa,
            HashAlgorithmName.SHA256,
            RSASignaturePadding.Pss);
        caReq.CertificateExtensions.Add(new X509BasicConstraintsExtension(true, false, 0, true));
        caReq.CertificateExtensions.Add(
            new X509KeyUsageExtension(X509KeyUsageFlags.KeyCertSign | X509KeyUsageFlags.CrlSign, true));

        // Build a fresh authority whose default "rsa" profile permits CA extension copying.
        using var issuerRsa = RSA.Create(4096);
        var issuerReq = new CertificateRequest(
            "CN=Issuing CA",
            issuerRsa,
            HashAlgorithmName.SHA256,
            RSASignaturePadding.Pss);
        issuerReq.CertificateExtensions.Add(new X509BasicConstraintsExtension(true, false, 0, true));
        issuerReq.CertificateExtensions.Add(new X509SubjectKeyIdentifierExtension(issuerReq.PublicKey, false));
        var issuerCert = issuerReq.CreateSelfSigned(DateTimeOffset.UtcNow.Date, DateTimeOffset.UtcNow.Date.AddYears(5));

        using var authority = new CertificateAuthority(
            new StaticCaConfiguration(
                new CaProfileSet(
                    "rsa",
                    new CaProfile
                    {
                        Name = "rsa",
                        PrivateKey = issuerRsa,
                        CertificateChain = [X509Certificate2.CreateFromPem(issuerCert.ExportCertificatePem())],
                        CertificateValidity = TimeSpan.FromDays(90),
                        // Allow basicConstraints and keyUsage to enable CA issuance
                        AllowedCsrExtensions = [Oids.SubjectAltName, Oids.EnhancedKeyUsage, Oids.BasicConstraints2, Oids.KeyUsage]
                    }),
                [],
                [],
                []),
            new InMemoryCertificateStore(),
            new ValidateAll(),
            new RandomNumberCertificateIdGenerator(),
            new NullLogger<CertificateAuthority>());

        var response = await authority.SignCertificateRequestPem(
            caReq.ToPkcs10Pem(),
            cancellationToken: TestContext.Current.CancellationToken) as SignCertificateResponse.Success;

        Assert.NotNull(response);
        var bc = response.Certificate.Extensions.OfType<X509BasicConstraintsExtension>().Single();
        Assert.True(bc.CertificateAuthority);
        var ku = response.Certificate.Extensions.OfType<X509KeyUsageExtension>().Single();
        Assert.True((ku.KeyUsages & X509KeyUsageFlags.KeyCertSign) != 0);
    }

    [Theory]
    [InlineData(false)]
    [InlineData(null)]
    public async Task ProfileWithCaExtensionsAllowedRejectsKeyCertSignWithoutCaTrue(bool? ca)
    {
        using var rsa = RSA.Create(2048);
        var req = new CertificateRequest("CN=Not A CA", rsa, HashAlgorithmName.SHA256, RSASignaturePadding.Pss);
        if (ca.HasValue)
        {
            req.CertificateExtensions.Add(new X509BasicConstraintsExtension(ca.Value, false, 0, true));
        }

        req.CertificateExtensions.Add(
            new X509KeyUsageExtension(X509KeyUsageFlags.KeyCertSign | X509KeyUsageFlags.DigitalSignature, true));

        using var issuerRsa = RSA.Create(3072);
        using var authority = CreateCaEnabledAuthority(issuerRsa);

        var response = await authority.SignCertificateRequestPem(
            req.ToPkcs10Pem(),
            cancellationToken: TestContext.Current.CancellationToken);

        Assert.IsType<SignCertificateResponse.Error>(response);
    }

    [Fact]
    public async Task ProfileWithCaExtensionsAllowedAcceptsCrlSignWithoutCaTrue()
    {
        using var rsa = RSA.Create(2048);
        var req = new CertificateRequest("CN=Indirect CRL Issuer", rsa, HashAlgorithmName.SHA256,
            RSASignaturePadding.Pss);
        req.CertificateExtensions.Add(new X509KeyUsageExtension(X509KeyUsageFlags.CrlSign, true));

        using var issuerRsa = RSA.Create(3072);
        using var authority = CreateCaEnabledAuthority(issuerRsa);

        var response = await authority.SignCertificateRequestPem(
            req.ToPkcs10Pem(),
            cancellationToken: TestContext.Current.CancellationToken) as SignCertificateResponse.Success;

        Assert.NotNull(response);
        Assert.False(response.Certificate.Extensions.OfType<X509BasicConstraintsExtension>().Single()
            .CertificateAuthority);
        var ku = response.Certificate.Extensions.OfType<X509KeyUsageExtension>().Single();
        Assert.Equal(X509KeyUsageFlags.CrlSign, ku.KeyUsages);
    }

    // #96: OwnCertificateValidation accepted reenrollingFrom when only the issuer *name* matched
    // one of the profile's certificates. Any self-signed certificate can carry that name.
    [Fact]
    public async Task ReenrollmentWithCertificateFromThisCaIsAccepted()
    {
        using var rsa = RSA.Create(2048);
        var previous = await _authority.SignCertificateRequest(
            CreateCertificateRequest(rsa),
            cancellationToken: TestContext.Current.CancellationToken) as SignCertificateResponse.Success;
        Assert.NotNull(previous);

        using var next = RSA.Create(2048);
        var renewed = await _authority.SignCertificateRequest(
            CreateCertificateRequest(next),
            reenrollingFrom: previous.Certificate,
            cancellationToken: TestContext.Current.CancellationToken);

        Assert.IsType<SignCertificateResponse.Success>(renewed);
    }

    [Theory]
    [InlineData("SHA384")]
    [InlineData("SHA512")]
    public async Task ReenrollmentWithRsaPssSha384OrSha512SignatureIsAccepted(string hashName)
    {
        var hashAlgorithm = hashName switch
        {
            "SHA384" => HashAlgorithmName.SHA384,
            "SHA512" => HashAlgorithmName.SHA512,
            _ => throw new ArgumentOutOfRangeException(nameof(hashName))
        };
        using var issuerKey = RSA.Create(2048);
        var issuerRequest = new CertificateRequest(
            "CN=Issuer",
            issuerKey,
            HashAlgorithmName.SHA256,
            RSASignaturePadding.Pss);
        using var issuerCertificate = issuerRequest.CreateSelfSigned(
            DateTimeOffset.UtcNow.AddDays(-1),
            DateTimeOffset.UtcNow.AddYears(1));
        var caCertificate = X509Certificate2.CreateFromPem(issuerCertificate.ExportCertificatePem());
        var profiles = new CaProfileSet(
            "rsa",
            new CaProfile
            {
                Name = "rsa",
                PrivateKey = issuerKey,
                CertificateChain = [caCertificate],
                CertificateValidity = TimeSpan.FromDays(90)
            });
        var store = new InMemoryCertificateStore();
        var validator = new OwnCertificateValidation(
            profiles,
            store,
            NullLogger<OwnCertificateValidation>.Instance);

        using var leafKey = RSA.Create(2048);
        var leafRequest = new CertificateRequest(
            "CN=Previous",
            leafKey,
            hashAlgorithm,
            RSASignaturePadding.Pss);
        using var previous = leafRequest.Create(
            issuerCertificate.SubjectName,
            X509SignatureGenerator.CreateForRSA(issuerKey, RSASignaturePadding.Pss),
            DateTimeOffset.UtcNow.AddDays(-1),
            DateTimeOffset.UtcNow.AddDays(30),
            RandomNumberGenerator.GetBytes(16));
        await store.AddCertificate(previous, "rsa", TestContext.Current.CancellationToken);
        using var nextKey = RSA.Create(2048);
        var nextRequest = CreateCertificateRequest(nextKey);

        var error = await validator.Validate(
            new PreIssuingContext(
                new ReadOnlyMemory<byte>([]),
                request: nextRequest,
                originalRequest: new CertificateRequestSnapshot(nextRequest),
                profile: "rsa",
                reenrollingFrom: previous,
                requestor: null),
            TestContext.Current.CancellationToken);

        Assert.False(error.IsError);
    }

    [Fact]
    public async Task ReenrollmentWithCertificateFromLookAlikeCaIsRejected()
    {
        // Same name as the "rsa" profile's CA, different key.
        using var lookAlikeKey = RSA.Create(2048);
        var lookAlikeReq = new CertificateRequest(
            "CN=Test Server",
            lookAlikeKey,
            HashAlgorithmName.SHA256,
            RSASignaturePadding.Pss);
        lookAlikeReq.CertificateExtensions.Add(new X509BasicConstraintsExtension(true, false, 0, true));
        using var lookAlikeCa = lookAlikeReq.CreateSelfSigned(
            DateTimeOffset.UtcNow.Date.AddDays(-1),
            DateTimeOffset.UtcNow.Date.AddYears(1));
        using var leafKey = RSA.Create(2048);
        using var previous = CreateCertificateRequest(leafKey).Create(
            lookAlikeCa,
            DateTimeOffset.UtcNow.Date.AddDays(-1),
            DateTimeOffset.UtcNow.Date.AddDays(30),
            RandomNumberGenerator.GetBytes(16));
        Assert.Equal("CN=Test Server", previous.IssuerName.Name);

        using var next = RSA.Create(2048);
        var renewed = await _authority.SignCertificateRequest(
            CreateCertificateRequest(next),
            reenrollingFrom: previous,
            cancellationToken: TestContext.Current.CancellationToken);

        var error = Assert.IsType<SignCertificateResponse.Error>(renewed);
        Assert.Contains("Re-enrollment certificate is not issued by this CA", error.Errors);
    }

    // A profile may hold only its issuing intermediate, without the root. Its own certificates
    // must still pass ...
    [Fact]
    public async Task ReenrollmentWorksWhenTheProfileChainHoldsOnlyAnIntermediate()
    {
        var (authority, _) = CreateIntermediateOnlyAuthority();
        using var _ = authority;

        using var rsa = RSA.Create(2048);
        var previous = await authority.SignCertificateRequest(
            CreateCertificateRequest(rsa),
            cancellationToken: TestContext.Current.CancellationToken) as SignCertificateResponse.Success;
        Assert.NotNull(previous);

        using var next = RSA.Create(2048);
        var renewed = await authority.SignCertificateRequest(
            CreateCertificateRequest(next),
            reenrollingFrom: previous.Certificate,
            cancellationToken: TestContext.Current.CancellationToken);

        Assert.IsType<SignCertificateResponse.Success>(renewed);
    }

    // ... and a look-alike must not, even when it copies both the name and the key identifier of
    // the intermediate, so that the leaf's authority key identifier points at the real one.
    [Fact]
    public async Task ReenrollmentWithLookAlikeOfAnIntermediateOnlyProfileIsRejected()
    {
        var (authority, issuer) = CreateIntermediateOnlyAuthority();
        using var _ = authority;

        using var lookAlikeKey = RSA.Create(2048);
        var lookAlikeReq = new CertificateRequest(
            issuer.SubjectName,
            lookAlikeKey,
            HashAlgorithmName.SHA256,
            RSASignaturePadding.Pss);
        lookAlikeReq.CertificateExtensions.Add(new X509BasicConstraintsExtension(true, false, 0, true));
        lookAlikeReq.CertificateExtensions.Add(issuer.Extensions.OfType<X509SubjectKeyIdentifierExtension>().Single());
        using var lookAlike = lookAlikeReq.CreateSelfSigned(
            DateTimeOffset.UtcNow.Date.AddDays(-1),
            DateTimeOffset.UtcNow.Date.AddYears(1));
        using var leafKey = RSA.Create(2048);
        var leafReq = CreateCertificateRequest(leafKey);
        leafReq.CertificateExtensions.Add(
            X509AuthorityKeyIdentifierExtension.CreateFromCertificate(lookAlike, true, false));
        using var previous = leafReq.Create(
            lookAlike,
            DateTimeOffset.UtcNow.Date.AddDays(-1),
            DateTimeOffset.UtcNow.Date.AddDays(30),
            RandomNumberGenerator.GetBytes(16));

        using var next = RSA.Create(2048);
        var renewed = await authority.SignCertificateRequest(
            CreateCertificateRequest(next),
            reenrollingFrom: previous,
            cancellationToken: TestContext.Current.CancellationToken);

        var error = Assert.IsType<SignCertificateResponse.Error>(renewed);
        Assert.Contains("Re-enrollment certificate is not issued by this CA", error.Errors);
    }

    private static (CertificateAuthority Authority, X509Certificate2 Issuer) CreateIntermediateOnlyAuthority()
    {
        using var rootKey = RSA.Create(2048);
        var rootReq = new CertificateRequest("CN=Root", rootKey, HashAlgorithmName.SHA256, RSASignaturePadding.Pss);
        rootReq.CertificateExtensions.Add(new X509BasicConstraintsExtension(true, false, 0, true));
        using var root = rootReq.CreateSelfSigned(
            DateTimeOffset.UtcNow.Date.AddDays(-1),
            DateTimeOffset.UtcNow.Date.AddYears(2));
        var issuerKey = RSA.Create(2048);
        var issuerReq = new CertificateRequest(
            "CN=Issuing CA",
            issuerKey,
            HashAlgorithmName.SHA256,
            RSASignaturePadding.Pss);
        issuerReq.CertificateExtensions.Add(new X509BasicConstraintsExtension(true, false, 0, true));
        issuerReq.CertificateExtensions.Add(new X509KeyUsageExtension(
            X509KeyUsageFlags.KeyCertSign | X509KeyUsageFlags.CrlSign, true));
        issuerReq.CertificateExtensions.Add(new X509SubjectKeyIdentifierExtension(issuerReq.PublicKey, false));
        using var issued = issuerReq.Create(
            root,
            DateTimeOffset.UtcNow.Date.AddDays(-1),
            DateTimeOffset.UtcNow.Date.AddYears(1),
            RandomNumberGenerator.GetBytes(16));
        var issuer = X509Certificate2.CreateFromPem(issued.ExportCertificatePem());
        var caProfileSet = new CaProfileSet(
            "rsa",
            new CaProfile
            {
                Name = "rsa",
                PrivateKey = issuerKey,
                CertificateChain = [issuer],
                CertificateValidity = TimeSpan.FromDays(90)
            });
        var store = new InMemoryCertificateStore();
        var authority = new CertificateAuthority(
            new StaticCaConfiguration(caProfileSet, [], [], []),
            store,
            new ValidateAll(),
            new RandomNumberCertificateIdGenerator(),
            new NullLogger<CertificateAuthority>(),
            null,
            new OwnCertificateValidation(caProfileSet, store, NullLogger<OwnCertificateValidation>.Instance));
        return (authority, issuer);
    }

    private static CertificateAuthority CreateCaEnabledAuthority(RSA issuerRsa)
    {
        var issuerReq = new CertificateRequest(
            "CN=Issuing CA",
            issuerRsa,
            HashAlgorithmName.SHA256,
            RSASignaturePadding.Pss);
        issuerReq.CertificateExtensions.Add(new X509BasicConstraintsExtension(true, false, 0, true));
        issuerReq.CertificateExtensions.Add(new X509SubjectKeyIdentifierExtension(issuerReq.PublicKey, false));
        var issuerCert = issuerReq.CreateSelfSigned(DateTimeOffset.UtcNow.Date, DateTimeOffset.UtcNow.Date.AddYears(5));
        var caProfileSet = new CaProfileSet(
            "rsa",
            new CaProfile
            {
                Name = "rsa",
                PrivateKey = issuerRsa,
                CertificateChain = [X509Certificate2.CreateFromPem(issuerCert.ExportCertificatePem())],
                CertificateValidity = TimeSpan.FromDays(90),
                AllowedCsrExtensions = ["2.5.29.17", "2.5.29.37", "2.5.29.19", "2.5.29.15"]
            });

        // The same validators RegisterCaDependencies registers.
        var store = new InMemoryCertificateStore();
        return new CertificateAuthority(
            new StaticCaConfiguration(caProfileSet, [], [], []),
            store,
            new ValidateAll(),
            new RandomNumberCertificateIdGenerator(),
            new NullLogger<CertificateAuthority>(),
            null,
            new CaExtensionValidation(caProfileSet, NullLogger<CaExtensionValidation>.Instance),
            new DistinguishedNameValidation(NullLogger<DistinguishedNameValidation>.Instance),
            new OwnCertificateValidation(caProfileSet, store, NullLogger<OwnCertificateValidation>.Instance),
            new KeyCrlSignatureValidation(caProfileSet, NullLogger<KeyCrlSignatureValidation>.Instance));
    }

    private static CertificateRequest CreateCertificateRequest(RSA rsa)
    {
        var req = new CertificateRequest(
            "CN=Test, OU=Test Department",
            rsa,
            HashAlgorithmName.SHA256,
            RSASignaturePadding.Pss);

        req.CertificateExtensions.Add(
            new X509BasicConstraintsExtension(
                false,
                false,
                0,
                false));

        req.CertificateExtensions.Add(
            new X509KeyUsageExtension(
                X509KeyUsageFlags.DigitalSignature | X509KeyUsageFlags.NonRepudiation,
                false));

        // Time stamping
        req.CertificateExtensions.Add(
            new X509EnhancedKeyUsageExtension([new Oid("1.3.6.1.5.5.7.3.8")], true));

        req.CertificateExtensions.Add(new X509SubjectKeyIdentifierExtension(req.PublicKey, false));
        return req;
    }

    public void Dispose()
    {
        _authority.Dispose();
    }
}
