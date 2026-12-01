using OpenCertServer.Ca.Protocol;
using OpenCertServer.Ca.Utils.X509;

namespace OpenCertServer.Ca;

using System;
using System.Linq;
using System.Numerics;
using System.Security.Claims;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Logging.Abstractions;
using OpenCertServer.Ca.Utils.Ca;
using Utils.X509Extensions;
using Utils;

/// <summary>
/// Defines the certificate authority class.
/// </summary>
public sealed partial class CertificateAuthority : ICertificateAuthority
{
    private const X509KeyUsageFlags UsageFlags = X509KeyUsageFlags.CrlSign
      | X509KeyUsageFlags.DataEncipherment
      | X509KeyUsageFlags.DecipherOnly
      | X509KeyUsageFlags.DigitalSignature
      | X509KeyUsageFlags.EncipherOnly
      | X509KeyUsageFlags.KeyAgreement
      | X509KeyUsageFlags.KeyCertSign
      | X509KeyUsageFlags.KeyEncipherment
      | X509KeyUsageFlags.NonRepudiation;

    private readonly StaticCaConfiguration _config;
    private readonly ILogger<ICertificateAuthority> _logger;
    private readonly IStoreCertificates _certificateStore;
    private readonly IValidateX509Chains _x509ChainValidation;
    private readonly IGenerateCertificateId _certificateIdGenerator;
    private readonly IValidatorPipeline _pipeline;

    /// <summary>
    /// Initializes a new instance of the <see cref="CertificateAuthority"/> class.
    /// </summary>
    /// <param name="config">The <see cref="StaticCaConfiguration"/>.</param>
    /// <param name="certificateStore">The certificate store.</param>
    /// <param name="x509ChainValidation">The X509 chain validation.</param>
    /// <param name="certificateIdGenerator">The certificate ID generator.</param>
    /// <param name="logger">The logger.</param>
    /// <param name="transformer"></param>
    /// <param name="validators">The request validators to run through the pipeline, or the built-in set when empty.</param>
    /// <exception cref="ArgumentException"></exception>
    public CertificateAuthority(
        StaticCaConfiguration config,
        IStoreCertificates certificateStore,
        IValidateX509Chains x509ChainValidation,
        IGenerateCertificateId certificateIdGenerator,
        ILogger<CertificateAuthority> logger,
        ITransformCertificateRequests? transformer = null,
        params IValidateCertificateRequests[] validators)
    {
        _config = config;
        _logger = logger;
        _certificateStore = certificateStore;
        _x509ChainValidation = x509ChainValidation;
        _certificateIdGenerator = certificateIdGenerator;
        IValidateCertificateRequests[] requestValidators = validators.Length > 0
            ? [.. validators]
            :
            [
                new CaExtensionValidation(_config.Profiles, NullLogger<CaExtensionValidation>.Instance),
                new OwnCertificateValidation(_config.Profiles, _certificateStore,
                    NullLogger<OwnCertificateValidation>.Instance),
                new DistinguishedNameValidation(NullLogger<DistinguishedNameValidation>.Instance),
                new KeyCrlSignatureValidation(_config.Profiles, NullLogger<KeyCrlSignatureValidation>.Instance),
                new AuthenticatedSubjectValidation(NullLogger<AuthenticatedSubjectValidation>.Instance),
            ];
        _pipeline = ValidatorPipeline.FromCertificateRequestValidators(transformer, requestValidators);
    }

    /// <summary>
    /// Initializes a certificate authority using a unified pipeline for pre-sign request validation
    /// and post-sign certificate validation.
    /// </summary>
    /// <param name="config">The CA configuration.</param>
    /// <param name="certificateStore">The certificate store.</param>
    /// <param name="x509ChainValidation">The X509 chain validation.</param>
    /// <param name="certificateIdGenerator">The certificate ID generator.</param>
    /// <param name="logger">The logger.</param>
    /// <param name="pipeline">The configured validator pipeline.</param>
    public CertificateAuthority(
        StaticCaConfiguration config,
        IStoreCertificates certificateStore,
        IValidateX509Chains x509ChainValidation,
        IGenerateCertificateId certificateIdGenerator,
        ILogger<CertificateAuthority> logger,
        IValidatorPipeline pipeline)
    {
        ArgumentNullException.ThrowIfNull(pipeline);
        _config = config;
        _logger = logger;
        _certificateStore = certificateStore;
        _x509ChainValidation = x509ChainValidation;
        _certificateIdGenerator = certificateIdGenerator;
        _pipeline = pipeline;
    }

    public static CaProfile CreateSelfSignedRsa(
        string profileName,
        X500DistinguishedName distinguishedName,
        TimeSpan certificateValidity,
        BigInteger? crlNumber = null,
        TimeSpan ocspFreshnessWindow = default)
    {
        var (key, cert) = CreateSelfSignedRsaCert(
            distinguishedName,
            UsageFlags,
            certificateValidity);
        var publishedCertificates = CreateRolloverPublicationCertificates(
            distinguishedName,
            UsageFlags,
            certificateValidity,
            key,
            cert,
            () => CreateSelfSignedRsaCert(distinguishedName, UsageFlags, certificateValidity));
        return new CaProfile
        {
            Name = profileName,
            PrivateKey = key,
            CertificateChain = [cert],
            PublishedCertificateChain = publishedCertificates,
            CertificateValidity = certificateValidity,
            CrlNumber = crlNumber ?? BigInteger.Zero,
            OcspFreshnessWindow = ocspFreshnessWindow == TimeSpan.Zero ? TimeSpan.FromHours(1) : ocspFreshnessWindow
        };
    }

    public static CaProfile CreateSelfSignedEcdsa(
        string profileName,
        X500DistinguishedName distinguishedName,
        TimeSpan certificateValidity,
        BigInteger? crlNumber = null,
        TimeSpan ocspFreshnessWindow = default)
    {
        var (key, cert) = CreateSelfSignedEcDsaCert(
            distinguishedName,
            UsageFlags,
            certificateValidity);
        var publishedCertificates = CreateRolloverPublicationCertificates(
            distinguishedName,
            UsageFlags,
            certificateValidity,
            key,
            cert,
            () => CreateSelfSignedEcDsaCert(distinguishedName, UsageFlags, certificateValidity));
        return new CaProfile
        {
            Name = profileName,
            PrivateKey = key,
            CertificateChain = [cert],
            PublishedCertificateChain = publishedCertificates,
            CertificateValidity = certificateValidity,
            CrlNumber = crlNumber ?? BigInteger.Zero,
            OcspFreshnessWindow = ocspFreshnessWindow == TimeSpan.Zero ? TimeSpan.FromHours(1) : ocspFreshnessWindow
        };
    }

    /// <inheritdoc/>
    public async Task<SignCertificateResponse> SignCertificateRequest(
        CertificateRequest request,
        string? profileName = null,
        ClaimsIdentity? requestor = null,
        X509Certificate2? reenrollingFrom = null,
        DateTimeOffset? notBefore = null,
        DateTimeOffset? notAfter = null,
        CancellationToken cancellationToken = default)
    {
        using var telemetry = CaCoreInstruments.Start("sign_certificate");
        var response = await SignCertificateRequestCore(
                request,
                profileName,
                requestor,
                reenrollingFrom,
                notBefore,
                notAfter,
                cancellationToken)
            .ConfigureAwait(false);
        telemetry.Complete(response is SignCertificateResponse.Success);
        return response;
    }

    private async Task<SignCertificateResponse> SignCertificateRequestCore(
        CertificateRequest request,
        string? profileName,
        ClaimsIdentity? requestor,
        X509Certificate2? reenrollingFrom,
        DateTimeOffset? notBefore,
        DateTimeOffset? notAfter,
        CancellationToken cancellationToken)
    {
        var serialNumber = _certificateIdGenerator.GenerateId();
        var originalRequest = new CertificateRequestSnapshot(request);
        var transformContext = new TransformContext(serialNumber, request, profileName, requestor);
        var transformResult =
            await _pipeline.TransformRequest(transformContext, cancellationToken).ConfigureAwait(false);
        if (transformResult.Outcome.IsError)
        {
            LogCouldNotValidateRequest();
            return new SignCertificateResponse.Error(false,
                transformResult.Outcome.Reason ?? "Certificate request transformation failed.");
        }

        var profile = await _config.Profiles.GetProfile(profileName, cancellationToken).ConfigureAwait(false);
        await _config.ValidateCrlUrlsAsync(cancellationToken).ConfigureAwait(false);

        var transformedRequest = transformResult.TransformedRequest!;
        var preIssuingContext =
            new PreIssuingContext(
                serialNumber,
                transformedRequest,
                originalRequest,
                profileName,
                requestor,
                reenrollingFrom);
        var validationResult = await _pipeline.RunPre(preIssuingContext, cancellationToken).ConfigureAwait(false);
        if (!validationResult.IsApproved)
        {
            LogCouldNotValidateRequest();
            return new SignCertificateResponse.Error(true, validationResult.RequiresApproval
                ? "Certificate request requires approval."
                : string.Join("\n", validationResult.Reasons));
        }

        LogCreatingCertificateForSubjectName(transformedRequest.SubjectName.Name);

        transformedRequest = CleanCsrExtensions(transformedRequest, profile);

        var profilePrivateKey = profile.PrivateKey;
        var x509SignatureGenerator = profilePrivateKey switch
        {
            RSA rsa => X509SignatureGenerator.CreateForRSA(rsa, RSASignaturePadding.Pkcs1),
            ECDsa ecdsa => X509SignatureGenerator.CreateForECDsa(ecdsa),
            _ => throw new NotSupportedException()
        };

        var effectiveNotBefore = notBefore?.ToUniversalTime() ?? UtcToday();
        var effectiveNotAfter = notAfter?.ToUniversalTime() ?? effectiveNotBefore.Add(profile.CertificateValidity);
        if (effectiveNotAfter <= effectiveNotBefore)
        {
            return new SignCertificateResponse.Error(false, "Requested certificate validity window is invalid.");
        }

        var cert = transformedRequest.Create(
            profile.CertificateChain[0].SubjectName,
            x509SignatureGenerator,
            effectiveNotBefore,
            effectiveNotAfter,
            validationResult.RequestId.ToArray());

        var postResult = await _pipeline
            .RunPost(
                new PostIssuingContext(
                    serialNumber,
                    cert,
                    originalRequest,
                    preIssuingContext.Profile,
                    preIssuingContext.Requestor),
                cancellationToken).ConfigureAwait(false);
        if (!postResult.IsApproved)
        {
            LogCouldNotValidateRequest();
            cert.Dispose();
            return new SignCertificateResponse.Error(true, postResult.RequiresApproval
                ? "Issued certificate requires approval."
                : string.Join("\n", postResult.Reasons));
        }

        using var chain = new X509Chain();
        chain.ChainPolicy = new X509ChainPolicy
        {
            VerificationFlags = X509VerificationFlags.IgnoreEndRevocationUnknown
              | X509VerificationFlags.AllowUnknownCertificateAuthority
              | X509VerificationFlags.IgnoreCertificateAuthorityRevocationUnknown,
            RevocationFlag = X509RevocationFlag.ExcludeRoot
        };

        chain.ChainPolicy.ExtraStore.AddRange(profile.CertificateChain);

        var chainBuilt = chain.Build(cert);

        if (chainBuilt || await _x509ChainValidation.Validate(chain, cancellationToken).ConfigureAwait(false))
        {
            await _certificateStore.AddCertificate(cert, profile.Name, cancellationToken).ConfigureAwait(false);
            if (reenrollingFrom != null)
            {
                await _certificateStore.RemoveCertificate(reenrollingFrom.SerialNumber, profile.Name,
                    X509RevocationReason.Superseded,
                    cancellationToken).ConfigureAwait(false);
            }

            return new SignCertificateResponse.Success(
                cert,
                profile.CertificateChain);
        }

        var errors = chain.ChainStatus.Select(chainStatus =>
                $"Certificate chain error: {chainStatus.Status} {chainStatus.StatusInformation}")
            .ToArray();
        LogErrors(string.Join(";", errors));

        return new SignCertificateResponse.Error(false, errors);
    }

    private CertificateRequest CleanCsrExtensions(CertificateRequest request, CaProfile profile)
    {
        // Server-managed OIDs are always regenerated below; strip them first to prevent duplicates
        // even if the caller listed them in AllowedCsrExtensions.
        var serverManagedOids = new HashSet<string>(StringComparer.Ordinal)
        {
            Oids.SubjectKeyIdentifier, // 2.5.29.14 — fresh SKI always generated from public key
            Oids.AuthorityInformationAccess, // 1.3.6.1.5.5.7.1.1 — added from config (OCSP/CA issuers)
            Oids.CrlDistributionPoints, // 2.5.29.31 — added from config (CRL URLs)
            Oids.AuthorityKeyIdentifier, // 2.5.29.35 — added from issuer certificate
            Oids.CertPolicies, // 2.5.29.32 — the CA's assertion, from the profile; never from the CSR
        };
        var serverManaged = request.CertificateExtensions
            .Where(ext => ext.Oid?.Value is not null && serverManagedOids.Contains(ext.Oid.Value))
            .ToArray();
        foreach (var ext in serverManaged)
        {
            request.CertificateExtensions.Remove(ext);
        }

        // Filter: keep only extensions explicitly allowed by the profile; everything else is dropped.
        var allowedOids = new HashSet<string>(profile.AllowedCsrExtensions, StringComparer.Ordinal);
        var toRemove = request.CertificateExtensions
            .Where(ext => ext.Oid?.Value is null || !allowedOids.Contains(ext.Oid.Value))
            .ToArray();
        foreach (var ext in toRemove)
        {
            request.CertificateExtensions.Remove(ext);
        }

        // What the profile fixes replaces what the CSR asked for.
        if (profile.KeyUsage is { } keyUsage)
        {
            foreach (var ext in request.CertificateExtensions.OfType<X509KeyUsageExtension>().ToArray())
            {
                request.CertificateExtensions.Remove(ext);
            }

            request.CertificateExtensions.Add(new X509KeyUsageExtension(keyUsage, true));
        }

        if (profile.ExtendedKeyUsages is { } extendedKeyUsages)
        {
            foreach (var ext in request.CertificateExtensions.OfType<X509EnhancedKeyUsageExtension>().ToArray())
            {
                request.CertificateExtensions.Remove(ext);
            }

            if (extendedKeyUsages.Count > 0)
            {
                var oids = new OidCollection();
                foreach (var oid in extendedKeyUsages)
                {
                    oids.Add(new Oid(oid));
                }

                request.CertificateExtensions.Add(new X509EnhancedKeyUsageExtension(oids, false));
            }
        }

        if (profile.CertificatePolicies.Count > 0)
        {
            request.CertificateExtensions.Add(new X509CertificatePoliciesExtension(profile.CertificatePolicies));
        }

        // RFC 5280 §4.1.2.6: with an empty subject, subjectAltName MUST be critical.
        if (!request.SubjectName.EnumerateRelativeDistinguishedNames().Any())
        {
            foreach (var san in request.CertificateExtensions
                .Where(ext => ext.Oid?.Value == Oids.SubjectAltName && !ext.Critical).ToArray())
            {
                request.CertificateExtensions.Remove(san);
                request.CertificateExtensions.Add(new X509Extension(san.Oid!, san.RawData, true));
            }
        }

        // Always add a fresh SKI derived from the CSR public key.
        request.CertificateExtensions.Add(new X509SubjectKeyIdentifierExtension(request.PublicKey, false));

        // Add basicConstraints CA:FALSE only when none was copied from the CSR.
        // Profiles that list 2.5.29.19 (basicConstraints) in AllowedCsrExtensions may issue
        // intermediate CA certificates; in that case the CSR-supplied value is preserved.
        if (!request.CertificateExtensions.OfType<X509BasicConstraintsExtension>().Any())
        {
            request.CertificateExtensions.Add(new X509BasicConstraintsExtension(false, false, 0, true));
        }

        var crlUrls = _config.GetCrlUrls(profile.Name);
        if (crlUrls.Length > 0)
        {
            request.CertificateExtensions.Add(
                CertificateRevocationListBuilder.BuildCrlDistributionPointExtension(crlUrls));
        }

        if (_config.OcspUrls.Length > 0 || _config.CaIssuersUrls.Length > 0)
        {
            request.CertificateExtensions.Add(
                new X509AuthorityInformationAccessExtension(_config.OcspUrls, _config.CaIssuersUrls));
        }

        request.CertificateExtensions.Add(
            X509AuthorityKeyIdentifierExtension.CreateFromCertificate(
                profile.CertificateChain[0],
                includeKeyIdentifier: true,
                includeIssuerAndSerial: false));
        return request;
    }

    /// <inheritdoc/>
    public async Task<SignCertificateResponse> SignCertificateRequestPem(
        string request,
        string? profileName = null,
        ClaimsIdentity? requestor = null,
        X509Certificate2? reenrollingFrom = null,
        DateTimeOffset? notBefore = null,
        DateTimeOffset? notAfter = null,
        CancellationToken cancellationToken = default)
    {
        using var telemetry = CaCoreInstruments.Start("sign_certificate_pem");
        var hasPem = PemEncoding.TryFind(request, out var fields);
        byte[] csr;
        if (!hasPem)
        {
            csr = request.Base64DecodeBytes();
        }
        else
        {
            var r = request.AsSpan(fields.Base64Data);
            csr = Convert.FromBase64CharArray([.. r], 0, r.Length);
        }

        var response = await SignCertificateRequest(csr, profileName, requestor, reenrollingFrom, notBefore, notAfter,
            cancellationToken).ConfigureAwait(false);
        telemetry.Complete(response is SignCertificateResponse.Success);
        return response;
    }

    private Task<SignCertificateResponse> SignCertificateRequest(
        byte[] request,
        string? profileName = null,
        ClaimsIdentity? requestor = null,
        X509Certificate2? reenrollingFrom = null,
        DateTimeOffset? notBefore = null,
        DateTimeOffset? notAfter = null,
        CancellationToken cancellationToken = default)
    {
        var csr = CertificateRequest.LoadSigningRequest(
            request,
            HashAlgorithmName.SHA256,
            CertificateRequestLoadOptions.UnsafeLoadCertificateExtensions,
            RSASignaturePadding.Pss);

        return SignCertificateRequest(csr, profileName, requestor, reenrollingFrom, notBefore, notAfter,
            cancellationToken);
    }

    /// <inheritdoc />
    public async Task<X509Certificate2Collection> GetRootCertificates(
        string? profileName = null,
        CancellationToken cancellationToken = default)
    {
        using var telemetry = CaCoreInstruments.Start("get_root_certificates");
        var profile = await _config.Profiles.GetProfile(profileName, cancellationToken).ConfigureAwait(false);
        telemetry.Complete();
        return profile.CertificateChain;
    }

    /// <inheritdoc />
    public async Task<X509Certificate2Collection> GetPublishedCertificates(
        string? profileName = null,
        CancellationToken cancellationToken = default)
    {
        using var telemetry = CaCoreInstruments.Start("get_published_certificates");
        var profile = await _config.Profiles.GetProfile(profileName, cancellationToken).ConfigureAwait(false);
        var certificates = new X509Certificate2Collection(profile.CertificateChain
            .Concat(profile.PublishedCertificateChain)
            .DistinctBy(certificate => certificate.Thumbprint, StringComparer.OrdinalIgnoreCase)
            .ToArray());
        telemetry.Complete();
        return certificates;
    }

    /// <inheritdoc/>
    public async Task<IReadOnlyList<string>> GetSupportedProfiles(CancellationToken cancellationToken = default)
    {
        var names = new List<string>();
        await foreach (var profile in _config.Profiles.GetProfiles(cancellationToken).ConfigureAwait(false))
        {
            names.Add(profile.Name);
        }

        return names;
    }

    /// <inheritdoc/>
    public async Task<bool> RevokeCertificate(
        string serialNumber,
        string? profileName,
        X509RevocationReason reason,
        CancellationToken cancellationToken = default)
    {
        using var telemetry = CaCoreInstruments.Start("revoke_certificate");
        var revoked = await _certificateStore.RemoveCertificate(serialNumber, profileName, reason, cancellationToken)
            .ConfigureAwait(false);
        telemetry.Complete(revoked);
        return revoked;
    }

    /// <inheritdoc/>
    public async Task<byte[]> GetRevocationList(
        string? profileName = null,
        CancellationToken cancellationToken = default)
    {
        using var telemetry = CaCoreInstruments.Start("get_revocation_list");
        var profile = await _config.Profiles.GetProfile(profileName, cancellationToken).ConfigureAwait(false);
        await _config.ValidateCrlUrlsAsync(cancellationToken).ConfigureAwait(false);

        // Read all pages so the CRL is never silently truncated at the store's default page size.
        const int pageSize = 100;
        var revoked = new List<RevokedCertificate>();
        int page = 0;
        int batchCount;
        do
        {
            var batch = await _certificateStore
                .GetRevocationList(profile.Name, page, pageSize, cancellationToken)
                .Select(c =>
                {
                    if (!c.RevocationReason.HasValue || c.RevocationReason.Value == X509RevocationReason.Unspecified)
                    {
                        return new RevokedCertificate(Convert.FromHexString(c.SerialNumber), c.RevocationDate!.Value);
                    }

                    var ext = new CertificateExtension(
                        new Oid("2.5.29.21"),
                        c.RevocationReason.Value,
                        null,
                        null,
                        false);
                    return new RevokedCertificate(Convert.FromHexString(c.SerialNumber), c.RevocationDate!.Value, ext);
                })
                .ToListAsync(cancellationToken: cancellationToken)
                .ConfigureAwait(false);
            revoked.AddRange(batch);
            batchCount = batch.Count;
            page++;
        } while (batchCount == pageSize);

        var nextCrlNumber = profile.GetNextCrlNumber();
        var crlExtensions = new List<X509Extension> { new X509CrlNumberExtension(nextCrlNumber, false) };
        var profileCrlUrls = _config.GetCrlUrls(profile.Name);
        if (profileCrlUrls.Length > 0)
        {
            // RFC 5280 §5.2.5: a critical issuingDistributionPoint scopes this (partial) CRL to the
            // profile-specific distribution point carried in that profile's certificates, so relying
            // parties never accept another profile's CRL as authoritative for a certificate.
            crlExtensions.Add(new IssuingDistributionPointExtension(profileCrlUrls, true));
        }

        var crl = new CertificateRevocationList(
            TypeVersion.V2,
            HashAlgorithmName.SHA256,
            profile.CertificateChain[0].SubjectName,
            DateTimeOffset.UtcNow,
            DateTimeOffset.UtcNow.AddDays(7),
            revoked,
            crlExtensions
        );

        var encoded = crl.Build(HashAlgorithmName.SHA256, profile.PrivateKey);
        telemetry.Complete();
        return encoded;
    }

    private static (RSA, X509Certificate2) CreateSelfSignedRsaCert(
        X500DistinguishedName distinguishedName,
        X509KeyUsageFlags usageFlags,
        TimeSpan certificateValidity,
        int keySizeBits = 3072)
    {
        var parent = RSA.Create(keySizeBits);
        var parentReq = new CertificateRequest(
            distinguishedName,
            parent,
            HashAlgorithmName.SHA256,
            RSASignaturePadding.Pss);

        return (parent, SelfSignCert(usageFlags, certificateValidity, parentReq));
    }

    private static (ECDsa, X509Certificate2) CreateSelfSignedEcDsaCert(
        X500DistinguishedName distinguishedName,
        X509KeyUsageFlags usageFlags,
        TimeSpan certificateValidity)
    {
        var parent = ECDsa.Create();
        var parentReq = new CertificateRequest(
            distinguishedName,
            parent,
            HashAlgorithmName.SHA256);

        return (parent, SelfSignCert(usageFlags, certificateValidity, parentReq));
    }

    /// <summary>
    /// Midnight of the current UTC day, with a zero offset.
    /// </summary>
    /// <remarks>
    /// <c>DateTimeOffset.UtcNow.Date</c> is a <see cref="DateTimeOffset"/> with <see cref="DateTimeKind.Unspecified"/>;
    /// converting it back to <see cref="DateTimeOffset"/> applies the local offset of the server, so a
    /// certificate issued west of UTC would only become valid hours later. See issue #81.
    /// </remarks>
    internal static DateTimeOffset UtcToday() => new(DateTimeOffset.UtcNow.UtcDateTime.Date, TimeSpan.Zero);

    private static X509Certificate2 SelfSignCert(
        X509KeyUsageFlags usageFlags,
        TimeSpan certificateValidity,
        CertificateRequest parentReq)
    {
        parentReq.CertificateExtensions.Add(new X509BasicConstraintsExtension(true, false, 0, true));
        parentReq.CertificateExtensions.Add(new X509SubjectKeyIdentifierExtension(parentReq.PublicKey, false));
        parentReq.CertificateExtensions.Add(new X509KeyUsageExtension(usageFlags, true));

        var today = UtcToday();
        var parentCert = parentReq.CreateSelfSigned(
            today,
            today.Add(certificateValidity));

        return parentCert;
    }

    private static X509Certificate2Collection CreateRolloverPublicationCertificates(
        X500DistinguishedName distinguishedName,
        X509KeyUsageFlags usageFlags,
        TimeSpan certificateValidity,
        AsymmetricAlgorithm currentPrivateKey,
        X509Certificate2 currentCertificate,
        Func<(AsymmetricAlgorithm PrivateKey, X509Certificate2 Certificate)> createPreviousCertificate)
    {
        var (previousPrivateKey, previousCertificate) = createPreviousCertificate();

        try
        {
            var oldWithNew = CreateCrossSignedCaCertificate(
                distinguishedName,
                usageFlags,
                certificateValidity,
                previousPrivateKey,
                currentCertificate,
                currentPrivateKey);
            var newWithOld = CreateCrossSignedCaCertificate(
                distinguishedName,
                usageFlags,
                certificateValidity,
                currentPrivateKey,
                previousCertificate,
                previousPrivateKey);
            var oldWithOld = ClonePublicCertificate(previousCertificate);

            previousCertificate.Dispose();
            previousPrivateKey.Dispose();

            return
            [
                ClonePublicCertificate(currentCertificate),
                oldWithOld,
                oldWithNew,
                newWithOld
            ];
        }
        catch
        {
            previousCertificate.Dispose();
            previousPrivateKey.Dispose();
            throw;
        }
    }

    private static X509Certificate2 CreateCrossSignedCaCertificate(
        X500DistinguishedName distinguishedName,
        X509KeyUsageFlags usageFlags,
        TimeSpan certificateValidity,
        AsymmetricAlgorithm subjectPrivateKey,
        X509Certificate2 issuerCertificate,
        AsymmetricAlgorithm issuerPrivateKey)
    {
        var request = CreateCaCertificateRequest(distinguishedName, usageFlags, subjectPrivateKey);
        request.CertificateExtensions.Add(
            X509AuthorityKeyIdentifierExtension.CreateFromCertificate(
                issuerCertificate,
                includeKeyIdentifier: true,
                includeIssuerAndSerial: false));

        var signatureGenerator = issuerPrivateKey switch
        {
            RSA rsa => X509SignatureGenerator.CreateForRSA(rsa, RSASignaturePadding.Pkcs1),
            ECDsa ecdsa => X509SignatureGenerator.CreateForECDsa(ecdsa),
            _ => throw new NotSupportedException()
        };

        var today = UtcToday();
        return request.Create(
            issuerCertificate.SubjectName,
            signatureGenerator,
            today,
            today.Add(certificateValidity),
            RandomNumberGenerator.GetBytes(16));
    }

    private static CertificateRequest CreateCaCertificateRequest(
        X500DistinguishedName distinguishedName,
        X509KeyUsageFlags usageFlags,
        AsymmetricAlgorithm privateKey)
    {
        var request = privateKey switch
        {
            RSA rsa => new CertificateRequest(
                distinguishedName,
                rsa,
                HashAlgorithmName.SHA256,
                RSASignaturePadding.Pss),
            ECDsa ecdsa => new CertificateRequest(distinguishedName, ecdsa, HashAlgorithmName.SHA256),
            _ => throw new NotSupportedException()
        };

        request.CertificateExtensions.Add(new X509BasicConstraintsExtension(true, false, 0, true));
        request.CertificateExtensions.Add(new X509SubjectKeyIdentifierExtension(request.PublicKey, false));
        request.CertificateExtensions.Add(new X509KeyUsageExtension(usageFlags, true));
        return request;
    }

    private static X509Certificate2 ClonePublicCertificate(X509Certificate2 certificate)
    {
        return X509Certificate2.CreateFromPem(certificate.ExportCertificatePem());
    }

    /// <inheritdoc/>
    public void Dispose()
    {
        _certificateIdGenerator.Dispose();
    }

    [LoggerMessage(LogLevel.Error, "Could not validate request")]
    partial void LogCouldNotValidateRequest();

    [LoggerMessage(LogLevel.Information, "Creating certificate for {SubjectName}")]
    partial void LogCreatingCertificateForSubjectName(string subjectName);

    [LoggerMessage(LogLevel.Error, "{Errors}")]
    partial void LogErrors(string errors);
}

public sealed partial class KeyCrlSignatureValidation : IValidateCertificateRequests<PreIssuingContext>
{
    private readonly IStoreCaProfiles _caProfiles;
    private readonly ILogger _logger;

    public KeyCrlSignatureValidation(IStoreCaProfiles caProfiles, ILogger<KeyCrlSignatureValidation> logger)
    {
        _caProfiles = caProfiles;
        _logger = logger;
    }

    public async Task<ValidationResult> Validate(
        PreIssuingContext context,
        CancellationToken cancellationToken = default)
    {
        var keyUsage = context.Request.CertificateExtensions.OfType<X509KeyUsageExtension>().FirstOrDefault();
        if (keyUsage == null)
        {
            return ValidationResult.Passed;
        }

        // keyCertSign and cRLSign are only permitted when the profile explicitly opts into CA issuance
        // by listing 2.5.29.19 (basicConstraints) in AllowedCsrExtensions.
        var caProfile = await _caProfiles.GetProfile(context.Profile, cancellationToken).ConfigureAwait(false);
        if (caProfile.AllowedCsrExtensions.Contains(Oids.BasicConstraints2))
        {
            // RFC 5280 §4.2.1.3: keyCertSign MUST only appear when the cA bit is also asserted.
            // cRLSign without keyCertSign is legitimate (indirect CRL issuers).
            if (!keyUsage.KeyUsages.HasFlag(X509KeyUsageFlags.KeyCertSign))
            {
                return ValidationResult.Passed;
            }

            var basicConstraints = context.Request.CertificateExtensions
                .OfType<X509BasicConstraintsExtension>().FirstOrDefault();
            if (basicConstraints?.CertificateAuthority == true)
            {
                return ValidationResult.Passed;
            }

            LogCsrRequestsKeyCertSignWithoutCaTrue();
            return ValidationResult.Reject(
                "CSR requests keyCertSign but does not assert CA:TRUE in basicConstraints (RFC 5280 §4.2.1.3)");
        }

        // This is a non-CA profile; keyCertSign and cRLSign are never allowed.
        if (keyUsage.KeyUsages.HasFlag(X509KeyUsageFlags.CrlSign))
        {
            LogCsrRequestsCrlSignInKeyUsage();
            return ValidationResult.Reject("CSR must not request CRL Sign in keyUsage");
        }

        if (keyUsage.KeyUsages.HasFlag(X509KeyUsageFlags.KeyCertSign))
        {
            LogCsrRequestsKeyCertSignInKeyUsage();
            return ValidationResult.Reject("CSR must not request Key Cert Sign in keyUsage");
        }

        return ValidationResult.Passed;
    }

    [LoggerMessage(LogLevel.Error, "CSR requests Key Cert Sign in keyUsage")]
    partial void LogCsrRequestsKeyCertSignInKeyUsage();

    [LoggerMessage(LogLevel.Error, "CSR requests CRL Sign in keyUsage")]
    partial void LogCsrRequestsCrlSignInKeyUsage();

    [LoggerMessage(LogLevel.Error, "CSR requests keyCertSign without CA:TRUE in basicConstraints")]
    partial void LogCsrRequestsKeyCertSignWithoutCaTrue();
}

public sealed partial class CaExtensionValidation : IValidateCertificateRequests<PreIssuingContext>
{
    private readonly IStoreCaProfiles _caProfiles;
    private readonly ILogger _logger;

    public CaExtensionValidation(IStoreCaProfiles caProfiles, ILogger<CaExtensionValidation> logger)
    {
        _caProfiles = caProfiles;
        _logger = logger;
    }

    public async Task<ValidationResult> Validate(
        PreIssuingContext context,
        CancellationToken cancellationToken = default)
    {
        var caProfile = await _caProfiles.GetProfile(context.Profile, cancellationToken).ConfigureAwait(false);
        var allowedOids = caProfile.AllowedCsrExtensions;

        var basicConstraints = context.Request.CertificateExtensions.OfType<X509BasicConstraintsExtension>()
            .FirstOrDefault();
        if (basicConstraints?.CertificateAuthority == true && !allowedOids.Contains(Oids.BasicConstraints2))
        {
            LogCsrRequestsCaCertificate();
            return ValidationResult.Reject("CSR must not request CA:TRUE in basicConstraints");
        }

        return ValidationResult.Passed;
    }

    [LoggerMessage(LogLevel.Error, "CSR requests CA:TRUE in basicConstraints")]
    partial void LogCsrRequestsCaCertificate();
}

public sealed partial class DistinguishedNameValidation : IValidateCertificateRequests<PreIssuingContext>
{
    private readonly ILogger _logger;

    public DistinguishedNameValidation(ILogger<DistinguishedNameValidation> logger)
    {
        _logger = logger;
    }

    public Task<ValidationResult> Validate(
        PreIssuingContext context,
        CancellationToken cancellationToken = default)
    {
        if (context.Request.SubjectName.Format(true)
            .Split(Environment.NewLine, StringSplitOptions.RemoveEmptyEntries)
            .Any(x => x.StartsWith("CN=")))
        {
            return Task.FromResult(ValidationResult.Passed);
        }

        // RFC 5280 §4.1.2.6: the subject MAY be empty when the identity is carried in subjectAltName
        // (ACME clients such as certbot send SAN-only CSRs).
        if (!context.Request.SubjectName.EnumerateRelativeDistinguishedNames().Any()
         && context.Request.CertificateExtensions.Any(ext => ext.Oid?.Value == Oids.SubjectAltName))
        {
            return Task.FromResult(ValidationResult.Passed);
        }

        LogDistinguishedNameNameDoesNotContainACommonNameCnAttribute(context.Request.SubjectName.Format(false));
        return Task.FromResult(ValidationResult.Reject("Subject name must contain a Common Name (CN) attribute"));
    }

    [LoggerMessage(LogLevel.Error, "{DistinguishedName} name does not contain a Common Name (CN) attribute")]
    partial void LogDistinguishedNameNameDoesNotContainACommonNameCnAttribute(string distinguishedName);
}

/// <summary>
/// Validates that the CSR subject CN matches the authenticated requestor's identity.
/// A client that is authenticated but has no name claim (e.g. a JWT with only role claims) is allowed through;
/// subject binding only applies when the identity carries a name claim.
/// </summary>
public sealed class AuthenticatedSubjectRequestValueConverter : ICertificateRequestValueConverter
{
    public IReadOnlyCollection<string> GetValues(
        CertificateRequest request,
        string? profile = null,
        ClaimsIdentity? requestor = null)
    {
        var values = new HashSet<string>(StringComparer.OrdinalIgnoreCase);

        var csrCn = request.SubjectName
            .EnumerateRelativeDistinguishedNames()
            .Where(rdn => rdn.GetSingleElementType().Value == Oids.CommonName)
            .Select(rdn => rdn.GetSingleElementValue())
            .FirstOrDefault();
        if (!string.IsNullOrEmpty(csrCn))
        {
            values.Add(csrCn);
        }

        foreach (var extension in request.CertificateExtensions.OfType<X509Extension>())
        {
            if (!string.Equals(extension.Oid?.Value, Oids.SubjectAltName, StringComparison.Ordinal))
            {
                continue;
            }

            var names = new GeneralNames(extension.RawData).Names;
            foreach (var name in names)
            {
                // Only the names that identify someone are bound: rfc822Name, dNSName and the user
                // principal name. A URI or an IP address says nothing about the requestor; the profile's
                // extension rules govern those.
                var sanValue = name switch
                {
                    {
                            Type: GeneralName.GeneralNameType.Rfc822Name or GeneralName.GeneralNameType.DnsName,
                            Value: AsnString asnString
                        }
                        => asnString.Value,
                    {
                            Type: GeneralName.GeneralNameType.OtherName,
                            Value: OtherName { TypeId: Oids.UserPrincipalName } otherName
                        }
                        => otherName.StringValue,
                    _ => null
                };
                if (!string.IsNullOrWhiteSpace(sanValue))
                {
                    values.Add(sanValue);
                }
            }
        }

        return values;
    }
}

public sealed partial class AuthenticatedSubjectValidation : IValidateCertificateRequests<PreIssuingContext>
{
    private readonly ILogger _logger;
    private readonly ICertificateRequestValueConverter _requestValueConverter;

    public AuthenticatedSubjectValidation(
        ILogger<AuthenticatedSubjectValidation> logger,
        ICertificateRequestValueConverter? requestValueConverter = null)
    {
        _logger = logger;
        _requestValueConverter = requestValueConverter ?? new AuthenticatedSubjectRequestValueConverter();
    }

    public Task<ValidationResult> Validate(
        PreIssuingContext context,
        CancellationToken cancellationToken = default)
    {
        if (context.Requestor == null)
        {
            // Anonymous enrollment is controlled by the authorization policy; nothing to bind here.
            return Task.FromResult(ValidationResult.Passed);
        }

        if (context.Requestor.FindFirst(RaClaimTypes.RaId) is not null)
        {
            // RA identity is bound to the configured delegation scope by RaScopeValidator instead.
            return Task.FromResult(ValidationResult.Passed);
        }

        var identityNames = context.Requestor.Claims
            .Where(c => IdentityClaimTypes.Contains(c.Type) && !string.IsNullOrWhiteSpace(c.Value))
            .Select(c => c.Value.Trim())
            .ToHashSet(StringComparer.OrdinalIgnoreCase);
        if (identityNames.Count == 0)
        {
            // No name claim (e.g., a JWT with only role claims) — cannot enforce subject binding.
            return Task.FromResult(ValidationResult.Passed);
        }

        var csrValues = _requestValueConverter.GetValues(context.Request, context.Profile, context.Requestor);
        if (csrValues.Count == 0)
        {
            return Task.FromResult(ValidationResult.Passed);
        }

        // Every name the request asserts must be one of the identity's names: a request that carries the
        // requestor's own CN next to someone else's e-mail address or UPN is not the requestor's.
        var foreign = csrValues
            .Where(value => !identityNames.Contains(value))
            .OrderBy(v => v, StringComparer.OrdinalIgnoreCase)
            .ToArray();
        if (foreign.Length == 0)
        {
            return Task.FromResult(ValidationResult.Passed);
        }

        var csrValue = string.Join(", ", foreign);
        var identity = string.Join(", ", identityNames.OrderBy(v => v, StringComparer.OrdinalIgnoreCase));
        LogSubjectMismatch(csrValue, identity);
        return Task.FromResult(ValidationResult.Reject(
            $"CSR values '{csrValue}' do not match authenticated identity '{identity}'"));
    }

    /// <summary>
    /// The claim types that name an identity: <see cref="ClaimTypes.Name"/>, e-mail and UPN as the
    /// certificate and JWT handlers map them, and the raw JWT names for a host that does not map
    /// inbound claims.
    /// </summary>
    private static readonly HashSet<string> IdentityClaimTypes = new(StringComparer.OrdinalIgnoreCase)
    {
        ClaimTypes.Name, "name",
        ClaimTypes.Email, "email",
        ClaimTypes.Upn, "upn",
        "preferred_username"
    };

    [LoggerMessage(LogLevel.Warning, "CSR values '{CsrValues}' do not match authenticated identity '{Identity}'")]
    partial void LogSubjectMismatch(string csrValues, string identity);
}
