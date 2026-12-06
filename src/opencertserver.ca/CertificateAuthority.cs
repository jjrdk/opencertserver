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

    private readonly IConfigureCa _config;
    private readonly ILogger<ICertificateAuthority> _logger;
    private readonly IStoreCertificates _certificateStore;
    private readonly IValidateX509Chains _x509ChainValidation;
    private readonly IGenerateCertificateId _certificateIdGenerator;
    private readonly IValidatorPipeline _pipeline;
    internal static readonly HashSet<string> ServerManagedOids =
    [
        with(StringComparer.Ordinal),
        Oids.SubjectKeyIdentifier, // 2.5.29.14 — fresh SKI always generated from public key
        Oids.AuthorityInformationAccess, // 1.3.6.1.5.5.7.1.1 — added from config (OCSP/CA issuers)
        Oids.CrlDistributionPoints, // 2.5.29.31 — added from config (CRL URLs)
        Oids.AuthorityKeyIdentifier, // 2.5.29.35 — added from issuer certificate
        Oids.CertPolicies // 2.5.29.32 — the CA's assertion, from the profile; never from the CSR
    ];

    /// <summary>
    /// Initializes a new instance of the <see cref="CertificateAuthority"/> class.
    /// </summary>
    /// <param name="config">The <see cref="StaticCaConfiguration"/>.</param>
    /// <param name="certificateStore">The certificate store.</param>
    /// <param name="x509ChainValidation">The X509 chain validation.</param>
    /// <param name="certificateIdGenerator">The certificate ID generator.</param>
    /// <param name="logger">The logger.</param>
    /// <param name="transformers">The transformers to run through the pipeline, or the built-in set when empty.</param>
    /// <param name="validators">The request validators to run through the pipeline, or the built-in set when empty.</param>
    /// <exception cref="ArgumentException"></exception>
    public CertificateAuthority(
        IConfigureCa config,
        IStoreCertificates certificateStore,
        IValidateX509Chains x509ChainValidation,
        IGenerateCertificateId certificateIdGenerator,
        ILogger<CertificateAuthority> logger,
        IEnumerable<ITransformCertificateRequests>? transformers = null,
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
                new DisallowedCsrExtensionsValidator(_config.Profiles)
            ];
        _pipeline = ValidatorPipeline.FromCertificateRequestValidators(transformers, requestValidators);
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
        IConfigureCa config,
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

        var x509SignatureGenerator = CaKeyOperations.CreateSignatureGenerator(profile.PrivateKey);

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
        var serverManaged = request.CertificateExtensions
            .Where(ext => ext.Oid?.Value is not null && ServerManagedOids.Contains(ext.Oid.Value))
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
                    if (c.RevocationReason is null or X509RevocationReason.Unspecified)
                    {
                        return new RevokedCertificate(Convert.FromHexString(c.SerialNumber), c.RevocationDate!.Value);
                    }

                    var ext = new CertificateExtension(
                        Oids.CrlReasons.InitializeOid(Oids.CrlReasonsFriendlyName),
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

        var signatureGenerator = CaKeyOperations.CreateSignatureGenerator(issuerPrivateKey);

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
        var request = distinguishedName.CreateCertificateRequest(privateKey);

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
