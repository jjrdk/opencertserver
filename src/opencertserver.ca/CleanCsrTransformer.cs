using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using OpenCertServer.Ca.Utils;
using OpenCertServer.Ca.Utils.Ca;
using OpenCertServer.Ca.Utils.X509Extensions;

namespace OpenCertServer.Ca;

public sealed class CleanCsrTransformer : ITransformCertificateRequests
{
    private readonly IStoreCaProfiles _profiles;
    private readonly IConfigureCa _config;

    public CleanCsrTransformer(IStoreCaProfiles profiles, IConfigureCa config)
    {
        _profiles = profiles;
        _config = config;
    }

    public uint TransformationOrder => 100;

    public async Task<TransformResult> Transform(
        TransformContext context,
        CancellationToken cancellationToken)
    {
        var request = context.Request;
        var profile = await _profiles.GetProfile(context.Profile, cancellationToken);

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

        // What the profile fixes replaces what the CSR asked for.
        if (profile.KeyUsage is { } keyUsage)
        {
            foreach (var ext in request.CertificateExtensions.OfType<X509KeyUsageExtension>().ToArray())
            {
                request.CertificateExtensions.Remove(ext);
            }

            request.CertificateExtensions.Add(new X509KeyUsageExtension(keyUsage, true));
        }

        if (profile.ExtendedKeyUsages is { } enhancedKeyUsages)
        {
            foreach (var ext in request.CertificateExtensions.OfType<X509EnhancedKeyUsageExtension>().ToArray())
            {
                request.CertificateExtensions.Remove(ext);
            }

            if (enhancedKeyUsages.Count > 0)
            {
                var oids = new OidCollection();
                foreach (var oid in enhancedKeyUsages)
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
        return TransformResult.Passed(context.RequestId, request);
    }
}
