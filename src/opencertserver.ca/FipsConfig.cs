namespace OpenCertServer.Ca;

using System.Formats.Asn1;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using OpenCertServer.Ca.Utils.Ca;

/// <summary>
/// Selects the available FIPS-oriented CA profile policy.
/// </summary>
public enum FipsProfile
{
    /// <summary>
    /// Requires RSA keys of at least 3072 bits, named NIST P-256/P-384/P-521 ECDSA keys,
    /// and SHA-256 or stronger certificate signatures.
    /// </summary>
    FipsOriented
}

/// <summary>
/// Enables configuration-load enforcement of the selected FIPS-oriented policy for every CA profile.
/// This policy does not certify the cryptographic module as FIPS validated.
/// </summary>
public sealed class FipsConfig
{
    private const string Sha1Oid = "1.3.14.3.2.26";
    private const string Sha256Oid = "2.16.840.1.101.3.4.2.1";
    private const string Sha384Oid = "2.16.840.1.101.3.4.2.2";
    private const string Sha512Oid = "2.16.840.1.101.3.4.2.3";
    private const string RsaPssOid = "1.2.840.113549.1.1.10";
    private const string RsaSha256Oid = "1.2.840.113549.1.1.11";
    private const string RsaSha384Oid = "1.2.840.113549.1.1.12";
    private const string RsaSha512Oid = "1.2.840.113549.1.1.13";
    private const string EcdsaSha256Oid = "1.2.840.10045.4.3.2";
    private const string EcdsaSha384Oid = "1.2.840.10045.4.3.3";
    private const string EcdsaSha512Oid = "1.2.840.10045.4.3.4";

    /// <summary>
    /// Gets or sets whether the FIPS-oriented profile policy is enforced.
    /// </summary>
    public bool Enabled { get; init; }

    /// <summary>
    /// Gets or sets the FIPS-oriented policy to enforce.
    /// </summary>
    public FipsProfile Profile { get; init; } = FipsProfile.FipsOriented;

    /// <summary>
    /// Validates all CA profiles synchronously when enforcement is enabled.
    /// </summary>
    /// <param name="profiles">The configured CA profiles.</param>
    /// <exception cref="InvalidOperationException">
    /// Thrown when any configured profile violates the selected policy, the profile store cannot provide a
    /// synchronous snapshot, or no profiles are configured.
    /// </exception>
    public void Validate(IStoreCaProfiles profiles)
    {
        ArgumentNullException.ThrowIfNull(profiles);
        if (!Enabled)
        {
            return;
        }

        if (Profile != FipsProfile.FipsOriented)
        {
            throw new InvalidOperationException($"Unsupported FIPS profile '{Profile}'.");
        }

        if (profiles is not IStoreCaProfilesSnapshot snapshot)
        {
            throw new InvalidOperationException(
                "FIPS enforcement requires a profile store that provides a synchronous snapshot.");
        }

        var configuredProfiles = snapshot.Profiles;
        if (configuredProfiles.Count == 0)
        {
            throw new InvalidOperationException("FIPS enforcement is enabled, but no CA profiles are configured.");
        }

        foreach (var profile in configuredProfiles)
        {
            ValidateProfile(profile);
        }
    }

    private static void ValidateProfile(CaProfile profile)
    {
        ValidateKey(profile.PrivateKey, $"CA profile '{profile.Name}' private key");
        if (profile.CertificateChain.Count == 0)
        {
            throw new InvalidOperationException(
                $"CA profile '{profile.Name}' has no issuing certificate in its certificate chain.");
        }

        ValidateCertificates(profile, profile.CertificateChain, "certificate chain");
        ValidateCertificates(profile, profile.PublishedCertificateChain, "published certificate chain");
        ValidateCertificates(profile, profile.TrustAnchors, "trust anchors");
        ValidateCertificates(profile, profile.AdditionalChainCertificates, "additional chain certificates");

        if (profile.OcspSigningKey is not null)
        {
            ValidateKey(profile.OcspSigningKey, $"CA profile '{profile.Name}' OCSP signing key");
        }

        if (profile.OcspSigningCertificate is not null)
        {
            ValidateCertificate(profile, profile.OcspSigningCertificate, "OCSP signing certificate");
        }
    }

    private static void ValidateCertificates(
        CaProfile profile,
        X509Certificate2Collection certificates,
        string collectionName)
    {
        foreach (var certificate in certificates)
        {
            ValidateCertificate(profile, certificate, collectionName);
        }
    }

    private static void ValidateCertificate(CaProfile profile, X509Certificate2 certificate, string purpose)
    {
        using var rsa = certificate.GetRSAPublicKey();
        if (rsa is not null)
        {
            ValidateKey(rsa, $"CA profile '{profile.Name}' {purpose} certificate '{certificate.Subject}'");
        }
        else
        {
            using var ecdsa = certificate.GetECDsaPublicKey();
            if (ecdsa is null)
            {
                throw new InvalidOperationException(
                    $"CA profile '{profile.Name}' {purpose} contains unsupported public key algorithm " +
                    $"'{certificate.PublicKey.Oid.Value}'.");
            }

            ValidateKey(ecdsa, $"CA profile '{profile.Name}' {purpose} certificate '{certificate.Subject}'");
        }

        if (!HasSha256OrStrongerSignature(certificate))
        {
            throw new InvalidOperationException(
                $"CA profile '{profile.Name}' {purpose} certificate '{certificate.Subject}' " +
                "does not use a supported SHA-256-or-stronger signature algorithm.");
        }
    }

    private static void ValidateKey(AsymmetricAlgorithm key, string description)
    {
        switch (key)
        {
            case RSA rsa when rsa.KeySize >= 3072:
                return;
            case RSA rsa:
                throw new InvalidOperationException(
                    $"{description} uses RSA-{rsa.KeySize}; the minimum is RSA-3072.");
            case ECDsa ecdsa:
                var curveOid = ecdsa.ExportParameters(includePrivateParameters: false).Curve.Oid.Value;
                if (curveOid is "1.2.840.10045.3.1.7" or "1.3.132.0.34" or "1.3.132.0.35")
                {
                    return;
                }

                throw new InvalidOperationException(
                    $"{description} uses an unsupported elliptic-curve domain; use NIST P-256, P-384, or P-521.");
            default:
                throw new InvalidOperationException(
                    $"{description} uses unsupported key algorithm '{key.GetType().Name}'.");
        }
    }

    private static bool HasSha256OrStrongerSignature(X509Certificate2 certificate)
    {
        try
        {
            var outerReader = new AsnReader(certificate.RawData, AsnEncodingRules.DER);
            var certificateSequence = outerReader.ReadSequence();
            _ = certificateSequence.ReadEncodedValue();
            var signatureAlgorithm = certificateSequence.ReadSequence();
            var signatureOid = signatureAlgorithm.ReadObjectIdentifier();

            if (signatureOid == RsaPssOid)
            {
                if (!signatureAlgorithm.HasData)
                {
                    return false;
                }

                var parameters = new AsnReader(signatureAlgorithm.ReadEncodedValue(), AsnEncodingRules.DER)
                    .ReadSequence();
                while (parameters.HasData)
                {
                    var tag = parameters.PeekTag();
                    if (tag.TagClass == TagClass.ContextSpecific && tag.TagValue == 0)
                    {
                        var hashAlgorithm = parameters
                            .ReadSequence(new Asn1Tag(TagClass.ContextSpecific, 0, isConstructed: true))
                            .ReadSequence();
                        var hashOid = hashAlgorithm.ReadObjectIdentifier();
                        return IsSha256OrStronger(hashOid);
                    }

                    _ = parameters.ReadEncodedValue();
                }

                return false;
            }

            var signatureHashOid = signatureOid switch
            {
                RsaSha256Oid or EcdsaSha256Oid => Sha256Oid,
                RsaSha384Oid or EcdsaSha384Oid => Sha384Oid,
                RsaSha512Oid or EcdsaSha512Oid => Sha512Oid,
                _ => Sha1Oid
            };
            return IsSha256OrStronger(signatureHashOid);
        }
        catch (AsnContentException)
        {
            return false;
        }
    }

    private static bool IsSha256OrStronger(string oid) =>
        oid is Sha256Oid or Sha384Oid or Sha512Oid;
}
