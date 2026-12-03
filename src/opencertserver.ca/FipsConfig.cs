namespace OpenCertServer.Ca;

using System.Formats.Asn1;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using OpenCertServer.Ca.Utils;
using OpenCertServer.Ca.Utils.Ca;

#pragma warning disable SYSLIB5006 // Native .NET SLH-DSA APIs are experimental.

/// <summary>
/// Selects the available FIPS-oriented CA profile policy.
/// </summary>
public enum FipsProfile
{
    /// <summary>
    /// Requires RSA keys of at least 3072 bits, named NIST P-256/P-384/P-521 ECDSA keys,
    /// SHA-256 or stronger classical certificate signatures, and pure ML-DSA or SLH-DSA.
    /// </summary>
    FipsOriented
}

/// <summary>
/// Enables configuration-load enforcement of the selected FIPS-oriented policy for every CA profile.
/// This policy does not certify the cryptographic module as FIPS validated.
/// </summary>
public sealed class FipsConfig : IValidateCaProfileRollover
{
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

        var configuredProfiles = profiles.GetProfiles().ToListAsync().GetAwaiter().GetResult();
        if (configuredProfiles.Count == 0)
        {
            throw new InvalidOperationException("FIPS enforcement is enabled, but no CA profiles are configured.");
        }

        foreach (var profile in configuredProfiles)
        {
            ValidateProfile(profile);
        }

        foreach (var profile in configuredProfiles)
        {
            profile.AddRolloverValidator(this);
        }
    }

    /// <inheritdoc />
    public void Validate(CaProfile profile)
    {
        ArgumentNullException.ThrowIfNull(profile);
        if (Enabled)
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
        var publicKeyOid = certificate.PublicKey.Oid.Value;
        if (Oids.IsPostQuantumSignatureOid(publicKeyOid))
        {
            if (!HasAbsentPostQuantumPublicKeyParameters(certificate))
            {
                throw new InvalidOperationException(
                    $"CA profile '{profile.Name}' {purpose} certificate '{certificate.Subject}' " +
                    "has post-quantum public key parameters; parameters must be absent.");
            }
        }
        else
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
                        $"'{publicKeyOid}'.");
                }

                ValidateKey(ecdsa, $"CA profile '{profile.Name}' {purpose} certificate '{certificate.Subject}'");
            }
        }

        if (!HasSha256OrStrongerSignature(certificate))
        {
            throw new InvalidOperationException(
                $"CA profile '{profile.Name}' {purpose} certificate '{certificate.Subject}' " +
                "does not use a supported SHA-256-or-stronger or pure post-quantum signature algorithm.");
        }
    }

    private static void ValidateKey(IDisposable key, string description)
    {
        switch (key)
        {
            case MLDsa mlDsa:
                _ = Oids.GetPostQuantumSignatureOid(mlDsa.Algorithm.Name);
                return;
            case SlhDsa slhDsa:
                _ = Oids.GetPostQuantumSignatureOid(slhDsa.Algorithm.Name);
                return;
            case RSA { KeySize: >= 3072 }:
                return;
            case RSA rsa:
                throw new InvalidOperationException(
                    $"{description} uses RSA-{rsa.KeySize}; the minimum is RSA-3072.");
            case ECDsa ecdsa:
                var curveOid = ecdsa.ExportParameters(includePrivateParameters: false).Curve.Oid.Value;
                if (curveOid is Oids.secp256r1 or Oids.secp384r1 or Oids.secp521r1)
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
            var encodedTbs = certificateSequence.ReadEncodedValue();
            var encodedSignatureAlgorithm = certificateSequence.ReadEncodedValue();
            var signatureAlgorithm = new AsnReader(encodedSignatureAlgorithm, AsnEncodingRules.DER).ReadSequence();
            var signatureOid = signatureAlgorithm.ReadObjectIdentifier();

            if (Oids.IsPostQuantumSignatureOid(signatureOid))
            {
                var tbs = new AsnReader(encodedTbs, AsnEncodingRules.DER).ReadSequence();
                if (tbs.PeekTag().HasSameClassAndValue(new Asn1Tag(TagClass.ContextSpecific, 0)))
                {
                    _ = tbs.ReadEncodedValue();
                }

                _ = tbs.ReadEncodedValue(); // serial number
                return !signatureAlgorithm.HasData &&
                    encodedSignatureAlgorithm.Span.SequenceEqual(tbs.ReadEncodedValue().Span);
            }

            if (signatureOid == Oids.RsaPss)
            {
                if (!signatureAlgorithm.HasData)
                {
                    return false;
                }

                var encodedParameters = signatureAlgorithm.ReadEncodedValue();
                if (signatureAlgorithm.HasData)
                {
                    return false;
                }

                var parameterReader = new AsnReader(encodedParameters, AsnEncodingRules.DER);
                var parameters = parameterReader.ReadSequence();
                return !parameterReader.HasData && HasCompliantRsaPssParameters(parameters);
            }

            var signatureHashOid = signatureOid switch
            {
                Oids.RsaPkcs1Sha256 or Oids.ECDsaWithSha256 => Oids.Sha256,
                Oids.RsaPkcs1Sha384 or Oids.ECDsaWithSha384 => Oids.Sha384,
                Oids.RsaPkcs1Sha512 or Oids.ECDsaWithSha512 => Oids.Sha512,
                _ => Oids.Sha1
            };
            return IsSha256OrStronger(signatureHashOid);
        }
        catch (AsnContentException)
        {
            return false;
        }
    }

    private static bool HasCompliantRsaPssParameters(AsnReader parameters)
    {
        var hashOid = Oids.Sha1;
        var maskHashOid = Oids.Sha1;
        var saltLength = new System.Numerics.BigInteger(20);
        var trailerField = System.Numerics.BigInteger.One;
        var previousTag = -1;

        while (parameters.HasData)
        {
            var tag = parameters.PeekTag();
            if (tag.TagClass != TagClass.ContextSpecific || tag.TagValue is < 0 or > 3 ||
                tag.TagValue <= previousTag)
            {
                return false;
            }

            previousTag = tag.TagValue;
            switch (tag.TagValue)
            {
                case 0:
                    hashOid = ReadExplicitHashAlgorithm(parameters, tag);
                    break;
                case 1:
                    maskHashOid = ReadExplicitMaskHashAlgorithm(parameters, tag);
                    break;
                case 2:
                    if (!TryReadExplicitInteger(parameters, tag, out saltLength))
                    {
                        return false;
                    }

                    break;
                case 3:
                    if (!TryReadExplicitInteger(parameters, tag, out trailerField))
                    {
                        return false;
                    }

                    break;
            }
        }

        return IsSha256OrStronger(hashOid) &&
            IsSha256OrStronger(maskHashOid) &&
            saltLength.Sign >= 0 &&
            trailerField.IsOne;
    }

    private static string ReadExplicitHashAlgorithm(AsnReader parameters, Asn1Tag tag)
    {
        var explicitValue = parameters.ReadSequence(tag);
        var algorithm = explicitValue.ReadSequence();
        var oid = ReadHashAlgorithmIdentifier(algorithm);
        if (explicitValue.HasData || algorithm.HasData || oid is null)
        {
            throw new AsnContentException();
        }

        return oid;
    }

    private static string ReadExplicitMaskHashAlgorithm(AsnReader parameters, Asn1Tag tag)
    {
        var explicitValue = parameters.ReadSequence(tag);
        var maskAlgorithm = explicitValue.ReadSequence();
        var maskOid = maskAlgorithm.ReadObjectIdentifier();
        if (maskOid != Oids.Mgf1 || !maskAlgorithm.HasData)
        {
            throw new AsnContentException();
        }

        var hashAlgorithmReader = new AsnReader(maskAlgorithm.ReadEncodedValue(), AsnEncodingRules.DER);
        var hashAlgorithm = hashAlgorithmReader.ReadSequence();
        var hashOid = ReadHashAlgorithmIdentifier(hashAlgorithm);
        if (explicitValue.HasData || maskAlgorithm.HasData || hashAlgorithmReader.HasData ||
            hashAlgorithm.HasData || hashOid is null)
        {
            throw new AsnContentException();
        }

        return hashOid;
    }

    private static string? ReadHashAlgorithmIdentifier(AsnReader algorithm)
    {
        var oid = algorithm.ReadObjectIdentifier();
        if (algorithm.HasData)
        {
            var parameterReader = new AsnReader(algorithm.ReadEncodedValue(), AsnEncodingRules.DER);
            parameterReader.ReadNull();
            if (parameterReader.HasData)
            {
                return null;
            }
        }

        return algorithm.HasData ? null : oid;
    }

    private static bool TryReadExplicitInteger(AsnReader parameters, Asn1Tag tag, out System.Numerics.BigInteger value)
    {
        var explicitValue = parameters.ReadSequence(tag);
        value = explicitValue.ReadInteger();
        return !explicitValue.HasData;
    }

    private static bool IsSha256OrStronger(string oid) =>
        oid is Oids.Sha256 or Oids.Sha384 or Oids.Sha512;

    private static bool HasAbsentPostQuantumPublicKeyParameters(X509Certificate2 certificate)
    {
        try
        {
            var outer = new AsnReader(certificate.RawData, AsnEncodingRules.DER).ReadSequence();
            var tbs = outer.ReadSequence();
            if (tbs.PeekTag().HasSameClassAndValue(new Asn1Tag(TagClass.ContextSpecific, 0)))
            {
                _ = tbs.ReadEncodedValue();
            }

            for (var i = 0; i < 5; i++)
            {
                _ = tbs.ReadEncodedValue();
            }

            var subjectPublicKeyInfo = tbs.ReadSequence();
            var algorithm = subjectPublicKeyInfo.ReadSequence();
            var oid = algorithm.ReadObjectIdentifier();
            return Oids.IsPostQuantumSignatureOid(oid) && !algorithm.HasData;
        }
        catch (AsnContentException)
        {
            return false;
        }
    }
}
