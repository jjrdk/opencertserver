using System.Formats.Asn1;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using Microsoft.Extensions.Logging;
using OpenCertServer.Ca.Utils;
using OpenCertServer.Ca.Utils.Ca;
using OpenCertServer.Ca.Utils.Ocsp;

#pragma warning disable SYSLIB5006 // Native .NET post-quantum APIs are experimental.

namespace OpenCertServer.Ca;

public sealed partial class OwnCertificateValidation : IValidateCertificateRequests<PreIssuingContext>
{
    private readonly IStoreCaProfiles _caProfiles;
    private readonly IStoreCertificates _certificateStore;
    private readonly ILogger _logger;

    public OwnCertificateValidation(
        IStoreCaProfiles caProfiles,
        IStoreCertificates certificateStore,
        ILogger<OwnCertificateValidation> logger)
    {
        _caProfiles = caProfiles;
        _certificateStore = certificateStore;
        _logger = logger;
    }

    public uint ValidationOrder => 100;

    public async Task<ValidationResult> Validate(
        PreIssuingContext context,
        CancellationToken cancellationToken = default)
    {
        var reenrollingFrom = context.ReenrollingFrom;
        if (reenrollingFrom == null)
        {
            return ValidationResult.Passed;
        }

        var now = DateTime.UtcNow;
        if (now < reenrollingFrom.NotBefore.ToUniversalTime()
         || now > reenrollingFrom.NotAfter.ToUniversalTime())
        {
            LogReEnrollmentOutsideValidityPeriod(reenrollingFrom.Thumbprint);
            return ValidationResult.Reject("Re-enrollment certificate is outside its validity period");
        }

        var caProfile = await _caProfiles.GetProfile(context.Profile, cancellationToken).ConfigureAwait(false);
        if (!IsIssuedBy(reenrollingFrom, caProfile.CertificateChain))
        {
            LogCouldNotValidateReEnrollmentFromReEnrollingFrom(reenrollingFrom.IssuerName.Name);
            return ValidationResult.Reject("Re-enrollment certificate is not issued by this CA");
        }

        // The issuer signature proves CA ownership, not profile membership: profiles may share a key.
        var issuingProfile = await _certificateStore
            .GetIssuingProfile(reenrollingFrom.Thumbprint, cancellationToken).ConfigureAwait(false);
        if (issuingProfile == null
         || !string.Equals(issuingProfile, caProfile.Name, StringComparison.Ordinal))
        {
            LogReEnrollmentProfileMismatch(reenrollingFrom.Thumbprint, issuingProfile, caProfile.Name);
            return ValidationResult.Reject("Re-enrollment certificate issuing profile is unknown or does not match the requested profile");
        }

        var (_, status, _) = await _certificateStore
            .GetCertificateStatus(CertId.Create(reenrollingFrom, HashAlgorithmName.SHA256), cancellationToken)
            .ConfigureAwait(false);
        if (status == CertificateStatus.Revoked)
        {
            LogReEnrollmentFromRevokedCertificate(reenrollingFrom.GetSerialNumberString());
            return ValidationResult.Reject("Re-enrollment certificate is revoked");
        }

        return ValidationResult.Passed;
    }

    /// <summary>
    /// Whether <paramref name="certificate"/> was signed by one of the profile's CA certificates.
    /// Comparing the issuer name is not enough: any self-signed certificate can carry the CA's
    /// name (#96). Verifying the signature directly also works when the profile contains only
    /// an intermediate and the platform chain builder cannot build a complete path to a root.
    /// Expiration and revocation are handled separately from this issuer check.
    /// </summary>
    private static bool IsIssuedBy(X509Certificate2 certificate, X509Certificate2Collection caCertificates)
    {
        foreach (var issuer in caCertificates)
        {
            if (string.Equals(certificate.IssuerName.Name, issuer.SubjectName.Name,
                    StringComparison.OrdinalIgnoreCase)
             && HasValidSignature(certificate, issuer))
            {
                return true;
            }
        }

        return false;
    }

    private static bool HasValidSignature(X509Certificate2 certificate, X509Certificate2 issuer)
    {
        var certificateReader = new AsnReader(certificate.RawData, AsnEncodingRules.DER);
        var certificateSequence = certificateReader.ReadSequence();
        var tbsCertificate = certificateSequence.ReadEncodedValue();
        var signatureAlgorithm = certificateSequence.ReadEncodedValue();
        var signature = certificateSequence.ReadBitString(out var unusedBitCount);
        certificateSequence.ThrowIfNotEmpty();
        certificateReader.ThrowIfNotEmpty();
        if (unusedBitCount != 0)
        {
            return false;
        }

        var tbsReader = new AsnReader(tbsCertificate, AsnEncodingRules.DER);
        var tbsSequence = tbsReader.ReadSequence();
        if (tbsSequence.PeekTag().TagClass == TagClass.ContextSpecific
         && tbsSequence.PeekTag().TagValue == 0)
        {
            tbsSequence.ReadEncodedValue();
        }

        tbsSequence.ReadIntegerBytes();
        var tbsSignatureAlgorithm = tbsSequence.ReadEncodedValue();
        if (!tbsSignatureAlgorithm.Span.SequenceEqual(signatureAlgorithm.Span))
        {
            return false;
        }

        var signatureAlgorithmOid = certificate.SignatureAlgorithm.Value;
        if (signatureAlgorithmOid == null)
        {
            return false;
        }

        if (Oids.IsPostQuantumSignatureOid(signatureAlgorithmOid))
        {
            return HasValidPostQuantumSignature(
                tbsCertificate,
                signatureAlgorithm,
                signatureAlgorithmOid,
                signature,
                issuer);
        }

        if (signatureAlgorithmOid is not (
            Oids.RsaPss or Oids.RsaPkcs1Sha256 or Oids.RsaPkcs1Sha384 or Oids.RsaPkcs1Sha512
         or Oids.RsaPkcs1Sha1
         or Oids.ECDsaWithSha256 or Oids.ECDsaWithSha384 or Oids.ECDsaWithSha512
         or Oids.ECDsaWithSha1))
        {
            return false;
        }

        var isRsaPss = signatureAlgorithmOid == Oids.RsaPss;
        HashAlgorithmName hashAlgorithm;
        try
        {
            hashAlgorithm = isRsaPss
                ? GetRsaPssHashAlgorithm(signatureAlgorithm)
                : signatureAlgorithmOid.GetHashAlgorithmNameFromOid();
        }
        catch (Exception exception) when (exception is AsnContentException or CryptographicException)
        {
            return false;
        }

        if (issuer.GetRSAPublicKey() is { } rsa)
        {
            using (rsa)
            {
                var padding = signatureAlgorithmOid switch
                {
                    Oids.RsaPss => RSASignaturePadding.Pss,
                    Oids.RsaPkcs1Sha256 or Oids.RsaPkcs1Sha384 or Oids.RsaPkcs1Sha512
                     or Oids.RsaPkcs1Sha1 => RSASignaturePadding.Pkcs1,
                    _ => null
                };
                return padding != null
                 && rsa.VerifyData(tbsCertificate.Span, signature, hashAlgorithm, padding);
            }
        }

        if (issuer.GetECDsaPublicKey() is { } ecdsa)
        {
            using (ecdsa)
            {
                return signatureAlgorithmOid is Oids.ECDsaWithSha256 or Oids.ECDsaWithSha384 or Oids.ECDsaWithSha512
                     or Oids.ECDsaWithSha1
                 && ecdsa.VerifyData(
                        tbsCertificate.Span,
                        signature,
                        hashAlgorithm,
                        DSASignatureFormat.Rfc3279DerSequence);
            }
        }

        return false;
    }

    private static bool HasValidPostQuantumSignature(
        ReadOnlyMemory<byte> tbsCertificate,
        ReadOnlyMemory<byte> encodedSignatureAlgorithm,
        string signatureAlgorithmOid,
        ReadOnlyMemory<byte> signature,
        X509Certificate2 issuer)
    {
        var algorithmReader = new AsnReader(encodedSignatureAlgorithm, AsnEncodingRules.DER);
        var algorithm = algorithmReader.ReadSequence();
        if (algorithm.ReadObjectIdentifier() != signatureAlgorithmOid || algorithm.HasData)
        {
            return false;
        }

        algorithm.ThrowIfNotEmpty();
        algorithmReader.ThrowIfNotEmpty();

        var issuerPublicKey = issuer.PublicKey;
        if (issuerPublicKey.Oid.Value != signatureAlgorithmOid
         || issuerPublicKey.EncodedParameters?.RawData is { Length: > 0 })
        {
            return false;
        }

        try
        {
            if (signatureAlgorithmOid is Oids.MLDsa44 or Oids.MLDsa65 or Oids.MLDsa87)
            {
                using var mlDsa = issuerPublicKey.GetMLDsaPublicKey();
                return mlDsa != null
                 && Oids.GetPostQuantumSignatureOid(mlDsa.Algorithm.Name).Value == signatureAlgorithmOid
                 && mlDsa.VerifyData(tbsCertificate.Span, signature.Span);
            }

            using var slhDsa = issuerPublicKey.GetSlhDsaPublicKey();
            return slhDsa != null
             && Oids.GetPostQuantumSignatureOid(slhDsa.Algorithm.Name).Value == signatureAlgorithmOid
             && slhDsa.VerifyData(tbsCertificate.Span, signature.Span);
        }
        catch (Exception exception) when (exception is CryptographicException or NotSupportedException)
        {
            return false;
        }
    }

    private static HashAlgorithmName GetRsaPssHashAlgorithm(ReadOnlyMemory<byte> encodedAlgorithm)
    {
        var reader = new AsnReader(encodedAlgorithm, AsnEncodingRules.DER);
        var algorithm = reader.ReadSequence();
        if (algorithm.ReadObjectIdentifier() != Oids.RsaPss)
        {
            throw new CryptographicException("Invalid RSASSA-PSS algorithm identifier.");
        }

        var hashAlgorithm = HashAlgorithmName.SHA1;
        var maskHashAlgorithm = HashAlgorithmName.SHA1;
        var saltLength = 20;
        var trailerField = 1;
        if (algorithm.HasData)
        {
            var parameters = algorithm.ReadSequence();
            var previousTagValue = -1;
            while (parameters.HasData)
            {
                var tag = parameters.PeekTag();
                if (tag.TagClass != TagClass.ContextSpecific || tag.TagValue <= previousTagValue)
                {
                    throw new CryptographicException("Invalid RSASSA-PSS parameters.");
                }

                previousTagValue = tag.TagValue;
                switch (tag.TagValue)
                {
                    case 0:
                        hashAlgorithm = ReadHashAlgorithm(parameters.ReadSequence(
                            new Asn1Tag(TagClass.ContextSpecific, 0, isConstructed: true)));
                        break;
                    case 1:
                        maskHashAlgorithm = ReadMaskGenerationHashAlgorithm(parameters.ReadSequence(
                            new Asn1Tag(TagClass.ContextSpecific, 1, isConstructed: true)));
                        break;
                    case 2:
                        saltLength = ReadExplicitInteger(parameters, 2);
                        break;
                    case 3:
                        trailerField = ReadExplicitInteger(parameters, 3);
                        break;
                    default:
                        throw new CryptographicException("Unsupported RSASSA-PSS parameter.");
                }
            }
        }

        algorithm.ThrowIfNotEmpty();
        reader.ThrowIfNotEmpty();
        var expectedSaltLength = hashAlgorithm == HashAlgorithmName.SHA1 ? 20
            : hashAlgorithm == HashAlgorithmName.SHA256 ? 32
            : hashAlgorithm == HashAlgorithmName.SHA384 ? 48
            : hashAlgorithm == HashAlgorithmName.SHA512 ? 64
            : -1;
        if (maskHashAlgorithm != hashAlgorithm || saltLength != expectedSaltLength || trailerField != 1)
        {
            throw new CryptographicException("Unsupported RSASSA-PSS parameters.");
        }

        return hashAlgorithm;
    }

    private static HashAlgorithmName ReadHashAlgorithm(AsnReader algorithm)
    {
        var hashAlgorithm = ReadHashAlgorithmIdentifier(algorithm);
        algorithm.ThrowIfNotEmpty();
        return hashAlgorithm;
    }

    private static HashAlgorithmName ReadMaskGenerationHashAlgorithm(AsnReader algorithm)
    {
        var maskGenerationAlgorithm = algorithm.ReadSequence();
        if (maskGenerationAlgorithm.ReadObjectIdentifier() != Oids.Mgf1
         || !maskGenerationAlgorithm.HasData)
        {
            throw new CryptographicException("Unsupported RSASSA-PSS mask generation algorithm.");
        }

        var hashAlgorithmReader = new AsnReader(maskGenerationAlgorithm.ReadEncodedValue(), AsnEncodingRules.DER);
        var hashAlgorithm = ReadHashAlgorithmIdentifier(hashAlgorithmReader);
        hashAlgorithmReader.ThrowIfNotEmpty();
        maskGenerationAlgorithm.ThrowIfNotEmpty();
        algorithm.ThrowIfNotEmpty();
        return hashAlgorithm;
    }

    private static HashAlgorithmName ReadHashAlgorithmIdentifier(AsnReader reader)
    {
        var algorithm = reader.ReadSequence();
        var hashAlgorithm = algorithm.ReadObjectIdentifier() switch
        {
            Oids.Sha1 => HashAlgorithmName.SHA1,
            Oids.Sha256 => HashAlgorithmName.SHA256,
            Oids.Sha384 => HashAlgorithmName.SHA384,
            Oids.Sha512 => HashAlgorithmName.SHA512,
            _ => throw new CryptographicException("Unsupported RSASSA-PSS hash algorithm.")
        };
        if (algorithm.HasData)
        {
            algorithm.ReadNull();
        }

        algorithm.ThrowIfNotEmpty();
        return hashAlgorithm;
    }

    private static int ReadExplicitInteger(AsnReader reader, int tagValue)
    {
        var explicitValue = reader.ReadSequence(
            new Asn1Tag(TagClass.ContextSpecific, tagValue, isConstructed: true));
        var value = explicitValue.ReadInteger();
        explicitValue.ThrowIfNotEmpty();
        if (value < 0 || value > int.MaxValue)
        {
            throw new CryptographicException("Invalid RSASSA-PSS integer parameter.");
        }

        return (int)value;
    }

    [LoggerMessage(LogLevel.Error, "Could not validate re-enrollment from {ReenrollingFrom}")]
    partial void LogCouldNotValidateReEnrollmentFromReEnrollingFrom(string reenrollingFrom);

    [LoggerMessage(LogLevel.Warning, "Re-enrollment refused: certificate {SerialNumber} is revoked")]
    partial void LogReEnrollmentFromRevokedCertificate(string serialNumber);

    [LoggerMessage(LogLevel.Warning, "Re-enrollment refused: certificate {Thumbprint} is outside its validity period")]
    partial void LogReEnrollmentOutsideValidityPeriod(string thumbprint);

    [LoggerMessage(LogLevel.Warning,
        "Re-enrollment refused: certificate {Thumbprint} issuing profile {IssuingProfile} does not match requested profile {RequestedProfile}, or is unknown")]
    partial void LogReEnrollmentProfileMismatch(string thumbprint, string? issuingProfile, string requestedProfile);
}
