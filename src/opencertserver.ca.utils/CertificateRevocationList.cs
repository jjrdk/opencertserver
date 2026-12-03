namespace OpenCertServer.Ca.Utils;

using System.Formats.Asn1;
using System.Numerics;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using Ca;
using X509Extensions;

#pragma warning disable SYSLIB5006 // Native .NET SLH-DSA APIs are experimental.

/// <summary>
/// Defines a Certificate Revocation List (CRL).
/// </summary>
public class CertificateRevocationList
{
    /// <summary>
    /// Initializes a new instance of the <see cref="CertificateRevocationList"/> class.
    /// </summary>
    /// <param name="version">The CRL format version.</param>
    /// <param name="signatureAlgorithm">The signature algorithm used.</param>
    /// <param name="issuer">The distinguished name of the CRL issuer.</param>
    /// <param name="thisUpdate">The <see cref="DateTimeOffset"/> when the CRL was issued.</param>
    /// <param name="nextUpdate">The <see cref="DateTimeOffset"/> when the next CRL will be issued.</param>
    /// <param name="revokedCertificates">The <see cref="List{T}"/> of revoked <see cref="RevokedCertificates"/>.</param>
    /// <param name="extensions">The CRL extensions.</param>
    /// <remarks>
    /// <para>
    /// If the <paramref name="extensions"/> is not null, it must contain a <see cref="X509CrlNumberExtension"/> which defines a positive CRL number.
    /// </para>
    /// </remarks>
    public CertificateRevocationList(
        TypeVersion version,
        HashAlgorithmName signatureAlgorithm,
        X500DistinguishedName issuer,
        DateTimeOffset thisUpdate,
        DateTimeOffset? nextUpdate,
        IEnumerable<RevokedCertificate> revokedCertificates,
        IEnumerable<X509Extension>? extensions = null)
    {
        Extensions = extensions == null
            ? [new X509CrlNumberExtension(BigInteger.One, false)]
            : extensions.ToList().AsReadOnly();

        if (!Extensions.Any(e => e is X509CrlNumberExtension))
        {
            throw new ArgumentException("CRL extensions must include a CRL number extension.", nameof(extensions));
        }

        if (CrlNumber < 0)
        {
            throw new ArgumentException("CRL number must be non-negative.", nameof(extensions));
        }

        Version = version;
        SignatureAlgorithm = signatureAlgorithm;
        Issuer = issuer;
        ThisUpdate = thisUpdate;
        NextUpdate = nextUpdate;
        RevokedCertificates = revokedCertificates.ToList().AsReadOnly();
    }

    /// <summary>
    /// Gets the list of revoked certificates.
    /// </summary>
    public IReadOnlyCollection<RevokedCertificate> RevokedCertificates { get; set; }

    /// <summary>
    /// Gets the CRL version.
    /// </summary>
    public TypeVersion Version { get; }

    /// <summary>
    /// Gets the CRL number.
    /// </summary>
    public BigInteger CrlNumber
    {
        get { return Extensions.OfType<X509CrlNumberExtension>().FirstOrDefault()?.CrlNumber ?? BigInteger.Zero; }
    }

    /// <summary>
    /// Gets the signature algorithm used.
    /// </summary>
    public HashAlgorithmName SignatureAlgorithm { get; }

    /// <summary>
    /// Gets the issuer distinguished name.
    /// </summary>
    public X500DistinguishedName Issuer { get; }

    /// <summary>
    /// Gets the <see cref="DateTimeOffset"/> for this update.
    /// </summary>
    public DateTimeOffset ThisUpdate { get; }

    /// <summary>
    /// Gets the <see cref="DateTimeOffset"/> for the next update.
    /// </summary>
    public DateTimeOffset? NextUpdate { get; }

    /// <summary>
    /// Gets the CRL extensions.
    /// </summary>
    public IReadOnlyCollection<X509Extension> Extensions { get; }

    /// <summary>
    /// Executes the LoadPem operation.
    /// </summary>
    public static CertificateRevocationList LoadPem(
        ReadOnlySpan<char> pemCrl,
        IDisposable? issuerPublicKey = null)
    {
        pemCrl = pemCrl.Trim("-----BEGIN X509 CRL-----").Trim("-----END X509 CRL-----");
        var pemBytes = Convert.FromBase64String(pemCrl.ToString());
        return Load(pemBytes, issuerPublicKey);
    }

    /// <summary>
    /// Executes the Build operation.
    /// </summary>
    public byte[] Build(HashAlgorithmName hashAlgorithmName, IDisposable signingKey)
    {
        var tbsCertList = WriteTbsCertList(hashAlgorithmName, signingKey);
        var hashAlgo = Oids.GetSignatureAlgorithmOid(hashAlgorithmName, signingKey);
        var signature = signingKey switch
        {
            RSA rsa => rsa.SignData(tbsCertList, hashAlgorithmName, RSASignaturePadding.Pss),
            ECDsa ecdsa => ecdsa.SignData(tbsCertList, hashAlgorithmName, DSASignatureFormat.Rfc3279DerSequence),
            MLDsa mlDsa => mlDsa.SignData(tbsCertList),
            SlhDsa slhDsa => slhDsa.SignData(tbsCertList),
            _ => throw new NotSupportedException($"Signing key type {signingKey.GetType()} not supported.")
        };
        var writer = new AsnWriter(AsnEncodingRules.DER);
        using (writer.PushSequence())
        {
            // CertificateList
            writer.WriteEncodedValue(tbsCertList); // tbsCertList
            WriteAlgorithmIdentifier(writer, hashAlgo, signingKey, hashAlgorithmName); // signatureAlgorithm
            writer.WriteBitString(signature);
        }

        return writer.Encode();
    }

    /// <summary>
    /// Writes an AlgorithmIdentifier SEQUENCE with the OID and appropriate parameters.
    /// </summary>
    private static void WriteAlgorithmIdentifier(
        AsnWriter writer,
        string oid,
        IDisposable key,
        HashAlgorithmName hashAlgorithmName)
    {
        using (writer.PushSequence())
        {
            writer.WriteObjectIdentifier(oid);
            switch (key)
            {
                case RSA when oid == "1.2.840.113549.1.1.10": // rsassa-pss: write PSS params
                    WriteRsaPssParams(writer, hashAlgorithmName);
                    break;
                case RSA: // PKCS#1 v1.5: parameters MUST be NULL
                    writer.WriteNull();
                    break;
                case ECDsa: // ECDSA: parameters absent
                    break;
            }
        }
    }

    /// <summary>
    /// Writes RSASSA-PSS-params for the specified hash algorithm with matching MGF1 and salt length.
    /// </summary>
    private static void WriteRsaPssParams(AsnWriter writer, HashAlgorithmName hashAlgorithmName)
    {
        // RSASSA-PSS-params ::= SEQUENCE {
        //   hashAlgorithm      [0] HashAlgorithm     DEFAULT sha1,
        //   maskGenAlgorithm   [1] MaskGenAlgorithm  DEFAULT mgf1SHA1,
        //   saltLength         [2] INTEGER           DEFAULT 20,
        //   trailerField       [3] TrailerField       DEFAULT trailerFieldBC }
        var (hashOid, saltLength) = GetPssHashParams(hashAlgorithmName);
        using (writer.PushSequence())
        {
            // hashAlgorithm [0]
            using (writer.PushSequence(new Asn1Tag(TagClass.ContextSpecific, 0, isConstructed: true)))
            {
                using (writer.PushSequence())
                {
                    writer.WriteObjectIdentifier(hashOid);
                    writer.WriteNull();
                }
            }

            // maskGenAlgorithm [1] = mgf1 with same hash
            using (writer.PushSequence(new Asn1Tag(TagClass.ContextSpecific, 1, isConstructed: true)))
            {
                using (writer.PushSequence())
                {
                    writer.WriteObjectIdentifier("1.2.840.113549.1.1.8"); // id-mgf1
                    using (writer.PushSequence())
                    {
                        writer.WriteObjectIdentifier(hashOid);
                        writer.WriteNull();
                    }
                }
            }

            // saltLength [2]
            using (writer.PushSequence(new Asn1Tag(TagClass.ContextSpecific, 2, isConstructed: true)))
            {
                writer.WriteInteger(saltLength);
            }
        }
    }

    private static (string Oid, int SaltLength) GetPssHashParams(HashAlgorithmName hashAlgorithmName)
    {
        if (hashAlgorithmName == HashAlgorithmName.SHA256)
        {
            return ("2.16.840.1.101.3.4.2.1", 32);
        }

        if (hashAlgorithmName == HashAlgorithmName.SHA384)
        {
            return ("2.16.840.1.101.3.4.2.2", 48);
        }

        return hashAlgorithmName == HashAlgorithmName.SHA512
            ? ("2.16.840.1.101.3.4.2.3", 64)
            // Default to SHA-256 for any other algorithm
            : ("2.16.840.1.101.3.4.2.1", 32);
    }

    /// <summary>
    /// Computes the RFC 5280 §4.2.1.2 key identifier (SHA-1 of the public key bit string)
    /// from a DER-encoded SubjectPublicKeyInfo.
    /// </summary>
    private static byte[] ComputeKeyIdentifierFromSpki(byte[] spki)
    {
        var reader = new AsnReader(spki, AsnEncodingRules.DER);
        var spkiSeq = reader.ReadSequence();
        _ = spkiSeq.ReadSequence(); // skip AlgorithmIdentifier
        var publicKeyBits = spkiSeq.ReadBitString(out _);
        return SHA1.HashData(publicKeyBits);
    }

    /// <summary>
    /// Executes the WriteTbsCertList operation.
    /// </summary>
    private byte[] WriteTbsCertList(HashAlgorithmName hashAlgorithmName, IDisposable signingKey)
    {
        // Fix 3: use actual signing key type for OID determination (not a temporary RSA placeholder)
        var hashAlgoOid = Oids.GetSignatureAlgorithmOid(hashAlgorithmName, signingKey);

        // Auto-inject authorityKeyIdentifier if not already in extensions
        var allExtensions = Extensions.ToList();
        if (allExtensions.All(e => e.Oid?.Value != "2.5.29.35"))
        {
            var spki = signingKey.ExportSubjectPublicKeyInfo();
            // Compute the SHA-1 hash of the public key bit string (RFC 5280 §4.2.1.2 method 1)
            var keyIdentifier = ComputeKeyIdentifierFromSpki(spki);
            allExtensions.Add(X509AuthorityKeyIdentifierExtension.CreateFromSubjectKeyIdentifier(keyIdentifier));
        }

        var tbsCertSequenceWriter = new AsnWriter(AsnEncodingRules.DER);
        using (tbsCertSequenceWriter.PushSequence())
        {
            // TBSCertList
            tbsCertSequenceWriter.WriteInteger((int)Version); // version
            // Fix 3+4: write inner signature AlgorithmIdentifier with actual key type and correct params
            WriteAlgorithmIdentifier(tbsCertSequenceWriter, hashAlgoOid, signingKey, hashAlgorithmName);

            // Write Distinguished Name
            Issuer.Encode(tbsCertSequenceWriter);

            tbsCertSequenceWriter.WriteUtcTime(ThisUpdate);
            if (NextUpdate.HasValue)
            {
                tbsCertSequenceWriter.WriteUtcTime(NextUpdate.Value);
            }

            // Fix 7: only write revokedCertificates SEQUENCE when there are entries
            if (RevokedCertificates.Count > 0)
            {
                using (tbsCertSequenceWriter.PushSequence())
                {
                    foreach (var revokedCertificate in RevokedCertificates)
                    {
                        revokedCertificate.Encode(tbsCertSequenceWriter);
                    }
                }
            }

            // extensions
            if (allExtensions.Count > 0)
            {
                using (tbsCertSequenceWriter.PushSequence(new Asn1Tag(TagClass.ContextSpecific, 0)))
                {
                    using (tbsCertSequenceWriter.PushSequence())
                    {
                        foreach (var extension in allExtensions)
                        {
                            extension.Encode(tbsCertSequenceWriter);
                        }
                    }
                }
            }
        }

        return tbsCertSequenceWriter.Encode();
    }

    /// <summary>
    /// Reads and verifies a DER-encoded CRL using the issuer's public key.
    /// </summary>
    /// <param name="crl">The DER encoded certificate revocation list.</param>
    /// <param name="issuerPublicKey">The public key of the issuer.</param>
    /// <returns>A populated instance of a <see cref="CertificateRevocationList"/>.</returns>
    /// <exception cref="CryptographicException">Raised if the signature cannot be verified or the content is malformed.</exception>
    public static CertificateRevocationList Load(ReadOnlyMemory<byte> crl, IDisposable? issuerPublicKey = null)
    {
        // CRL ::= SEQUENCE {
        //     tbsCertList             TBSCertList,
        //     signatureAlgorithm      AlgorithmIdentifier,
        //     signatureValue          BIT STRING
        // }

        var tbsSpan = issuerPublicKey == null ? ReadOnlySpan<byte>.Empty : ReadSignedContent(crl);

        var reader = new AsnReader(crl, AsnEncodingRules.DER);
        var certificateList = reader.ReadSequence();
        var tbsCertList = certificateList.ReadSequence();
        // Capture outer AlgorithmIdentifier bytes before consuming for RFC 5280 §5.1.1.2 comparison
        var outerAlgEncoded = certificateList.PeekEncodedValue().ToArray();
        var algoIdentifier = certificateList.ReadSequence();
        reader.ThrowIfNotEmpty();
        var signature = certificateList.ReadBitString(out _, Asn1Tag.PrimitiveBitString);

        var outerOid = algoIdentifier.ReadObjectIdentifier(Asn1Tag.ObjectIdentifier);
        var signatureAlgo = outerOid.GetHashAlgorithmNameFromOid();
        ValidatePostQuantumAlgorithm(outerOid, signatureAlgo, algoIdentifier, issuerPublicKey);

        if (issuerPublicKey != null && !issuerPublicKey.VerifySignature(tbsSpan, signature, signatureAlgo))
        {
            throw new CryptographicException("CRL signature verification failed.");
        }

        var version = tbsCertList.ReadVersion();

        // RFC 5280 §5.1.1.2: read inner signatureAlgorithm and verify it is identical (OID + parameters)
        var innerAlgEncoded = tbsCertList.PeekEncodedValue().ToArray();
        var innerAlgoSeq = tbsCertList.ReadSequence();
        var innerOid = innerAlgoSeq.ReadObjectIdentifier(Asn1Tag.ObjectIdentifier);
        if (!outerAlgEncoded.AsSpan().SequenceEqual(innerAlgEncoded))
        {
            throw new CryptographicException(
                $"CRL inner signature algorithm '{innerOid}' does not match outer algorithm '{outerOid}'. RFC 5280 §5.1.1.2 requires these to be identical.");
        }

        var distinguishedName = tbsCertList.ReadDistinguishedName();

        // thisUpdate
        var thisUpdate = tbsCertList.ReadX509Time();

        // nextUpdate
        var nextUpdate = tbsCertList.ReadOptionalX509Time();

        // revokedCertificates
        var list = tbsCertList.ReadRevokedCertificates(version);
        X509Extension[] crlExtensionList = [];
        if (version > 0 && tbsCertList.HasData)
        {
            var crlExtensionsExplicit =
                tbsCertList.ReadSequence(new Asn1Tag(TagClass.ContextSpecific, 0));
            var crlExtensions = crlExtensionsExplicit.ReadSequence();
            crlExtensionsExplicit.ThrowIfNotEmpty();

            crlExtensionList = [.. crlExtensions.ReadCrlExtensions()];
        }

        tbsCertList.ThrowIfNotEmpty();

        return new CertificateRevocationList(
            (TypeVersion)version,
            signatureAlgo,
            distinguishedName,
            thisUpdate,
            nextUpdate,
            list,
            crlExtensionList);
    }

    /// <summary>
    /// Verifies the signature of a DER-encoded CRL using the issuer's public key.
    /// </summary>
    /// <param name="crl">The DER encoded CRL.</param>
    /// <param name="issuerPublicKey">The public key of the CRL issuer.</param>
    /// <returns><c>True</c> if the signature is verified, otherwise <c>False</c></returns>
    /// <exception cref="CryptographicException">Thrown if the content is malformed.</exception>
    public static bool VerifyCrlSignature(ReadOnlyMemory<byte> crl, IDisposable issuerPublicKey)
    {
        var tbsSpan = ReadSignedContent(crl);

        // Now read the outer SEQUENCE again to get to signatureAlgorithm and signatureValue
        var reader = new AsnReader(crl, AsnEncodingRules.DER);
        var certificateList = reader.ReadSequence(Asn1Tag.Sequence);
        reader.ThrowIfNotEmpty(); // Ensure we consumed only tbsCertList so far? No — continue

        // 1. Read tbsCertList (first SEQUENCE)
        var tbs = certificateList.ReadSequence(Asn1Tag.Sequence);

        // 2. Read signatureAlgorithm
        var encodedAlgorithm = certificateList.PeekEncodedValue();
        var signatureAlgorithm = certificateList.ReadSequence(Asn1Tag.Sequence);
        var oid = signatureAlgorithm.ReadObjectIdentifier(Asn1Tag.ObjectIdentifier);

        // Map OID to HashAlgorithmName
        var hashAlgorithm = oid.GetHashAlgorithmNameFromOid();
        ValidatePostQuantumAlgorithm(oid, hashAlgorithm, signatureAlgorithm, issuerPublicKey);
        if (hashAlgorithm == default)
        {
            _ = tbs.ReadVersion();
            if (!encodedAlgorithm.Span.SequenceEqual(tbs.ReadEncodedValue().Span))
            {
                throw new CryptographicException("CRL inner and outer post-quantum algorithms must match.");
            }
        }

        // 3. Read signatureValue (BIT STRING)
        var signatureValue = certificateList.ReadBitString(out var unusedBits, Asn1Tag.ConstructedBitString);
        if (unusedBits != 0)
        {
            throw new CryptographicException("Signature BIT STRING has unused bits != 0");
        }

        certificateList.ThrowIfNotEmpty();

        // Remove leading zero if present (some implementations add it)
        var signature = issuerPublicKey is not (MLDsa or SlhDsa) && signatureValue.Length > 0 && signatureValue[0] == 0
            ? signatureValue.AsSpan(1).ToArray()
            : signatureValue;
        return issuerPublicKey.VerifySignature(tbsSpan, signature, hashAlgorithm);
    }

    private static void ValidatePostQuantumAlgorithm(
        string oid, HashAlgorithmName hash, AsnReader parameters, IDisposable? key)
    {
        if (hash == default && parameters.HasData)
        {
            throw new CryptographicException("Post-quantum signature algorithm parameters must be absent.");
        }

        if (key is MLDsa or SlhDsa && oid != Oids.GetSignatureAlgorithmOid(default, key))
        {
            throw new CryptographicException("The CRL algorithm does not match the post-quantum issuer key.");
        }
    }

    /// <summary>
    /// Executes the ReadSignedContent operation.
    /// </summary>
    private static ReadOnlySpan<byte> ReadSignedContent(ReadOnlyMemory<byte> crlDer)
    {
        // Read outer SEQUENCE, get content span (tbs + alg + sig)
        AsnDecoder.ReadSequence(crlDer.Span, AsnEncodingRules.DER, out var contentOffset, out var contentLength,
            out _, Asn1Tag.Sequence);
        var contentSpan = crlDer.Span.Slice(contentOffset, contentLength);

        // Read tbsCertList SEQUENCE, calculate its full encoded length
        AsnDecoder.ReadSequence(contentSpan, AsnEncodingRules.DER, out var tbsOffset, out var tbsLength, out _,
            Asn1Tag.Sequence);
        var tbsSpan = contentSpan[..(tbsOffset + tbsLength)];
        return tbsSpan;
    }
}
