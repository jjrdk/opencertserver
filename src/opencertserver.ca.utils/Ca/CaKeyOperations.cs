namespace OpenCertServer.Ca.Utils.Ca;

using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;

#pragma warning disable SYSLIB5006 // Native .NET SLH-DSA APIs are experimental.

/// <summary>Creates signing operations independently of the certificate subject's key algorithm.</summary>
public static class CaKeyOperations
{
    /// <summary>Creates an issuer signature generator. RSA retains PKCS#1 v1.5 signing by default.</summary>
    public static X509SignatureGenerator CreateSignatureGenerator(IDisposable key) => key switch
    {
        RSA rsa => X509SignatureGenerator.CreateForRSA(rsa, RSASignaturePadding.Pkcs1),
        ECDsa ecdsa => X509SignatureGenerator.CreateForECDsa(ecdsa),
        MLDsa mlDsa => X509SignatureGenerator.CreateForMLDsa(mlDsa),
        SlhDsa slhDsa => X509SignatureGenerator.CreateForSlhDsa(slhDsa),
        _ => throw new NotSupportedException($"Unsupported CA key algorithm '{key.GetType().Name}'.")
    };

    /// <summary>Creates a request using a key's native signature algorithm.</summary>
    public static CertificateRequest CreateCertificateRequest(this X500DistinguishedName subject, IDisposable key) =>
        key switch
        {
            RSA rsa => new CertificateRequest(subject, rsa, HashAlgorithmName.SHA256, RSASignaturePadding.Pss),
            ECDsa ecdsa => new CertificateRequest(subject, ecdsa, HashAlgorithmName.SHA256),
            MLDsa mlDsa => new CertificateRequest(subject, mlDsa),
            SlhDsa slhDsa => new CertificateRequest(subject, slhDsa),
            _ => throw new NotSupportedException($"Unsupported CA key algorithm '{key.GetType().Name}'.")
        };

    /// <summary>Exports a native classical or post-quantum public key as SubjectPublicKeyInfo.</summary>
    public static byte[] ExportSubjectPublicKeyInfo(this IDisposable key) => key switch
    {
        AsymmetricAlgorithm classical => classical.ExportSubjectPublicKeyInfo(),
        MLDsa mlDsa => mlDsa.ExportSubjectPublicKeyInfo(),
        SlhDsa slhDsa => slhDsa.ExportSubjectPublicKeyInfo(),
        _ => throw new NotSupportedException($"Unsupported CA key algorithm '{key.GetType().Name}'.")
    };

    /// <summary>Generates a native key for an exact FIPS 204 or FIPS 205 parameter-set name.</summary>
    public static IDisposable GeneratePostQuantumKey(this string algorithmName) => algorithmName switch
    {
        "ML-DSA-44" => MLDsa.GenerateKey(MLDsaAlgorithm.MLDsa44),
        "ML-DSA-65" => MLDsa.GenerateKey(MLDsaAlgorithm.MLDsa65),
        "ML-DSA-87" => MLDsa.GenerateKey(MLDsaAlgorithm.MLDsa87),
        "SLH-DSA-SHA2-128s" => SlhDsa.GenerateKey(SlhDsaAlgorithm.SlhDsaSha2_128s),
        "SLH-DSA-SHA2-128f" => SlhDsa.GenerateKey(SlhDsaAlgorithm.SlhDsaSha2_128f),
        "SLH-DSA-SHA2-192s" => SlhDsa.GenerateKey(SlhDsaAlgorithm.SlhDsaSha2_192s),
        "SLH-DSA-SHA2-192f" => SlhDsa.GenerateKey(SlhDsaAlgorithm.SlhDsaSha2_192f),
        "SLH-DSA-SHA2-256s" => SlhDsa.GenerateKey(SlhDsaAlgorithm.SlhDsaSha2_256s),
        "SLH-DSA-SHA2-256f" => SlhDsa.GenerateKey(SlhDsaAlgorithm.SlhDsaSha2_256f),
        "SLH-DSA-SHAKE-128s" => SlhDsa.GenerateKey(SlhDsaAlgorithm.SlhDsaShake128s),
        "SLH-DSA-SHAKE-128f" => SlhDsa.GenerateKey(SlhDsaAlgorithm.SlhDsaShake128f),
        "SLH-DSA-SHAKE-192s" => SlhDsa.GenerateKey(SlhDsaAlgorithm.SlhDsaShake192s),
        "SLH-DSA-SHAKE-192f" => SlhDsa.GenerateKey(SlhDsaAlgorithm.SlhDsaShake192f),
        "SLH-DSA-SHAKE-256s" => SlhDsa.GenerateKey(SlhDsaAlgorithm.SlhDsaShake256s),
        "SLH-DSA-SHAKE-256f" => SlhDsa.GenerateKey(SlhDsaAlgorithm.SlhDsaShake256f),
        _ => throw new ArgumentException($"Unsupported post-quantum signature algorithm '{algorithmName}'.",
            nameof(algorithmName))
    };

    /// <summary>Checks native provider support for a recognized pure post-quantum algorithm.</summary>
    public static bool IsPostQuantumSupported(string algorithmName)
    {
        _ = Oids.GetPostQuantumSignatureOid(algorithmName);
        return algorithmName.StartsWith("ML-DSA-", StringComparison.Ordinal) ? MLDsa.IsSupported : SlhDsa.IsSupported;
    }
}
