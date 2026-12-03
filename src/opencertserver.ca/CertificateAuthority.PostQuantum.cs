namespace OpenCertServer.Ca;

using System.Security.Cryptography.X509Certificates;
using OpenCertServer.Ca.Utils.Ca;

public sealed partial class CertificateAuthority
{
    /// <summary>
    /// Creates a self-signed CA profile using a FIPS 204 ML-DSA or FIPS 205 SLH-DSA parameter set.
    /// Native provider support is required; no classical fallback is used.
    /// </summary>
    /// <param name="profileName">The profile identifier.</param>
    /// <param name="distinguishedName">The CA subject.</param>
    /// <param name="certificateValidity">The CA and issued-certificate lifetime.</param>
    /// <param name="algorithmName">The exact parameter-set name, for example ML-DSA-65.</param>
    public static CaProfile CreateSelfSignedPostQuantum(
        string profileName,
        X500DistinguishedName distinguishedName,
        TimeSpan certificateValidity,
        string algorithmName = "ML-DSA-65")
    {
        var key = algorithmName.GeneratePostQuantumKey();
        try
        {
            var request = distinguishedName.CreateCertificateRequest(key);
            var certificate = SelfSignCert(
                X509KeyUsageFlags.DigitalSignature | X509KeyUsageFlags.KeyCertSign | X509KeyUsageFlags.CrlSign,
                certificateValidity,
                request);
            return new CaProfile
            {
                Name = profileName,
                PrivateKey = key,
                CertificateChain = [certificate],
                CertificateValidity = certificateValidity
            };
        }
        catch
        {
            key.Dispose();
            throw;
        }
    }
}
