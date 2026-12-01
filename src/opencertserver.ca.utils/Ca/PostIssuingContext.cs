using System.Security.Claims;
using System.Security.Cryptography.X509Certificates;

namespace OpenCertServer.Ca.Utils.Ca;

/// <summary>
/// Represents the context for a certificate request after issuance,
/// including the issued certificate, profile, and requestor information.
/// </summary>
public class PostIssuingContext : IssuingContext
{
    public PostIssuingContext(
        ReadOnlyMemory<byte> requestId,
        X509Certificate2 issuedCertificate,
        string? profile,
        ClaimsIdentity? requestor) : base(requestId, profile, requestor)
    {
        IssuedCertificate = issuedCertificate;
    }

    /// <summary>The certificate that was just signed; set by the pipeline when running
    /// the <see cref="ValidatorPhase.Post"/> phase and <c>null</c> for the pre-sign phases.</summary>
    public X509Certificate2 IssuedCertificate { get; }
}
