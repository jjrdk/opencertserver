using System.Security.Claims;
using System.Security.Cryptography.X509Certificates;

namespace OpenCertServer.Ca.Utils.Ca;

/// <summary>
/// Represents the context for a certificate request after issuance,
/// including the issued certificate, profile, and requestor information.
/// </summary>
public class PostIssuingContext : IssuingContext
{
    /// <summary>
    /// Initializes a new instance of the <see cref="PostIssuingContext"/> class with the specified
    /// request ID, issued certificate, original request, profile, and requestor identity.
    /// </summary>
    /// <param name="requestId">The unique identifier for the certificate request.</param>
    /// <param name="issuedCertificate">The certificate that was issued.</param>
    /// <param name="originalRequest">The original certificate request that was signed.</param>
    /// <param name="profile">The name of the profile used for issuance.</param>
    /// <param name="requestor">The identity of the requestor.</param>
    public PostIssuingContext(
        ReadOnlyMemory<byte> requestId,
        X509Certificate2 issuedCertificate,
        CertificateRequestSnapshot originalRequest,
        string? profile,
        ClaimsIdentity? requestor) : base(requestId, originalRequest, profile, requestor)
    {
        IssuedCertificate = issuedCertificate;
    }

    /// <summary>The certificate that was just signed; set by the pipeline when running
    /// the <see cref="ValidatorPhase.Post"/> phase and <c>null</c> for the pre-sign phases.</summary>
    public X509Certificate2 IssuedCertificate { get; }
}
