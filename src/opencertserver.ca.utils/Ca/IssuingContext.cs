using System.Security.Claims;

namespace OpenCertServer.Ca.Utils.Ca;

/// <summary>
/// Represents the context for a certificate request issuance, including the request ID, profile,
/// and requestor information.
/// </summary>
public abstract class IssuingContext : RequestContext
{
    /// <summary>
    /// Initializes a new instance of the <see cref="IssuingContext"/> class with the specified request ID,
    /// profile, and requestor identity.
    /// </summary>
    /// <param name="requestId">The request ID.</param>
    /// <param name="originalRequest">The original certificate request.</param>
    /// <param name="profile">The issuing profile.</param>
    /// <param name="requestor">The authenticated requestor identity.</param>
    protected IssuingContext(
        ReadOnlyMemory<byte> requestId,
        CertificateRequestSnapshot originalRequest,
        string? profile,
        ClaimsIdentity? requestor) : base(requestId, profile, requestor)
    {
        OriginalRequest = originalRequest;
    }

    /// <summary>The original certificate request.</summary>
    public CertificateRequestSnapshot OriginalRequest { get; }
}
