namespace OpenCertServer.Ca.Utils.Ca;

using System.Security.Claims;
using System.Security.Cryptography.X509Certificates;

/// <summary>
/// The context passed to a single <see cref="IValidateCertificateRequests"/>. It carries the request being validated plus the
/// requestor / reenrollment identity, the request-id (from T03, when present), and the annotations accumulated by
/// earlier validators. Validators are read-only on this object except for appending to <see cref="IssuingContext.Annotations"/>.
/// </summary>
public class PreIssuingContext : IssuingContext
{
    /// <summary>
    /// Initializes a new instance of the <see cref="PreIssuingContext"/> class with the specified
    /// request, profile, requestor identity, request ID, and optional reenrollment certificate.
    /// </summary>
    /// <param name="requestId">The unique identifier for the request.</param>
    /// <param name="request">The certificate request being validated.</param>
    /// <param name="originalRequest">The original certificate request.</param>
    /// <param name="profile">The profile associated with the request.</param>
    /// <param name="requestor">The identity of the requestor.</param>
    /// <param name="reenrollingFrom">The certificate being reenrolled from, if applicable.</param>
    public PreIssuingContext(
        ReadOnlyMemory<byte> requestId,
        CertificateRequest request,
        CertificateRequestSnapshot originalRequest,
        string? profile,
        ClaimsIdentity? requestor,
        X509Certificate2? reenrollingFrom = null) : base(requestId, originalRequest, profile, requestor)
    {
        Request = request;
        ReenrollingFrom = reenrollingFrom;
    }

    /// <summary>The certificate request being validated.</summary>
    public CertificateRequest Request { get; }

    /// <summary>The certificate being reenrolled from, for <c>reEnrollment</c> requests (RFC 7030 §4.4).</summary>
    public X509Certificate2? ReenrollingFrom { get; }
}
