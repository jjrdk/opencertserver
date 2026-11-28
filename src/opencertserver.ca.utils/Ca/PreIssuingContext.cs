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
    /// <summary>The certificate request being validated.</summary>
    public required CertificateRequest Request { get; init; }

    /// <summary>The certificate being reenrolled from, for <c>reEnrollment</c> requests (RFC 7030 §4.4).</summary>
    public X509Certificate2? ReenrollingFrom { get; init; }

    /// <summary>Create a context for a new enrollment / re-enrollment.</summary>
    public static PreIssuingContext Create(
        CertificateRequest request,
        string? profile,
        ClaimsIdentity? requestor,
        X509Certificate2? reenrollingFrom = null,
        string? requestId = null,
        CancellationToken cancellationToken = default) =>
        new()
        {
            Request = request,
            Profile = profile,
            Requestor = requestor,
            ReenrollingFrom = reenrollingFrom,
            RequestId = requestId,
            CancellationToken = cancellationToken,
        };
}