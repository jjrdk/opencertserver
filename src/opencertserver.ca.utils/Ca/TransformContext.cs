using System.Security.Claims;
using System.Security.Cryptography.X509Certificates;

namespace OpenCertServer.Ca.Utils.Ca;

/// <summary>
/// Represents the context for a certificate request transformation, including the request, profile, and requestor information.
/// </summary>
public class TransformContext : RequestContext
{
    public TransformContext(
        ReadOnlyMemory<byte> requestId,
        CertificateRequest request,
        string? profile,
        ClaimsIdentity? requestor) : base(requestId, profile, requestor)
    {
        Request = request;
    }

    /// <summary>
    /// Gets the certificate request associated with this transformation context.
    /// </summary>
    public CertificateRequest Request { get; }
}
