using System.Security.Claims;

namespace OpenCertServer.Ca.Utils.Ca;

/// <summary>
/// Represents the context for a certificate request, including the request ID, profile, and requestor information.
/// </summary>
public abstract class RequestContext
{
    /// <summary>
    /// Initializes a new instance of the <see cref="RequestContext"/> class with the specified request ID, profile,
    /// and requestor identity.
    /// </summary>
    /// <param name="requestId">The unique identifier for the request.</param>
    /// <param name="profile">The profile associated with the request.</param>
    /// <param name="requestor">The identity of the requestor.</param>
    protected RequestContext(
        ReadOnlyMemory<byte> requestId,
        string? profile,
        ClaimsIdentity? requestor)
    {
        RequestId = requestId;
        Profile = profile;
        Requestor = requestor;
    }

    /// <summary>The issuing profile (may be <c>null</c> for the default profile).</summary>
    public string? Profile { get; }

    /// <summary>The authenticated requestor identity, or <c>null</c> when unauthenticated.</summary>
    public ClaimsIdentity? Requestor { get; }

    /// <summary>The request-id.</summary>
    public ReadOnlyMemory<byte> RequestId { get; }

    /// <summary>
    /// Annotations accumulated by earlier validators (e.g. <see cref="ValidationResult.NeedsApprovalAnnotation"/>).
    /// Earlier validators may append; later validators read the current contents.
    /// </summary>
    public List<string> Annotations { get; } = new();
}
