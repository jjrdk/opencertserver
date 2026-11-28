using System.Security.Claims;

namespace OpenCertServer.Ca.Utils.Ca;

public class IssuingContext
{
    /// <summary>The issuing profile (may be <c>null</c> for the default profile).</summary>
    public string? Profile { get; init; }

    /// <summary>The authenticated requestor identity, or <c>null</c> when unauthenticated.</summary>
    public ClaimsIdentity? Requestor { get; init; }

    /// <summary>The request-id (from T03) when present, otherwise <c>null</c>.</summary>
    public string? RequestId { get; init; }

    /// <summary>The cancellation token for the operation.</summary>
    public CancellationToken CancellationToken { get; init; }

    /// <summary>
    /// Annotations accumulated by earlier validators (e.g. <see cref="ValidationResult.NeedsApprovalAnnotation"/>).
    /// Earlier validators may append; later validators read the current contents.
    /// </summary>
    public List<string> Annotations { get; } = new();
}