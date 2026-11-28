using System.Security.Claims;
using System.Security.Cryptography.X509Certificates;

namespace OpenCertServer.Ca.Utils.Ca;

public sealed class RevokeContext : IssuingContext
{
    /// <summary>
    /// The certificate that was just signed; set by the pipeline when running the <see cref="ValidatorPhase.Post"/>
    /// phase and <c>null</c> for the pre-sign phases.
    /// </summary>
    public required X509Certificate2 IssuedCertificate { get; init; }

    /// <summary>Create a context for a new enrollment / re-enrollment.</summary>
    public static RevokeContext Create(
        string? profile,
        ClaimsIdentity? requestor,
        X509Certificate2 issuedCertificate,
        string? requestId = null,
        CancellationToken cancellationToken = default) =>
        new()
        {
            Profile = profile,
            Requestor = requestor,
            IssuedCertificate = issuedCertificate,
            RequestId = requestId,
            CancellationToken = cancellationToken,
        };
}