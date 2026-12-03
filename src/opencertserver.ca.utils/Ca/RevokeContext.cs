namespace OpenCertServer.Ca.Utils.Ca;

using System.Security.Claims;
using System.Security.Cryptography.X509Certificates;

/// <summary>
/// Context for a certificate revocation request. This is the context type passed to validators in the
/// </summary>
public sealed class RevokeContext : RequestContext
{
    /// <summary>
    /// Initialize a new context for a certificate revocation request. This is the context type passed to validators in
    /// the <see cref="ValidatorPhase.Approval"/> and <see cref="ValidatorPhase.Data"/> phases;
    /// the <see cref="IssuedCertificate"/> property is set by the pipeline when running the
    /// <see cref="ValidatorPhase.Post"/> phase and <c>null</c> for the pre-sign phases.
    /// </summary>
    /// <param name="profile">The profile name.</param>
    /// <param name="requestor">The requestor's identity.</param>
    /// <param name="issuedCertificate">The certificate to be revoked.</param>
    /// <param name="requestId">The request ID.</param>
    public RevokeContext(
        ReadOnlyMemory<byte> requestId,
        string? profile,
        ClaimsIdentity? requestor,
        X509Certificate2 issuedCertificate) : base(requestId, profile, requestor)
    {
        IssuedCertificate = issuedCertificate;
    }

    /// <summary>
    /// The certificate that was just signed; set by the pipeline when running the <see cref="ValidatorPhase.Post"/>
    /// phase and <c>null</c> for the pre-sign phases.
    /// </summary>
    public X509Certificate2 IssuedCertificate { get; }
}
