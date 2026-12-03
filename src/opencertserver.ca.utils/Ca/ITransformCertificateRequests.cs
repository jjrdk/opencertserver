namespace OpenCertServer.Ca.Utils.Ca;

/// <summary>
/// Defines the interface for transforming certificate requests.
/// </summary>
public interface ITransformCertificateRequests
{
    /// <summary>Builds a request using trusted inventory mappings and checks whether preparation is possible.</summary>
    Task<TransformResult> Transform(
        TransformContext context,
        CancellationToken cancellationToken = default);
}
