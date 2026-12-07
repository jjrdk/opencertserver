namespace OpenCertServer.Ca.Utils.Ca;

/// <summary>
/// Defines the interface for transforming certificate requests.
/// </summary>
public interface ITransformCertificateRequests
{
    /// <summary>
    /// Gets the order in which this transformation should be applied relative to other transformations.
    /// Lower values indicate higher priority. Default value is uint.MaxValue, which means the transformation will be
    /// applied last. Values under 1000 are reserved for internal transformations and should not be used by external
    /// implementations.
    /// </summary>
    uint TransformationOrder { get; }

    /// <summary>Builds a request using trusted inventory mappings and checks whether preparation is possible.</summary>
    Task<TransformResult> Transform(
        TransformContext context,
        CancellationToken cancellationToken = default);
}
