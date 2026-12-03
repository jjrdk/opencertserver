using System.Security.Cryptography.X509Certificates;

namespace OpenCertServer.Ca.Utils.Ca;

/// <summary>
/// Represents the result of a certificate request transformation,
/// indicating whether the transformation passed or failed, along with the transformed request and any error message.
/// </summary>
public record struct TransformResult
{
    /// <summary>
    /// Represents the result of a certificate request transformation,
    /// indicating whether the transformation passed or failed, along with the transformed request and any error message.
    /// </summary>
    /// <param name="requestId">The request ID.</param>
    /// <param name="outcome">The transformation outcome.</param>
    /// <param name="transformedRequest">The transformed certificate request.</param>
    private TransformResult(
        ReadOnlyMemory<byte> requestId,
        ValidationResult outcome,
        CertificateRequest? transformedRequest)
    {
        RequestId = requestId;
        Outcome = outcome;
        TransformedRequest = transformedRequest;
    }

    /// <summary>
    /// Indicates that the transformation passed successfully,
    /// returning a new <see cref="TransformResult"/> with the provided request and no error.
    /// </summary>
    /// <param name="requestId">The request ID.</param>
    /// <param name="transformed">The transformed certificate request.</param>
    /// <returns>A <see cref="TransformResult"/> representing a successful transformation.</returns>
    public static TransformResult Passed(
        ReadOnlyMemory<byte> requestId,
        CertificateRequest transformed) =>
        new(requestId, ValidationResult.Passed, transformed);

    /// <summary>
    /// Indicates that the transformation failed,
    /// returning a new <see cref="TransformResult"/> with the provided error and optional request.
    /// </summary>
    /// <param name="requestId">The request ID.</param>
    /// <param name="outcome">The transformation outcome.</param>
    /// <returns>A <see cref="TransformResult"/> representing a failed transformation.</returns>
    public static TransformResult Failed(
        ReadOnlyMemory<byte> requestId,
        ValidationResult outcome) =>
        new(requestId, outcome, null);

    public ReadOnlyMemory<byte> RequestId { get; }
    public ValidationResult Outcome { get; }

    /// <summary>The transformed certificate request.</summary>
    public CertificateRequest? TransformedRequest { get; }

    public readonly void Deconstruct(
        out ReadOnlyMemory<byte> requestId,
        out ValidationResult outcome,
        out CertificateRequest? request)
    {
        requestId = RequestId;
        outcome = Outcome;
        request = TransformedRequest;
    }
}
