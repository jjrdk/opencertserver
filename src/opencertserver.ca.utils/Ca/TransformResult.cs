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
    /// <param name="request">The transformed certificate request.</param>
    /// <param name="error">The transformation error.</param>
    public TransformResult(ReadOnlyMemory<byte> requestId, CertificateRequest? request, string? error)
    {
        RequestId = requestId;
        Request = request;
        Error = error;
    }

    /// <summary>
    /// Indicates that the transformation passed successfully,
    /// returning a new <see cref="TransformResult"/> with the provided request and no error.
    /// </summary>
    /// <param name="requestId">The request ID.</param>
    /// <param name="request">The transformed certificate request.</param>
    /// <returns>A <see cref="TransformResult"/> representing a successful transformation.</returns>
    public static TransformResult Passed(ReadOnlyMemory<byte> requestId, CertificateRequest request) =>
        new(requestId, request, null);

    /// <summary>
    /// Indicates that the transformation failed,
    /// returning a new <see cref="TransformResult"/> with the provided error and optional request.
    /// </summary>
    /// <param name="requestId">The request ID.</param>
    /// <param name="error">The transformation error.</param>
    /// <returns>A <see cref="TransformResult"/> representing a failed transformation.</returns>
    public static TransformResult Failed(ReadOnlyMemory<byte> requestId, string error) =>
        new(requestId, null, error);

    /// <summary>
    /// Indicates whether the transformation passed successfully.
    /// </summary>
    public bool IsPassed => Error is null;

    public ReadOnlyMemory<byte> RequestId { get; set; }

    /// <summary>The transformed certificate request.</summary>
    public CertificateRequest? Request { get; set; }

    /// <summary>The transformation error.</summary>
    public string? Error { get; set; }

    public readonly void Deconstruct(
        out ReadOnlyMemory<byte> requestId,
        out CertificateRequest? request,
        out string? error)
    {
        requestId = this.RequestId;
        request = this.Request;
        error = this.Error;
    }
}
