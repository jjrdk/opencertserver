namespace OpenCertServer.Ca.Utils.Ca;

using System.Security.Cryptography.X509Certificates;

/// <summary>
/// Represents the result of a certificate request transformation,
/// indicating whether the transformation passed or failed, along with the transformed request and any error message.
/// </summary>
/// <param name="Request">The transformed certificate request.</param>
/// <param name="Error">The transformation error.</param>
public record struct TransformResult(CertificateRequest? Request, string? Error)
{
    /// <summary>
    /// Indicates that the transformation passed successfully,
    /// returning a new <see cref="TransformResult"/> with the provided request and no error.
    /// </summary>
    /// <param name="request">The transformed certificate request.</param>
    /// <returns>A <see cref="TransformResult"/> representing a successful transformation.</returns>
    public static TransformResult Passed(CertificateRequest request) => new(request, null);

    /// <summary>
    /// Indicates that the transformation failed,
    /// returning a new <see cref="TransformResult"/> with the provided error and optional request.
    /// </summary>
    /// <param name="error">The transformation error.</param>
    /// <param name="request">The transformed certificate request (optional).</param>
    /// <returns>A <see cref="TransformResult"/> representing a failed transformation.</returns>
    public static TransformResult Failed(string error, CertificateRequest? request = null) =>
        new(request, error);

    /// <summary>
    /// Indicates whether the transformation passed successfully.
    /// </summary>
    public bool IsPassed => Error is null;
}
