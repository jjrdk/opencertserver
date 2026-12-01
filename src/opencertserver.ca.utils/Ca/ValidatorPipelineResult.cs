namespace OpenCertServer.Ca.Utils.Ca;

/// <summary>
/// The result of running an <see cref="IValidatorPipeline"/>.
/// </summary>
/// <param name="Status">
/// <see cref="ValidationOutcome.Passed"/> when every validator passed, <see cref="ValidationOutcome.Rejected"/> when
/// a validator objected (see <see cref="Reasons"/>), or <see cref="ValidationOutcome.NeedsApproval"/> when a validator
/// requested approval and nothing rejected.
/// </param>
/// <param name="Reasons">The rejection reasons (empty when not rejected), joined by the caller.</param>
/// <param name="Annotations">Annotations recorded by validators (e.g. <see cref="ValidationResult.NeedsApprovalAnnotation"/>).</param>
public sealed record ValidatorPipelineResult(
    ReadOnlyMemory<byte> RequestId,
    ValidationOutcome Status,
    CertificateRequestSnapshot? OriginalRequest,
    IReadOnlyList<string> Reasons,
    IReadOnlyList<string> Annotations)
{
    /// <summary>A passing pipeline result.</summary>
    public static ValidatorPipelineResult Passed(ReadOnlyMemory<byte> requestId, CertificateRequestSnapshot? originalRequest) =>
        new(requestId, ValidationOutcome.Passed, originalRequest, [], []);

    /// <summary>True when the pipeline rejected the request.</summary>
    public bool IsRejected => Status == ValidationOutcome.Rejected;

    /// <summary>True when the pipeline passed (no rejection, no approval request).</summary>
    public bool IsApproved => Status == ValidationOutcome.Passed;

    /// <summary>True when the pipeline requested human approval (and nothing rejected).</summary>
    public bool RequiresApproval => Status == ValidationOutcome.NeedsApproval;

    internal static ValidatorPipelineResult From(
        ReadOnlyMemory<byte> requestId,
        CertificateRequestSnapshot? originalRequest,
        IReadOnlyList<string> reasons,
        IReadOnlyList<string> annotations)
    {
        var status = reasons.Count > 0
            ? ValidationOutcome.Rejected
            : annotations.Contains(ValidationResult.NeedsApprovalAnnotation)
                ? ValidationOutcome.NeedsApproval
                : ValidationOutcome.Passed;
        return new(requestId, status, originalRequest, reasons, annotations);
    }
}
