namespace OpenCertServer.Ca.Utils.Ca;

/// <summary>
/// The ordered, phased validator pipeline. Pre-sign phases (<see cref="ValidatorPhase.Approval"/> through
/// <see cref="ValidatorPhase.PreSign"/>) run before a request is signed; <see cref="ValidatorPhase.Post"/> runs after
/// signing (the issued certificate is supplied to the validators).
///
/// <para>
/// A <see cref="ValidationResult.ShortCircuit"/> rejection stops the pipeline immediately; a non-short-circuiting
/// rejection (aggregate mode, e.g. the historical request validators) is recorded and the pipeline continues, so all
/// validators run and their errors are joined — preserving the pre-pipeline behaviour.
/// </para>
///
/// Hook points: <c>BeforeIssue</c> = <see cref="RunPre"/> (the pre-sign phases), the <see cref="ValidatorPhase.PreSign"/>
/// phase is the last pre-sign gate, and <c>PostIssue</c> = <see cref="RunPost"/> (the <see cref="ValidatorPhase.Post"/>
/// phase).
/// </summary>
public interface IValidatorPipeline
{
    /// <summary>Transform the request before validation. Called before the pre-sign phases.</summary>
    Task<TransformResult> TransformRequest(TransformContext context, CancellationToken cancellationToken = default);

    /// <summary>Run the pre-sign phases (Approval, Data, Issuance, PreSign) — the <c>BeforeIssue</c> / <c>PreSign</c> gate.</summary>
    Task<ValidatorPipelineResult> RunPre(PreIssuingContext context, CancellationToken cancellationToken = default);

    /// <summary>Run the post-issue phase (Post) — the <c>PostIssue</c> hook. Call after the certificate is signed and
    /// with <see cref="PostIssuingContext.IssuedCertificate"/> set.</summary>
    Task<ValidatorPipelineResult> RunPost(PostIssuingContext context, CancellationToken cancellationToken = default);

    Task<ValidatorPipelineResult> RunRevoke(RevokeContext context, CancellationToken cancellationToken = default);
}
