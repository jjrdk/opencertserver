namespace OpenCertServer.Ca.Utils.Ca;

/// <summary>
/// The default <see cref="IValidatorPipeline"/> implementation. Validators are grouped by phase and run in the
/// configured phase order (default: Approval, Data, Issuance, PreSign, Post); within a phase, by ascending
/// registration order.
/// </summary>
public sealed class ValidatorPipeline : IValidatorPipeline
{
    // The canonical, fixed phase order. Kept as a constant so it is AOT-safe (no Enum.GetValues reflection).
    public static readonly IReadOnlyList<ValidatorPhase> DefaultPhaseOrder =
    [
        ValidatorPhase.Approval, ValidatorPhase.Data, ValidatorPhase.Issuance, ValidatorPhase.PreSign,
        ValidatorPhase.Post
    ];

    private readonly Dictionary<ValidatorPhase, List<ValidatorRegistration>> _byPhase;
    private readonly IReadOnlyList<ValidatorPhase> _phaseOrder;
    private readonly ITransformCertificateRequests _transformer;

    private ValidatorPipeline(
        IReadOnlyList<ValidatorPhase> phaseOrder,
        ITransformCertificateRequests? transformer = null,
        params ValidatorRegistration[] registrations)
    {
        _transformer = transformer ?? NullTransformer.Instance;
        _phaseOrder = phaseOrder.Count > 0 ? phaseOrder : DefaultPhaseOrder;
        _byPhase = new();
        foreach (var registration in registrations)
        {
            if (!_byPhase.TryGetValue(registration.Phase, out var validators))
            {
                validators = [];
                _byPhase[registration.Phase] = validators;
            }

            validators.Add(registration);
        }

        foreach (var validators in _byPhase.Values)
        {
            validators.Sort((a, b) => a.Order.CompareTo(b.Order));
        }
    }

    /// <summary>Build a pipeline from registrations, using the default (fixed) phase order.</summary>
    public static ValidatorPipeline Create(
        ITransformCertificateRequests? transformer = null,
        params ValidatorRegistration[] registrations) =>
        new(DefaultPhaseOrder, transformer, registrations);

    /// <summary>Build a pipeline from registrations, using an explicit phase order (config <c>Validators__Phases</c>).</summary>
    public static ValidatorPipeline Create(
        IReadOnlyList<ValidatorPhase> phaseOrder,
        ITransformCertificateRequests? transformer = null,
        params ValidatorRegistration[] registrations) =>
        new(phaseOrder, transformer, registrations);

    /// <summary>
    /// Build registrations for the historical request validators. They run in the
    /// <see cref="ValidatorPhase.Issuance"/> phase in registration order. Their default pipeline overload maps
    /// failures to aggregate results, preserving the historical behavior where every validator runs and errors join.
    /// </summary>
    public static IEnumerable<ValidatorRegistration> FromCertificateRequestRegistrations(
        params IValidateCertificateRequests[] validators)
    {
        var registrations = new List<ValidatorRegistration>(validators.Length);
        for (var i = 0; i < validators.Length; i++)
        {
            var validator = validators[i];
            var name = validator.GetType().Name;
            registrations.Add(new ValidatorRegistration(
                name,
                ValidatorPhase.Issuance,
                i,
                validator));
        }

        return registrations;
    }

    /// <summary>Build a default pipeline from a set of legacy <see cref="IValidateCertificateRequests"/> validators.</summary>
    public static ValidatorPipeline FromCertificateRequestValidators(
        ITransformCertificateRequests? transformer = null,
        params IValidateCertificateRequests[] validators) =>
        Create(transformer, [.. FromCertificateRequestRegistrations(validators)]);

    /// <summary>Run a single set of phases, recording rejections and annotations.</summary>
    private async Task<ValidatorPipelineResult> RunPhases(
        RequestContext context,
        IEnumerable<ValidatorPhase> phases,
        CancellationToken cancellationToken)
    {
        cancellationToken.ThrowIfCancellationRequested();
        var reasons = new List<string>();
        foreach (var phase in phases)
        {
            if (!_byPhase.TryGetValue(phase, out var validators))
            {
                continue;
            }

            foreach (var (name, _, _, validator) in validators.OrderBy(x => x.Order))
            {
                cancellationToken.ThrowIfCancellationRequested();
                var result = await validator.Validate(context, cancellationToken).ConfigureAwait(false);
                if (result.IsError)
                {
                    reasons.Add(result.Reason ?? $"Validator {name} rejected the request.");
                    if (result.ShortCircuit)
                    {
                        // Short-circuit: stop the pipeline.
                        return ValidatorPipelineResult.From(
                            context.RequestId,
                            context switch
                            {
                                IssuingContext pre => pre.OriginalRequest,
                                _ => null
                            },
                            reasons,
                            context.Annotations);
                    }

                    continue; // aggregate mode: record and continue
                }

                if (result.RequiresApproval)
                {
                    if (!context.Annotations.Contains(ValidationResult.NeedsApprovalAnnotation))
                    {
                        context.Annotations.Add(ValidationResult.NeedsApprovalAnnotation);
                    }

                    if (result.Annotation is not null && result.Annotation != ValidationResult.NeedsApprovalAnnotation)
                    {
                        context.Annotations.Add(result.Annotation);
                    }
                }
            }
        }

        return ValidatorPipelineResult.From(context.RequestId, context switch
            {
                IssuingContext pre => pre.OriginalRequest,
                _ => null
            },
            reasons,
            context.Annotations);
    }

    public Task<TransformResult> TransformRequest(
        TransformContext context,
        CancellationToken cancellationToken = default)
    {
        return _transformer.Transform(context, cancellationToken);
    }

    /// <inheritdoc/>
    public async Task<ValidatorPipelineResult> RunPre(
        PreIssuingContext context,
        CancellationToken cancellationToken = default)
    {
        var preSignPhases = _phaseOrder.TakeWhile(phase => phase != ValidatorPhase.Post);

        return await RunPhases(context, preSignPhases, cancellationToken);
    }

    /// <inheritdoc/>
    public Task<ValidatorPipelineResult> RunPost(
        PostIssuingContext context,
        CancellationToken cancellationToken = default) =>
        RunPhases(context, [ValidatorPhase.Post], cancellationToken);

    /// <inheritdoc/>
    public Task<ValidatorPipelineResult> RunRevoke(
        RevokeContext context,
        CancellationToken cancellationToken = default) =>
        RunPhases(context, [ValidatorPhase.Revocation], cancellationToken);

    private class NullTransformer : ITransformCertificateRequests
    {
        private NullTransformer()
        {
        }

        internal static readonly NullTransformer Instance = new();

        public Task<TransformResult> Transform(
            TransformContext context,
            CancellationToken cancellationToken) =>
            Task.FromResult(
                TransformResult.Passed(
                    context.RequestId,
                    context.Request));
    }
}
