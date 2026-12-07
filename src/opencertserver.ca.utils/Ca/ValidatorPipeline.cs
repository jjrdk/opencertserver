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
        ValidatorPhase.Approval,
        ValidatorPhase.Data,
        ValidatorPhase.Issuance,
        ValidatorPhase.PreSign,
        ValidatorPhase.Post
    ];

    private readonly Dictionary<ValidatorPhase, List<ValidatorRegistration>> _byPhase;
    private readonly IReadOnlyList<ValidatorPhase> _phaseOrder;
    private readonly CompositeRequestTransformer _transformer;

    private ValidatorPipeline(
        IReadOnlyList<ValidatorPhase> phaseOrder,
        IEnumerable<ITransformCertificateRequests>? transformers = null,
        params ValidatorRegistration[] registrations)
    {
        _transformer = new CompositeRequestTransformer(transformers ?? []);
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
            validators.Sort((a, b) => a.Validator.ValidationOrder.CompareTo(b.Validator.ValidationOrder));
        }
    }

    /// <summary>Build a pipeline from registrations, using the default (fixed) phase order.</summary>
    public static ValidatorPipeline Create(
        IEnumerable<ITransformCertificateRequests>? transformers = null,
        params ValidatorRegistration[] registrations) =>
        new(DefaultPhaseOrder, transformers, registrations);

    /// <summary>Build a pipeline from registrations, using an explicit phase order (config <c>Validators__Phases</c>).</summary>
    public static ValidatorPipeline Create(
        IReadOnlyList<ValidatorPhase> phaseOrder,
        IEnumerable<ITransformCertificateRequests>? transformers = null,
        params ValidatorRegistration[] registrations) =>
        new(phaseOrder, transformers, registrations);

    /// <summary>
    /// Build registrations for the historical request validators. They run in the
    /// <see cref="ValidatorPhase.Issuance"/> phase in registration order. Their default pipeline overload maps
    /// failures to aggregate results, preserving the historical behavior where every validator runs and errors join.
    /// </summary>
    public static IEnumerable<ValidatorRegistration> FromCertificateRequestRegistrations(
        params IValidateCertificateRequests[] validators)
    {
        return from validator in validators
               let name = validator.GetType().Name
               select new ValidatorRegistration(
                   name,
                   ValidatorPhase.Issuance,
                   validator);
    }

    /// <summary>Build a default pipeline from a set of legacy <see cref="IValidateCertificateRequests"/> validators.</summary>
    public static ValidatorPipeline FromCertificateRequestValidators(
        IEnumerable<ITransformCertificateRequests>? transformers = null,
        params IValidateCertificateRequests[] validators) =>
        Create(transformers, [.. FromCertificateRequestRegistrations(validators)]);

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

            foreach (var (name, _, validator) in validators)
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

    private class CompositeRequestTransformer : ITransformCertificateRequests
    {
        public uint TransformationOrder => 1;

        private readonly IReadOnlyList<ITransformCertificateRequests> _transformers;

        public CompositeRequestTransformer(params IEnumerable<ITransformCertificateRequests> transformers)
        {
            _transformers = [.. transformers.OrderBy(x => x.TransformationOrder)];
        }

        public async Task<TransformResult> Transform(
            TransformContext context,
            CancellationToken cancellationToken)
        {
            var request = context.Request;
            foreach (var transformer in _transformers)
            {
                var result = await transformer.Transform(
                    new TransformContext(context.RequestId, request, context.Profile, context.Requestor),
                    cancellationToken).ConfigureAwait(false);
                if (result.Outcome.IsError)
                {
                    return result;
                }

                request = result.TransformedRequest ?? request;
            }

            return TransformResult.Passed(context.RequestId, request);
        }
    }
}
