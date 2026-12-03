namespace OpenCertServer.Ca.Utils.Ca;

public interface IValidateCertificateRequests
{
    /// <summary>
    /// Validates a request in the phased pipeline. Existing request validators are adapted by default: a
    /// <c>null</c> error passes, while a non-null error is recorded and the pipeline continues.
    /// </summary>
    /// <param name="context">The complete validation context.</param>
    /// <param name="cancellationToken">The cancellation token for asynchronous operations.</param>
    /// <returns>The outcome for this validator.</returns>
    Task<ValidationResult> Validate(RequestContext context, CancellationToken cancellationToken = default);
}

/// <summary>
/// Defines the interface for validating certificate requests.
/// </summary>
public interface IValidateCertificateRequests<TIssuingContext> : IValidateCertificateRequests
    where TIssuingContext : RequestContext
{
    async Task<ValidationResult> IValidateCertificateRequests.Validate(RequestContext context, CancellationToken cancellationToken)
    {
        if (context is not TIssuingContext typedContext)
        {
            throw new ArgumentException($"{GetType().Name} expected context of type {typeof(TIssuingContext).Name}, but got {context.GetType().Name}.", nameof(context));
        }

        return await Validate(typedContext, cancellationToken);
    }

    /// <summary>
    /// Validates a request in the phased pipeline. Existing request validators are adapted by default: a
    /// <c>null</c> error passes, while a non-null error is recorded and the pipeline continues.
    /// </summary>
    /// <param name="context">The complete validation context.</param>
    /// <param name="cancellationToken">The cancellation token for asynchronous operations.</param>
    /// <returns>The outcome for this validator.</returns>
    Task<ValidationResult> Validate(TIssuingContext context, CancellationToken cancellationToken = default);
}
