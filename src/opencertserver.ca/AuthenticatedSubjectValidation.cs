using System.Security.Claims;
using Microsoft.Extensions.Logging;
using OpenCertServer.Ca.Protocol;
using OpenCertServer.Ca.Utils.Ca;

namespace OpenCertServer.Ca;

public sealed partial class AuthenticatedSubjectValidation : IValidateCertificateRequests<PreIssuingContext>
{
    private readonly ILogger _logger;
    private readonly ICertificateRequestValueConverter _requestValueConverter;

    public AuthenticatedSubjectValidation(
        ILogger<AuthenticatedSubjectValidation> logger,
        ICertificateRequestValueConverter? requestValueConverter = null)
    {
        _logger = logger;
        _requestValueConverter = requestValueConverter ?? new AuthenticatedSubjectRequestValueConverter();
    }

    public uint ValidationOrder => 800;

    public Task<ValidationResult> Validate(
        PreIssuingContext context,
        CancellationToken cancellationToken = default)
    {
        if (context.Requestor == null)
        {
            // Anonymous enrollment is controlled by the authorization policy; nothing to bind here.
            return Task.FromResult(ValidationResult.Passed);
        }

        if (context.Requestor.FindFirst(RaClaimTypes.RaId) is not null)
        {
            // RA identity is bound to the configured delegation scope by RaScopeValidator instead.
            return Task.FromResult(ValidationResult.Passed);
        }

        var identityNames = context.Requestor.Claims
            .Where(c => IdentityClaimTypes.Contains(c.Type) && !string.IsNullOrWhiteSpace(c.Value))
            .Select(c => c.Value.Trim())
            .ToHashSet(StringComparer.OrdinalIgnoreCase);
        if (identityNames.Count == 0)
        {
            // No name claim (e.g., a JWT with only role claims) — cannot enforce subject binding.
            return Task.FromResult(ValidationResult.Passed);
        }

        var csrValues = _requestValueConverter.GetValues(context.Request, context.Profile, context.Requestor);
        if (csrValues.Count == 0)
        {
            return Task.FromResult(ValidationResult.Passed);
        }

        // Every name the request asserts must be one of the identity's names: a request that carries the
        // requestor's own CN next to someone else's e-mail address or UPN is not the requestor's.
        var foreign = csrValues
            .Where(value => !identityNames.Contains(value))
            .OrderBy(v => v, StringComparer.OrdinalIgnoreCase)
            .ToArray();
        if (foreign.Length == 0)
        {
            return Task.FromResult(ValidationResult.Passed);
        }

        var csrValue = string.Join(", ", foreign);
        var identity = string.Join(", ", identityNames.OrderBy(v => v, StringComparer.OrdinalIgnoreCase));
        LogSubjectMismatch(csrValue, identity);
        return Task.FromResult(ValidationResult.Reject(
            $"CSR values '{csrValue}' do not match authenticated identity '{identity}'"));
    }

    /// <summary>
    /// The claim types that name an identity: <see cref="ClaimTypes.Name"/>, e-mail and UPN as the
    /// certificate and JWT handlers map them, and the raw JWT names for a host that does not map
    /// inbound claims.
    /// </summary>
    private static readonly HashSet<string> IdentityClaimTypes = new(StringComparer.OrdinalIgnoreCase)
    {
        ClaimTypes.Name, "name",
        ClaimTypes.Email, "email",
        ClaimTypes.Upn, "upn",
        "preferred_username"
    };

    [LoggerMessage(LogLevel.Warning, "CSR values '{CsrValues}' do not match authenticated identity '{Identity}'")]
    partial void LogSubjectMismatch(string csrValues, string identity);
}
