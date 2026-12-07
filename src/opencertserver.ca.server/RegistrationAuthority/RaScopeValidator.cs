using OpenCertServer.Ca.Protocol;

namespace OpenCertServer.Ca.Server.RegistrationAuthority;

using OpenCertServer.Ca.Utils.Ca;

/// <summary>
/// Enforces the configured RA identity, profile, and DNS-scope binding.
/// </summary>
public sealed class RaScopeValidator : RaValidator, IValidateCertificateRequests<PreIssuingContext>
{
    /// <summary>Creates a validator for scoped RA requests.</summary>
    public RaScopeValidator(IStoreRas store, RaServerOptions options, IStoreCaProfiles profiles)
        : base(store, options, profiles)
    {
    }

    public uint ValidationOrder => 1000;

    /// <inheritdoc />
    public async Task<ValidationResult> Validate(
        PreIssuingContext context,
        CancellationToken cancellationToken = default)
    {
        var request = context.Request;
        var profile = context.Profile;
        var requestor = context.Requestor;

        var raId = GetSingleClaim(requestor, RaClaimTypes.RaId, out var claimError);
        if (claimError != null)
        {
            return ValidationResult.Reject(claimError);
        }

        if (raId == null)
        {
            return ValidationResult.Passed;
        }

        var caProfile = await GetProfile(profile, cancellationToken).ConfigureAwait(false);
        var (_, scope, error) =
            await GetBindingAndScope(raId, requestor!, caProfile.Name, cancellationToken).ConfigureAwait(false);
        if (error != null)
        {
            return ValidationResult.Reject(error);
        }

        if (!TryReadDnsNames(request, out var names))
        {
            return ValidationResult.Reject("An RA-scoped CSR must contain DNS subjectAltName values only.");
        }

        if (names.Any(name => !MatchesScope(name, scope!)))
        {
            return ValidationResult.Reject($"The CSR contains a DNS name outside the delegated scope '{scope}'.");
        }

        // The subject CN, when present, must also fall within the delegated scope. subjectAltName is
        // authoritative for TLS, but a mismatched CN is an audit and confusion vector and a scope gap
        // in the subject, so the RA may not carry a common name outside its delegated scope.
        var commonName = TryReadCommonName(request);
        if (commonName is { } cn && !MatchesScope(cn, scope!))
        {
            return ValidationResult.Reject(
                $"The CSR subject common name '{cn}' is outside the delegated scope '{scope}'.");
        }

        return ValidationResult.Passed;
    }
}
