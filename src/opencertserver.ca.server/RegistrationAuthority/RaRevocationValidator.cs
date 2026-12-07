using System.Security.Cryptography.X509Certificates;
using OpenCertServer.Ca.Protocol;
using OpenCertServer.Ca.Utils.Ca;

namespace OpenCertServer.Ca.Server.RegistrationAuthority;

public sealed class RaRevocationValidator : RaValidator, IValidateCertificateRequests<RevokeContext>
{
    public RaRevocationValidator(IStoreRas store, RaServerOptions options, IStoreCaProfiles profiles)
        : base(store, options, profiles)
    {
    }
    
    public uint ValidationOrder => 1000;

    public async Task<ValidationResult> Validate(RevokeContext context, CancellationToken cancellationToken = default)
    {
        var requestor = context.Requestor;
        var certificate = context.IssuedCertificate;
        var raId = GetSingleClaim(requestor, RaClaimTypes.RaId, out var claimError);
        if (claimError != null || raId == null)
        {
            return ValidationResult.Reject(claimError!);
        }

        var (_, scope, error) =
            await GetBindingAndScope(raId, requestor!, profile: null, cancellationToken).ConfigureAwait(false);
        if (error != null)
        {
            return ValidationResult.Reject(error);
        }

        var extension = certificate.Extensions.OfType<X509SubjectAlternativeNameExtension>().SingleOrDefault();
        var canRevoke = extension != null
         && TryReadDnsNames(extension.RawData, out var names)
         && names.All(name => MatchesScope(name, scope!));

        return canRevoke
            ? ValidationResult.Passed
            : ValidationResult.Reject($"The certificate contains a DNS name outside the delegated scope '{scope}'.");
    }
}