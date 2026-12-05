using System.Security.Cryptography.X509Certificates;
using Microsoft.Extensions.Logging;
using OpenCertServer.Ca.Utils;
using OpenCertServer.Ca.Utils.Ca;

namespace OpenCertServer.Ca;

public sealed partial class CaExtensionValidation : IValidateCertificateRequests<PreIssuingContext>
{
    private readonly IStoreCaProfiles _caProfiles;
    private readonly ILogger _logger;

    public CaExtensionValidation(IStoreCaProfiles caProfiles, ILogger<CaExtensionValidation> logger)
    {
        _caProfiles = caProfiles;
        _logger = logger;
    }

    public uint ValidationOrder => 900;

    public async Task<ValidationResult> Validate(
        PreIssuingContext context,
        CancellationToken cancellationToken = default)
    {
        var caProfile = await _caProfiles.GetProfile(context.Profile, cancellationToken).ConfigureAwait(false);
        var allowedOids = caProfile.AllowedCsrExtensions;

        var basicConstraints = context.Request.CertificateExtensions.OfType<X509BasicConstraintsExtension>()
            .FirstOrDefault();
        if (basicConstraints?.CertificateAuthority == true && !allowedOids.Contains(Oids.BasicConstraints2))
        {
            LogCsrRequestsCaCertificate();
            return ValidationResult.Reject("CSR must not request CA:TRUE in basicConstraints");
        }

        return ValidationResult.Passed;
    }

    [LoggerMessage(LogLevel.Error, "CSR requests CA:TRUE in basicConstraints")]
    partial void LogCsrRequestsCaCertificate();
}
