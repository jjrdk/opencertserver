using System.Security.Cryptography.X509Certificates;
using Microsoft.Extensions.Logging;
using OpenCertServer.Ca.Utils;
using OpenCertServer.Ca.Utils.Ca;

namespace OpenCertServer.Ca;

public sealed partial class KeyCrlSignatureValidation : IValidateCertificateRequests<PreIssuingContext>
{
    private readonly IStoreCaProfiles _caProfiles;
    private readonly ILogger _logger;

    public KeyCrlSignatureValidation(IStoreCaProfiles caProfiles, ILogger<KeyCrlSignatureValidation> logger)
    {
        _caProfiles = caProfiles;
        _logger = logger;
    }

    public uint ValidationOrder => 600;

    public async Task<ValidationResult> Validate(
        PreIssuingContext context,
        CancellationToken cancellationToken = default)
    {
        var keyUsage = context.Request.CertificateExtensions.OfType<X509KeyUsageExtension>().FirstOrDefault();
        if (keyUsage == null)
        {
            return ValidationResult.Passed;
        }

        // keyCertSign and cRLSign are only permitted when the profile explicitly opts into CA issuance
        // by listing 2.5.29.19 (basicConstraints) in AllowedCsrExtensions.
        var caProfile = await _caProfiles.GetProfile(context.Profile, cancellationToken).ConfigureAwait(false);
        if (caProfile.AllowedCsrExtensions.Contains(Oids.BasicConstraints2))
        {
            // RFC 5280 §4.2.1.3: keyCertSign MUST only appear when the cA bit is also asserted.
            // cRLSign without keyCertSign is legitimate (indirect CRL issuers).
            if (!keyUsage.KeyUsages.HasFlag(X509KeyUsageFlags.KeyCertSign))
            {
                return ValidationResult.Passed;
            }

            var basicConstraints = context.Request.CertificateExtensions
                .OfType<X509BasicConstraintsExtension>().FirstOrDefault();
            if (basicConstraints?.CertificateAuthority == true)
            {
                return ValidationResult.Passed;
            }

            LogCsrRequestsKeyCertSignWithoutCaTrue();
            return ValidationResult.Reject(
                "CSR requests keyCertSign but does not assert CA:TRUE in basicConstraints (RFC 5280 §4.2.1.3)");
        }

        // This is a non-CA profile; keyCertSign and cRLSign are never allowed.
        if (keyUsage.KeyUsages.HasFlag(X509KeyUsageFlags.CrlSign))
        {
            LogCsrRequestsCrlSignInKeyUsage();
            return ValidationResult.Reject("CSR must not request CRL Sign in keyUsage");
        }

        if (keyUsage.KeyUsages.HasFlag(X509KeyUsageFlags.KeyCertSign))
        {
            LogCsrRequestsKeyCertSignInKeyUsage();
            return ValidationResult.Reject("CSR must not request Key Cert Sign in keyUsage");
        }

        return ValidationResult.Passed;
    }

    [LoggerMessage(LogLevel.Error, "CSR requests Key Cert Sign in keyUsage")]
    partial void LogCsrRequestsKeyCertSignInKeyUsage();

    [LoggerMessage(LogLevel.Error, "CSR requests CRL Sign in keyUsage")]
    partial void LogCsrRequestsCrlSignInKeyUsage();

    [LoggerMessage(LogLevel.Error, "CSR requests keyCertSign without CA:TRUE in basicConstraints")]
    partial void LogCsrRequestsKeyCertSignWithoutCaTrue();
}
