using Microsoft.Extensions.Logging;
using OpenCertServer.Ca.Utils;
using OpenCertServer.Ca.Utils.Ca;

namespace OpenCertServer.Ca;

public sealed partial class DistinguishedNameValidation : IValidateCertificateRequests<PreIssuingContext>
{
    private readonly ILogger _logger;

    public DistinguishedNameValidation(ILogger<DistinguishedNameValidation> logger)
    {
        _logger = logger;
    }

    public uint ValidationOrder => 700;

    public Task<ValidationResult> Validate(
        PreIssuingContext context,
        CancellationToken cancellationToken = default)
    {
        if (context.Request.SubjectName.Format(true)
            .Split(Environment.NewLine, StringSplitOptions.RemoveEmptyEntries)
            .Any(x => x.StartsWith("CN=")))
        {
            return Task.FromResult(ValidationResult.Passed);
        }

        // RFC 5280 §4.1.2.6: the subject MAY be empty when the identity is carried in subjectAltName
        // (ACME clients such as certbot send SAN-only CSRs).
        if (!context.Request.SubjectName.EnumerateRelativeDistinguishedNames().Any()
         && context.Request.CertificateExtensions.Any(ext => ext.Oid?.Value == Oids.SubjectAltName))
        {
            return Task.FromResult(ValidationResult.Passed);
        }

        LogDistinguishedNameNameDoesNotContainACommonNameCnAttribute(context.Request.SubjectName.Format(false));
        return Task.FromResult(ValidationResult.Reject("Subject name must contain a Common Name (CN) attribute"));
    }

    [LoggerMessage(LogLevel.Error, "{DistinguishedName} name does not contain a Common Name (CN) attribute")]
    partial void LogDistinguishedNameNameDoesNotContainACommonNameCnAttribute(string distinguishedName);
}
