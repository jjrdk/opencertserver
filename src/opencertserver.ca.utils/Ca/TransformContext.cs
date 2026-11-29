using System.Security.Claims;
using System.Security.Cryptography.X509Certificates;

namespace OpenCertServer.Ca.Utils.Ca;

public class TransformContext
    : IssuingContext
{
    public CertificateRequest Request { get; init; } = null!;

    public static TransformContext Create(
        CertificateRequest request,
        string? profile,
        ClaimsIdentity? requestor) =>
        new()
        {
            Request = request,
            Profile = profile,
            Requestor = requestor
        };
}
