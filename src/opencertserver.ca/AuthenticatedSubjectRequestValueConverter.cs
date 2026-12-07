using System.Security.Claims;
using System.Security.Cryptography.X509Certificates;
using OpenCertServer.Ca.Utils;
using OpenCertServer.Ca.Utils.Ca;
using OpenCertServer.Ca.Utils.X509;

namespace OpenCertServer.Ca;

/// <summary>
/// Validates that the CSR subject CN matches the authenticated requestor's identity.
/// A client that is authenticated but has no name claim (e.g. a JWT with only role claims) is allowed through;
/// subject binding only applies when the identity carries a name claim.
/// </summary>
public sealed class AuthenticatedSubjectRequestValueConverter : ICertificateRequestValueConverter
{
    public IReadOnlyCollection<string> GetValues(
        CertificateRequest request,
        string? profile = null,
        ClaimsIdentity? requestor = null)
    {
        var values = new HashSet<string>(StringComparer.OrdinalIgnoreCase);

        var csrCn = request.SubjectName
            .EnumerateRelativeDistinguishedNames()
            .Where(rdn => rdn.GetSingleElementType().Value == Oids.CommonName)
            .Select(rdn => rdn.GetSingleElementValue())
            .FirstOrDefault();
        if (!string.IsNullOrEmpty(csrCn))
        {
            values.Add(csrCn);
        }

        foreach (var extension in request.CertificateExtensions.OfType<X509Extension>())
        {
            if (!string.Equals(extension.Oid?.Value, Oids.SubjectAltName, StringComparison.Ordinal))
            {
                continue;
            }

            var names = new GeneralNames(extension.RawData).Names;
            foreach (var name in names)
            {
                // Only the names that identify someone are bound: rfc822Name, dNSName and the user
                // principal name. A URI or an IP address says nothing about the requestor; the profile's
                // extension rules govern those.
                var sanValue = name switch
                {
                    {
                            Type: GeneralName.GeneralNameType.Rfc822Name or GeneralName.GeneralNameType.DnsName,
                            Value: AsnString asnString
                        }
                        => asnString.Value,
                    {
                            Type: GeneralName.GeneralNameType.OtherName,
                            Value: OtherName { TypeId: Oids.UserPrincipalName } otherName
                        }
                        => otherName.StringValue,
                    _ => null
                };
                if (!string.IsNullOrWhiteSpace(sanValue))
                {
                    values.Add(sanValue);
                }
            }
        }

        return values;
    }
}
