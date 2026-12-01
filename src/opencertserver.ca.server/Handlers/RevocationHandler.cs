using OpenCertServer.Ca.Protocol;

namespace OpenCertServer.Ca.Server.Handlers;

using System.Diagnostics;
using System.Linq;
using System.Net;
using System.Security.Claims;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using Microsoft.AspNetCore.Http;
using Utils;
using OpenCertServer.Ca.Utils.Ca;

public static class RevocationHandler
{
    public static async Task Handle(
        HttpContext context,
        IStoreCertificates certificateStore,
        ICertificateAuthority ca,
        IValidatorPipeline validatorPipeline)
    {
        CaInstruments.RevocationRequests.Add(1);
        var sw = Stopwatch.GetTimestamp();
        using var activity = CaInstruments.ActivitySource.StartActivity(ActivityNames.Revoke);
        try
        {
            var clientCert = await context.Connection.GetClientCertificateAsync().ConfigureAwait(false);
            if (clientCert == null)
            {
                context.Response.StatusCode = (int)HttpStatusCode.Unauthorized;
                await context.Response.CompleteAsync().ConfigureAwait(false);
                CaInstruments.RevocationFailures.Add(1);
                activity?.SetStatus(ActivityStatusCode.Error, "No client certificate");
                CaInstruments.RevocationDuration.Record(Stopwatch.GetElapsedTime(sw).TotalSeconds);
                return;
            }

            var signature = context.Request.Query[RaProtocol.QuerySignature].ToString().Base64DecodeBytes();
            var serialNumberHex = context.Request.Query[RaProtocol.QuerySn].ToString();
            var profileName = context.Request.Query.TryGetValue(RaProtocol.QueryProfile, out var profileNameValue)
                ? profileNameValue.ToString()
                : null;
            var asymmetricAlgorithm =
                clientCert.GetRSAPublicKey() ?? (AsymmetricAlgorithm?)clientCert.GetECDsaPublicKey();
            var reasonString = context.Request.Query[RaProtocol.QueryReason].ToString();
            if (asymmetricAlgorithm == null
             || !asymmetricAlgorithm.VerifySignature(
                    Encoding.UTF8.GetBytes(RaProtocol.BuildRevocationMessage(serialNumberHex, reasonString)),
                    signature,
                    HashAlgorithmName.SHA256))
            {
                context.Response.StatusCode = (int)HttpStatusCode.Unauthorized;
                await context.Response.CompleteAsync().ConfigureAwait(false);
                CaInstruments.RevocationFailures.Add(1);
                activity?.SetStatus(ActivityStatusCode.Error, "Signature verification failed");
                CaInstruments.RevocationDuration.Record(Stopwatch.GetElapsedTime(sw).TotalSeconds);
                return;
            }

            if (string.IsNullOrEmpty(serialNumberHex)
             || !Enum.TryParse(reasonString, true, out X509RevocationReason reason))
            {
                context.Response.StatusCode = (int)HttpStatusCode.BadRequest;
                await context.Response.CompleteAsync().ConfigureAwait(false);
                CaInstruments.RevocationFailures.Add(1);
                activity?.SetStatus(ActivityStatusCode.Error, "Invalid parameters");
                CaInstruments.RevocationDuration.Record(Stopwatch.GetElapsedTime(sw).TotalSeconds);
                return;
            }

            byte[] serialBytes;
            try
            {
                serialBytes = Convert.FromHexString(serialNumberHex);
            }
            catch (FormatException)
            {
                context.Response.StatusCode = (int)HttpStatusCode.BadRequest;
                await context.Response.CompleteAsync().ConfigureAwait(false);
                CaInstruments.RevocationFailures.Add(1);
                activity?.SetStatus(ActivityStatusCode.Error, "Invalid serial number");
                CaInstruments.RevocationDuration.Record(Stopwatch.GetElapsedTime(sw).TotalSeconds);
                return;
            }

            // Self-service: verify the presented client certificate is the CA-issued certificate with serial sn.
            // Serial-number equality alone is insufficient — an attacker could craft a certificate with the
            // same serial number. We confirm identity by comparing thumbprints against the CA's store.
            var isSelfService = false;
            if (string.Equals(clientCert.GetSerialNumberString(), serialNumberHex, StringComparison.OrdinalIgnoreCase))
            {
                var store = certificateStore;
                var storedCert = await store
                    .GetCertificatesById(profileName, context.RequestAborted, [serialBytes.AsMemory()])
                    .FirstOrDefaultAsync(context.RequestAborted)
                    .ConfigureAwait(false);

                isSelfService = storedCert != null && string.Equals(
                    storedCert.Thumbprint,
                    clientCert.Thumbprint,
                    StringComparison.OrdinalIgnoreCase);
            }

            if (!isSelfService)
            {
                var isAdmin = context.User.Claims.Any(c =>
                    c is { Value: RevocationAuthorizationConstants.CaAdminRole, Type: ClaimTypes.Role or "role" });

                var isRaAuthorized = false;
                var identity = context.User.Identity as ClaimsIdentity;
                if (!isAdmin && identity?.FindFirst(RaClaimTypes.RaId) != null &&
                    context.Request.Headers.TryGetValue(RaClaimTypes.DelegatedSubjectHeader, out var scopes) &&
                    scopes.Count == 1 && !string.IsNullOrWhiteSpace(scopes[0]))
                {
                    var targetCertificate = await certificateStore
                        .GetCertificatesById(profileName, context.RequestAborted, serialBytes.AsMemory())
                        .FirstOrDefaultAsync(context.RequestAborted)
                        .ConfigureAwait(false);
                    if (targetCertificate != null)
                    {
                        var requestor = new ClaimsIdentity(
                            identity.Claims.Append(new Claim(RaClaimTypes.DelegatedSubject, scopes[0]!)),
                            identity.AuthenticationType,
                            identity.NameClaimType,
                            identity.RoleClaimType);
                        var validationResult = await validatorPipeline.RunRevoke(
                            new RevokeContext(targetCertificate.SerialNumberBytes, profileName, requestor,
                                targetCertificate),
                            context.RequestAborted).ConfigureAwait(false);
                        if (validationResult.IsApproved)
                        {
                            isRaAuthorized = true;
                        }
                        else
                        {
                            CaInstruments.RevocationFailures.Add(1);
                            activity?.SetStatus(ActivityStatusCode.Error, string.Join("; ", validationResult.Reasons));
                            CaInstruments.RevocationDuration.Record(Stopwatch.GetElapsedTime(sw).TotalSeconds);
                        }
                    }
                }

                if (!isAdmin && !isRaAuthorized)
                {
                    context.Response.StatusCode = (int)HttpStatusCode.Forbidden;
                    await context.Response.CompleteAsync().ConfigureAwait(false);
                    CaInstruments.RevocationFailures.Add(1);
                    activity?.SetStatus(ActivityStatusCode.Error, "Not authorized to revoke this certificate");
                    CaInstruments.RevocationDuration.Record(Stopwatch.GetElapsedTime(sw).TotalSeconds);
                    return;
                }
            }

            var result = await ca.RevokeCertificate(serialNumberHex, profileName, reason).ConfigureAwait(false);
            context.Response.StatusCode = result ? (int)HttpStatusCode.OK : (int)HttpStatusCode.NotFound;
            await context.Response.CompleteAsync().ConfigureAwait(false);

            if (result)
            {
                CaInstruments.RevocationSuccesses.Add(1);
                activity?.SetStatus(ActivityStatusCode.Ok);
            }
            else
            {
                CaInstruments.RevocationFailures.Add(1);
                activity?.SetStatus(ActivityStatusCode.Error, "Certificate not found");
            }
        }
        catch (Exception ex)
        {
            CaInstruments.RevocationFailures.Add(1);
            activity?.SetStatus(ActivityStatusCode.Error, ex.Message);
            throw;
        }
        finally
        {
            CaInstruments.RevocationDuration.Record(Stopwatch.GetElapsedTime(sw).TotalSeconds);
        }
    }
}
