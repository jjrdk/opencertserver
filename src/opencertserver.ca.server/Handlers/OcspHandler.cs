namespace OpenCertServer.Ca.Server.Handlers;

using System.Diagnostics;
using System.Formats.Asn1;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using Microsoft.AspNetCore.Http;
using Microsoft.Extensions.DependencyInjection;
using Utils;
using OpenCertServer.Ca.Utils.Ca;
using Utils.Ocsp;
using Utils.X509;

#pragma warning disable SYSLIB5006 // Native .NET SLH-DSA APIs are experimental.

public static class OcspHandler
{
    public static async Task Handle(HttpContext context)
    {
        CaInstruments.OcspRequests.Add(1);
        var sw = Stopwatch.GetTimestamp();
        using var activity = CaInstruments.ActivitySource.StartActivity(ActivityNames.OcspRequest);
        var cancellationToken = context.RequestAborted;
        byte[] requestBytes;

        if (HttpMethods.IsPost(context.Request.Method))
        {
            var config = context.RequestServices.GetRequiredService<CaConfiguration>();
            if (config.StrictOcspHttpBinding && !string.Equals(context.Request.ContentType, "application/ocsp-request",
                StringComparison.OrdinalIgnoreCase))
            {
                context.Response.StatusCode = StatusCodes.Status400BadRequest;
                CaInstruments.OcspFailures.Add(1);
                activity?.SetStatus(ActivityStatusCode.Error, "Invalid content type");
                CaInstruments.OcspDuration.Record(Stopwatch.GetElapsedTime(sw).TotalSeconds);
                return;
            }

            var buffer = new MemoryStream();
            await context.Request.Body.CopyToAsync(buffer, cancellationToken).ConfigureAwait(false);
            requestBytes = buffer.ToArray();
        }
        else
        {
            context.Response.StatusCode = StatusCodes.Status405MethodNotAllowed;
            CaInstruments.OcspFailures.Add(1);
            activity?.SetStatus(ActivityStatusCode.Error, "Method not allowed");
            CaInstruments.OcspDuration.Record(Stopwatch.GetElapsedTime(sw).TotalSeconds);
            return;
        }

        var responseBytes = await ProcessRequestAsync(context, requestBytes, cancellationToken).ConfigureAwait(false);
        var response = context.Response;
        response.ContentType = "application/ocsp-response";
        await response.Body.WriteAsync(responseBytes, cancellationToken).ConfigureAwait(false);
        await response.CompleteAsync().ConfigureAwait(false);
        CaInstruments.OcspSuccesses.Add(1);
        activity?.SetStatus(ActivityStatusCode.Ok);
        CaInstruments.OcspDuration.Record(Stopwatch.GetElapsedTime(sw).TotalSeconds);
    }

    public static async Task HandleGet(HttpContext context, string requestEncoded)
    {
        CaInstruments.OcspRequests.Add(1);
        var sw = Stopwatch.GetTimestamp();
        using var activity = CaInstruments.ActivitySource.StartActivity(ActivityNames.OcspRequest);
        var cancellationToken = context.RequestAborted;
        var encodedRequest = requestEncoded;
        if (string.IsNullOrWhiteSpace(encodedRequest))
        {
            context.Response.StatusCode = StatusCodes.Status400BadRequest;
            CaInstruments.OcspFailures.Add(1);
            activity?.SetStatus(ActivityStatusCode.Error, "Missing encoded request");
            CaInstruments.OcspDuration.Record(Stopwatch.GetElapsedTime(sw).TotalSeconds);
            return;
        }

        byte[] requestBytes;
        try
        {
            encodedRequest = Uri.UnescapeDataString(encodedRequest);
            try
            {
                requestBytes = Convert.FromBase64String(encodedRequest);
            }
            catch (FormatException)
            {
                requestBytes = System.Buffers.Text.Base64Url.DecodeFromChars(encodedRequest.AsSpan());
            }
        }
        catch (FormatException)
        {
            var errorResponse = new OcspResponse(OcspResponseStatus.MalformedRequest);
            var w = new AsnWriter(AsnEncodingRules.DER);
            errorResponse.Encode(w);
            context.Response.ContentType = "application/ocsp-response";
            await context.Response.Body.WriteAsync(w.Encode(), cancellationToken).ConfigureAwait(false);
            await context.Response.CompleteAsync().ConfigureAwait(false);
            CaInstruments.OcspFailures.Add(1);
            activity?.SetStatus(ActivityStatusCode.Error, "Malformed request");
            CaInstruments.OcspDuration.Record(Stopwatch.GetElapsedTime(sw).TotalSeconds);
            return;
        }

        var responseBytes = await ProcessRequestAsync(context, requestBytes, cancellationToken).ConfigureAwait(false);
        var response = context.Response;
        response.ContentType = "application/ocsp-response";
        await response.Body.WriteAsync(responseBytes, cancellationToken).ConfigureAwait(false);
        await response.CompleteAsync().ConfigureAwait(false);
        CaInstruments.OcspSuccesses.Add(1);
        activity?.SetStatus(ActivityStatusCode.Ok);
        CaInstruments.OcspDuration.Record(Stopwatch.GetElapsedTime(sw).TotalSeconds);
    }

    private static async Task<byte[]> ProcessRequestAsync(
        HttpContext context,
        byte[] requestBytes,
        CancellationToken cancellationToken)
    {
        var validators = context.RequestServices.GetServices<IValidateOcspRequest>();
        var storeCertificates = context.RequestServices.GetRequiredService<IStoreCertificates>();
        var caProfiles = context.RequestServices.GetService<IStoreCaProfiles>();

        OcspResponse ocspResponse;
        OcspRequest request;
        try
        {
            request = new OcspRequest(new AsnReader(requestBytes, AsnEncodingRules.DER));
        }
        catch (Exception)
        {
            return EncodeResponse(new OcspResponse(OcspResponseStatus.MalformedRequest));
        }

        try
        {
            // Run registered validators; first non-null error status wins
            var validationResults = await Task.WhenAll(validators.Select(v => v.Validate(request)))
                .ConfigureAwait(false);
            var errorStatus = validationResults.FirstOrDefault(r => r.HasValue);
            if (errorStatus.HasValue)
            {
                return EncodeResponse(new OcspResponse(errorStatus.Value));
            }

            CaProfile? profile = null;
            if (caProfiles != null)
            {
                profile = await caProfiles.GetProfile(null, cancellationToken).ConfigureAwait(false);
            }

            // Extract nonce from request extensions for echo
            X509Extension? requestNonce = null;
            if (request.TbsRequest.RequestExtensions != null)
            {
                foreach (var ext in request.TbsRequest.RequestExtensions.Where(ext => ext.Oid?.Value == Oids.OcspNonce))
                {
                    requestNonce = ext;
                    break;
                }
            }

            // Whole seconds: producedAt, thisUpdate and nextUpdate carry no fractional seconds, as
            // most responders do (and as RFC 5280 requires for certificates). A client that decodes
            // and re-encodes the response data cannot then change its bytes - .NET reads some
            // fractional GeneralizedTime values one tick low (dotnet/runtime#134839,
            // ASN1-GENTIME-1).
            var now = DateTimeOffset.FromUnixTimeSeconds(DateTimeOffset.UtcNow.ToUnixTimeSeconds());
            var nextUpdate = now.Add(profile?.OcspFreshnessWindow ?? TimeSpan.FromHours(1));

            var searchResults = await Task.WhenAll(
                    request.TbsRequest.RequestList.Select(r =>
                        GetCertificateStatusWithCaValidation(r.CertIdentifier, storeCertificates, profile,
                            cancellationToken)))
                .ConfigureAwait(false);

            // Build response extensions (include nonce echo if present)
            X509ExtensionCollection? responseExtensions = null;
            if (requestNonce != null)
            {
                responseExtensions = [requestNonce];
            }

            var singleResponses = searchResults
                .Select(r => new SingleResponse(r.Item1, (r.Item2, r.Item3), now, nextUpdate))
                .ToArray();

            if (profile != null)
            {
                var signingCert = profile.OcspSigningCertificate ?? profile.CertificateChain[0];
                var signingKey = profile.OcspSigningKey ?? profile.PrivateKey;

                var keyHash = SHA1.HashData(signingCert.GetPublicKey());
                IResponderId responderId = new ResponderIdByKey(keyHash);

                var responseData = new ResponseData(
                    TypeVersion.V1,
                    responderId,
                    now,
                    singleResponses,
                    responseExtensions);

                var (signature, signatureAlgorithm) = SignResponseData(responseData, signingKey);

                ocspResponse = new OcspResponse(
                    OcspResponseStatus.Successful,
                    new OcspBasicResponse(responseData, signatureAlgorithm, signature, [signingCert]));
            }
            else
            {
                // Fallback: unsigned response using injected responder ID
                var responderId = context.RequestServices.GetRequiredService<IResponderId>();
                var responseData = new ResponseData(
                    TypeVersion.V1,
                    responderId,
                    now,
                    singleResponses,
                    responseExtensions);

                var signatureAlgorithm = new AlgorithmIdentifier(
                    Oids.EcPublicKey.InitializeOid(Oids.EcPublicKeyFriendlyName),
                    Oids.secp521r1.InitializeOid(Oids.secp521r1FriendlyName));

                ocspResponse = new OcspResponse(
                    OcspResponseStatus.Successful,
                    new OcspBasicResponse(responseData, signatureAlgorithm, []));
                return EncodeResponse(ocspResponse);
            }
        }
        catch (Exception)
        {
            ocspResponse = new OcspResponse(OcspResponseStatus.InternalError);
        }

        return EncodeResponse(ocspResponse);
    }

    private static async Task<(CertId, CertificateStatus, RevokedInfo?)> GetCertificateStatusWithCaValidation(
        CertId certId,
        IStoreCertificates store,
        CaProfile? profile,
        CancellationToken cancellationToken)
    {
        // If we have a CA profile, validate the CertID issuer hashes against the CA cert
        if (profile != null)
        {
            var caCert = profile.CertificateChain[0];
            using var hasher = certId.Algorithm.AlgorithmOid.Value!.GetHashAlgorithmForCertId();
            if (hasher != null)
            {
                var expectedNameHash = hasher.ComputeHash(caCert.SubjectName.RawData);
                var expectedKeyHash = hasher.ComputeHash(caCert.GetPublicKey());

                if (!expectedNameHash.AsSpan().SequenceEqual(certId.IssuerNameHash) ||
                    !expectedKeyHash.AsSpan().SequenceEqual(certId.IssuerKeyHash))
                {
                    return (certId, CertificateStatus.Unknown, null);
                }
            }
        }

        return await store.GetCertificateStatus(certId, cancellationToken).ConfigureAwait(false);
    }

    private static (byte[] Signature, AlgorithmIdentifier Algorithm) SignResponseData(
        ResponseData responseData,
        IDisposable signingKey)
    {
        var dataWriter = new AsnWriter(AsnEncodingRules.DER);
        responseData.Encode(dataWriter);
        var dataToSign = dataWriter.Encode();

        return signingKey switch
        {
            RSA rsa => (
                rsa.SignData(dataToSign, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1),
                new AlgorithmIdentifier(Oids.RsaPkcs1Sha256.InitializeOid(Oids.RsaPkcs1Sha256FriendlyName))),
            ECDsa ecdsa => (
                ecdsa.SignData(dataToSign, HashAlgorithmName.SHA256),
                new AlgorithmIdentifier(Oids.ECDsaWithSha256.InitializeOid(Oids.ECDsaWithSha256FriendlyName))),
            MLDsa mlDsa => (
                mlDsa.SignData(dataToSign),
                new AlgorithmIdentifier(Oids.GetPostQuantumSignatureOid(mlDsa.Algorithm.Name))),
            SlhDsa slhDsa => (
                slhDsa.SignData(dataToSign),
                new AlgorithmIdentifier(Oids.GetPostQuantumSignatureOid(slhDsa.Algorithm.Name))),
            _ => throw new InvalidOperationException("Unsupported signing key type")
        };
    }

    private static byte[] EncodeResponse(OcspResponse response)
    {
        var writer = new AsnWriter(AsnEncodingRules.DER);
        response.Encode(writer);
        return writer.Encode();
    }
}
