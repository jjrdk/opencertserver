using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;

namespace OpenCertServer.Ca.Utils.Ca;

public sealed class SetHashAlgoTransformer : ITransformCertificateRequests
{
    private readonly IConfigureCa _config;

    public SetHashAlgoTransformer(IConfigureCa config)
    {
        _config = config;
    }

    public uint TransformationOrder => 200;

    public async Task<TransformResult> Transform(
        TransformContext context,
        CancellationToken cancellationToken)
    {
        var transformedRequest = context.Request;
        var profile = await _config.Profiles.GetProfile(context.Profile, cancellationToken);
        // The issuer selects the signature hash, not the subject's CSR algorithm.
        // Pure PQ requests have no external hash; a classical issuer still needs SHA-256.
        if (transformedRequest.HashAlgorithm == default && profile.PrivateKey is AsymmetricAlgorithm)
        {
            var issuingRequest = new CertificateRequest(
                transformedRequest.SubjectName, transformedRequest.PublicKey, HashAlgorithmName.SHA256);
            foreach (var extension in transformedRequest.CertificateExtensions)
            {
                issuingRequest.CertificateExtensions.Add(extension);
            }

            transformedRequest = issuingRequest;
        }

        return TransformResult.Passed(context.RequestId, transformedRequest);
    }
}
