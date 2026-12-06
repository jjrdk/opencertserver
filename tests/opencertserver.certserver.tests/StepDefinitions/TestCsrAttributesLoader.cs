namespace OpenCertServer.CertServer.Tests.StepDefinitions;

using OpenCertServer.Est.Server.Response;

using System.Security.Claims;
using Ca.Utils;
using Ca.Utils.X509.Templates;
using Est.Server.Handlers;

internal sealed class TestCsrAttributesHostConfiguration
{
    private Func<string?, ClaimsPrincipal?, CancellationToken, Task<CsrAttributesResponse>> _factory = DefaultFactory;

    private static Task<CsrAttributesResponse> DefaultFactory(
        string? profileName, ClaimsPrincipal? user, CancellationToken cancellationToken) =>
        Task.FromResult(
            CsrAttributesResponse.FromTemplate(
                new CertificateSigningRequestTemplate(
                    subject: new NameTemplate(new RDNSequenceTemplate(
                    [
                        new RelativeDistinguishedNameTemplate([new SingleAttributeTemplate(Oids.CommonName.InitializeOid())])
                    ])),
                    subjectPkInfo: null)));

    public void Reset() => _factory = DefaultFactory;

    public void SetFactory(Func<string?, ClaimsPrincipal?, CancellationToken, Task<CsrAttributesResponse>> factory) =>
        _factory = factory;

    public Task<CsrAttributesResponse> GetTemplate(
        string? profileName, ClaimsPrincipal? user, CancellationToken cancellationToken) =>
        _factory(profileName, user, cancellationToken);
}

internal class TestCsrAttributesLoader(TestCsrAttributesHostConfiguration configuration) : ICsrTemplateLoader
{
    public async Task<CsrAttributesResponse> GetTemplate(
        string? profileName,
        ClaimsPrincipal? user,
        CancellationToken cancellationToken)
    {
        return await configuration.GetTemplate(profileName, user, cancellationToken).ConfigureAwait(false);
    }
}