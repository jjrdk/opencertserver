namespace OpenCertServer.CertServer.Tests.StepDefinitions;

using System.IdentityModel.Tokens.Jwt;
using System.Net;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Hosting;
using Microsoft.AspNetCore.TestHost;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Hosting;
using Microsoft.IdentityModel.Tokens;
using OpenCertServer.Ca.Client;
using OpenCertServer.Ra.Server;
using Reqnroll;
using Xunit;

public partial class CertificateServerFeatures
{
    private const string RaHttpSigningKey = "0123456789abcdef0123456789abcdef";
    private const string RaHttpForeignKey = "fedcba9876543210fedcba9876543210";
    private IHost? _raHttpHost;
    private HttpClient? _raHttpHostClient;
    private HttpStatusCode? _raHttpStatus;
    private string? _raHttpResponseBody;

    [Given("a standalone RA host backed by the certificate server")]
    public async Task GivenAStandaloneRaHostBackedByTheCertificateServer()
    {
        var configuration = new ConfigurationBuilder()
            .AddInMemoryCollection(new Dictionary<string, string?>
            {
                ["Ca:RemoteUrl"] = "https://backing-ca.test/",
                ["Ca:Profile"] = "default",
                ["Ca:DelegatedScope"] = "tenant-a.example.com",
                ["Ca:BearerToken"] = "ra-token",
                ["Ra:PeerUrl"] = "https://backing-ca.test/",
                ["Ra:Scope"] = "tenant-a.example.com",
                ["Jwt:SymmetricKey"] = RaHttpSigningKey
            })
            .Build();

        var host = new HostBuilder()
            .ConfigureWebHost(webHost => webHost
                .UseTestServer()
                .ConfigureServices(services =>
                {
                    services.AddRaServer(configuration);
                    services.AddHttpClient<CaClient>()
                        .ConfigurePrimaryHttpMessageHandler(() => _server.CreateHandler());
                })
                .Configure(app =>
                {
                    app.UseRouting()
                        .UseAuthentication()
                        .UseAuthorization()
                        .UseEndpoints(endpoints => endpoints.MapRaServer());
                }))
            .Build();

        await host.StartAsync().ConfigureAwait(false);
        _raHttpHost = host;
        _raHttpHostClient = host.GetTestClient();
    }

    [When("the RA HTTP client submits the CSR to the enrollment endpoint")]
    public async Task WhenTheRaHttpClientSubmitsTheCsrToTheEnrollmentEndpoint()
    {
        Assert.NotNull(_raHttpHostClient);
        Assert.NotNull(_raCsr);
        using var response = await _raHttpHostClient!.PostAsync(
            "/ra/enroll",
            new StringContent(_raCsr!, Encoding.UTF8, "application/pkcs10")).ConfigureAwait(false);
        _raHttpStatus = response.StatusCode;
        _raHttpResponseBody = await response.Content.ReadAsStringAsync().ConfigureAwait(false);
    }

    [When("the RA HTTP client submits a foreign-key JWT to EST enrollment")]
    public Task WhenTheRaHttpClientSubmitsAForeignKeyJwtToEstEnrollment()
    {
        return SubmitEstEnrollmentWithToken(RaHttpForeignKey);
    }

    [When("the RA HTTP client submits an RA-key JWT to EST enrollment")]
    public Task WhenTheRaHttpClientSubmitsAnRaKeyJwtToEstEnrollment()
    {
        return SubmitEstEnrollmentWithToken(RaHttpSigningKey);
    }

    private async Task SubmitEstEnrollmentWithToken(string signingKey)
    {
        Assert.NotNull(_raHttpHostClient);
        Assert.NotNull(_raCsr);
        using var request = new HttpRequestMessage(
            HttpMethod.Post,
            "/.well-known/est/simpleenroll")
        {
            Content = new StringContent(_raCsr!, Encoding.UTF8, "application/pkcs10")
        };
        request.Headers.Accept.ParseAdd("application/x-pem-file");
        request.Headers.Authorization = new System.Net.Http.Headers.AuthenticationHeaderValue(
            "Bearer",
            SignRaHttpToken(signingKey));
        using var response = await _raHttpHostClient!.SendAsync(request).ConfigureAwait(false);
        _raHttpStatus = response.StatusCode;
        _raHttpResponseBody = await response.Content.ReadAsStringAsync().ConfigureAwait(false);
    }

    [Then("the RA returns a certificate issued by the backing CA")]
    public void ThenTheRaReturnsACertificateIssuedByTheBackingCa()
    {
        Assert.Equal(HttpStatusCode.OK, _raHttpStatus);
        Assert.NotNull(_raHttpResponseBody);
        var certificates = new X509Certificate2Collection();
        certificates.ImportFromPem(_raHttpResponseBody!);
        Assert.NotEmpty(certificates);
        using var certificate = certificates[0];
        Assert.Equal("CN=host.tenant-a.example.com", certificate.Subject);
    }

    [Then("the backing CA rejection is returned as HTTP 400")]
    public void ThenTheBackingCaRejectionIsReturnedAsHttp400()
    {
        Assert.Equal(HttpStatusCode.BadRequest, _raHttpStatus);
        Assert.NotNull(_raHttpResponseBody);
    }

    [Then("the RA rejects the JWT at the HTTP endpoint")]
    public void ThenTheRaRejectsTheJwtAtTheHttpEndpoint()
    {
        Assert.Equal(HttpStatusCode.Unauthorized, _raHttpStatus);
    }

    [Then("the RA accepts the JWT at the HTTP endpoint")]
    public void ThenTheRaAcceptsTheJwtAtTheHttpEndpoint()
    {
        Assert.True(
            _raHttpStatus == HttpStatusCode.OK,
            $"Expected a successful EST enrollment response, received {(int?)_raHttpStatus}: {_raHttpResponseBody}");
        Assert.NotNull(_raHttpResponseBody);
        var certificates = new X509Certificate2Collection();
        certificates.ImportFromPem(_raHttpResponseBody!);
        Assert.NotEmpty(certificates);
        Assert.Equal("CN=host.tenant-a.example.com", certificates[0].Subject);
    }

    private static string SignRaHttpToken(string signingKey)
    {
        var credentials = new SigningCredentials(
            new SymmetricSecurityKey(Encoding.UTF8.GetBytes(signingKey)),
            SecurityAlgorithms.HmacSha256);
        var token = new JwtSecurityToken(
            issuer: "ra.example.com",
            audience: "ra.example.com",
            expires: DateTimeOffset.UtcNow.AddMinutes(5).DateTime,
            signingCredentials: credentials);
        return new JwtSecurityTokenHandler().WriteToken(token);
    }

    [AfterScenario]
    public async Task StopRaHttpHost()
    {
        _raHttpHostClient?.Dispose();
        if (_raHttpHost is not null)
        {
            await _raHttpHost.StopAsync().ConfigureAwait(false);
            _raHttpHost.Dispose();
            _raHttpHost = null;
        }
    }
}
