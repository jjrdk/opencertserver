using Microsoft.AspNetCore.Authentication.JwtBearer;
using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Routing;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.DependencyInjection;
using OpenCertServer.Ca.Client;
using OpenCertServer.Ca.Utils.Ca;
using OpenCertServer.Ca.Utils.X509Extensions;
using OpenCertServer.Est.Server;
using OpenCertServer.Est.Server.Handlers;

namespace OpenCertServer.Ra.Server;

public static class RaServerExtensions
{
    public static IServiceCollection AddRaServer(
        this IServiceCollection services,
        IConfiguration configuration)
    {
        services.AddRouting();
        services
            .AddCaClient(CaClientOptions.FromConfiguration(configuration))
            .AddRaPeerClient(RaPeerOptions.FromConfiguration(configuration))
            .AddEstServer<CsrTemplateLoader>();
        services.ConfigureRaJwt(configuration);
        services.AddAuthorization();
        return services;
    }

    public static IEndpointRouteBuilder MapRaServer(this IEndpointRouteBuilder endpoints)
    {
        var enrollmentPolicy = new AuthorizationPolicyBuilder(JwtBearerDefaults.AuthenticationScheme)
            .RequireAuthenticatedUser()
            .Build();
        endpoints.MapEstServer(
            enrollPolicy: enrollmentPolicy,
            reEnrollPolicy: enrollmentPolicy,
            serverKeyGenPolicy: enrollmentPolicy);

        endpoints.MapPost("/ra/enroll", async (
            HttpContext context,
            ICertificateAuthority ca,
            CancellationToken cancellationToken) =>
        {
            var profile = context.Request.Query["profile"].ToString();
            using var reader = new StreamReader(context.Request.Body);
            var csr = await reader.ReadToEndAsync(cancellationToken);
            var response = await ca.SignCertificateRequestPem(
                csr,
                profileName: string.IsNullOrWhiteSpace(profile) ? null : profile,
                cancellationToken: cancellationToken);
            if (response is SignCertificateResponse.Success success)
            {
                return Results.Content(
                    success.Certificate.ToPemChain(success.Issuers),
                    "application/x-pem-file");
            }

            var errorMessage = response is SignCertificateResponse.Error error
                ? string.Join(Environment.NewLine, error.Errors)
                : "The certificate request could not be signed.";
            return Results.Content(
                System.Net.WebUtility.HtmlEncode(errorMessage),
                "text/plain; charset=utf-8",
                statusCode: StatusCodes.Status400BadRequest);
        });

        endpoints.MapGet("/ra/profiles", async (
            ICertificateAuthority ca,
            CancellationToken cancellationToken) =>
        {
            var names = await ca.GetSupportedProfiles(cancellationToken);
            return Results.Content(string.Join(Environment.NewLine, names), "text/plain");
        });

        endpoints.MapGet("/health", () => Results.Ok());
        return endpoints;
    }
}
