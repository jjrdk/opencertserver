using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.DependencyInjection;
using OpenCertServer.Ra.Server;
using Reqnroll;
using Xunit;

namespace OpenCertServer.CertServer.Tests.StepDefinitions;

/// <summary>
/// Confirms the RA refuses to configure EST authentication without a trusted signing key.
/// </summary>
[Binding]
public sealed class RaServerSteps
{
    private IConfiguration? _noKeyConfig;
    private Exception? _configureError;

    [Given("a RA host with no JWT signing key")]
    public void GivenARaHostWithNoJwtSigningKey()
    {
        _noKeyConfig = new ConfigurationBuilder()
            .AddInMemoryCollection(new Dictionary<string, string?>())
            .Build();
    }

    [When("the RA host configures EST authentication")]
    public void WhenTheRaHostConfiguresEstAuthentication()
    {
        Assert.NotNull(_noKeyConfig);
        var services = new ServiceCollection();
        try
        {
            services.ConfigureRaJwt(_noKeyConfig!);
        }
        catch (InvalidOperationException exception)
        {
            _configureError = exception;
        }
    }

    [Then("the RA host fails to start")]
    public void ThenTheRaHostFailsToStart()
    {
        Assert.IsType<InvalidOperationException>(_configureError);
    }
}
