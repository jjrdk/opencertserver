namespace OpenCertServer.Tpm.Tests.StepDefinitions;

using System.Threading.Tasks;
using Reqnroll;
using Xunit;

[Binding]
public sealed class TpmSimulatorLifecycleSteps
{
    [When("independent TPM simulators are started concurrently and one is stopped")]
    public async Task WhenSimulatorsAreStartedConcurrently()
    {
        var starts = new[]
        {
            TpmSimulatorContainer.CreateAsync(),
            TpmSimulatorContainer.CreateAsync()
        };
        try
        {
            await Task.WhenAll(starts);
            await starts[0].Result.DisposeAsync();

            using var provider = new TssTpmKeyProvider(starts[1].Result.CreateOptions());
            provider.EnsureRsaKey(0x81010001);
            Assert.NotEmpty(provider.ExportRsaPublicParameters(0x81010001).Modulus!);

            await using var replacement = await TpmSimulatorContainer.CreateAsync();
            using var replacementProvider = new TssTpmKeyProvider(replacement.CreateOptions());
            replacementProvider.EnsureEcDsaKey(0x81010002);
            Assert.NotEmpty(replacementProvider.ExportEcDsaPublicParameters(0x81010002).Q.X!);
        }
        finally
        {
            foreach (var start in starts)
            {
                if (start.IsCompletedSuccessfully)
                {
                    await start.Result.DisposeAsync();
                }
            }
        }
    }
}
