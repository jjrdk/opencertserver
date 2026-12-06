namespace OpenCertServer.Tpm.Tests;

using System.Threading.Tasks;
using Reqnroll;

/// <summary>
/// Reqnroll hooks that own a simulator container per feature context.
/// Parallel execution can create multiple contexts for the same feature; those contexts
/// use separate containers but share the process-owned image.
/// </summary>
[Binding]
public sealed class TpmContainerHooks
{
    private readonly ScenarioContext _scenarioContext;
    private readonly FeatureContext _featureContext;

    public TpmContainerHooks(ScenarioContext scenarioContext, FeatureContext featureContext)
    {
        _scenarioContext = scenarioContext;
        _featureContext = featureContext;
    }

    /// <summary>
    /// Starts a simulator container owned by this <see cref="FeatureContext"/>.
    /// </summary>
    [BeforeFeature(Order = 0)]
    public static async Task StartTpmSimulatorForFeatureAsync(FeatureContext featureContext)
    {
        var container = await TpmSimulatorContainer.CreateAsync().ConfigureAwait(false);
        featureContext.Set(container);
    }

    /// <summary>
    /// Makes the shared container available via <see cref="ScenarioContext"/> so that
    /// step definitions can retrieve it with <c>scenarioContext.Get&lt;TpmSimulatorContainer&gt;()</c>.
    /// </summary>
    [BeforeScenario(Order = 0)]
    public void InjectContainerIntoScenario()
    {
        var container = _featureContext.Get<TpmSimulatorContainer>();
        _scenarioContext.Set(container);
    }

    /// <summary>Disposes the shared container after the last scenario in the feature.</summary>
    [AfterFeature]
    public static async Task StopTpmSimulatorForFeatureAsync(FeatureContext featureContext)
    {
        if (featureContext.TryGetValue<TpmSimulatorContainer>(out var container))
        {
            await container.DisposeAsync().ConfigureAwait(false);
        }
    }
}
