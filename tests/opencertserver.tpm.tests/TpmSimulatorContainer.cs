namespace OpenCertServer.Tpm.Tests;

using System;
using System.IO;
using System.Reflection;
using System.Threading;
using System.Threading.Tasks;
using DotNet.Testcontainers.Builders;
using DotNet.Testcontainers.Containers;
using DotNet.Testcontainers.Images;

/// <summary>
/// Wraps an IBM Software TPM2 simulator running in a Docker container.
/// Each feature context owns its container; parallel contexts share only the process-owned image.
/// </summary>
internal sealed class TpmSimulatorContainer : IAsyncDisposable
{
    private const int TpmCommandPort = 2321;
    private const int TpmPlatformPort = 2322;

    // A single build prevents tag replacement races; a unique tag isolates other test processes.
    private static readonly Lazy<Task<IFutureDockerImage>> Image = new(BuildImageAsync);

    private readonly IContainer _container;

    private TpmSimulatorContainer(IContainer container) => _container = container;

    /// <summary>
    /// Reuses the process-owned IBM TPM2 simulator image, starts a fresh container,
    /// and waits until port 2321 is ready to accept connections.
    /// </summary>
    public static async Task<TpmSimulatorContainer> CreateAsync(CancellationToken ct = default)
    {
        // Cancelling one caller must not cancel the build needed by other callers.
        var image = await Image.Value.WaitAsync(ct).ConfigureAwait(false);

        var container = new ContainerBuilder(image)
            .WithPortBinding(TpmCommandPort, true)
            .WithPortBinding(TpmPlatformPort, true)
            .WithWaitStrategy(
                Wait.ForUnixContainer()
                    .UntilInternalTcpPortIsAvailable(TpmCommandPort))
            .Build();

        try
        {
            await container.StartAsync(ct).ConfigureAwait(false);
            return new TpmSimulatorContainer(container);
        }
        catch
        {
            await container.DisposeAsync().ConfigureAwait(false);
            throw;
        }
    }

    private static async Task<IFutureDockerImage> BuildImageAsync()
    {
        var dockerfileDir = Path.GetDirectoryName(Assembly.GetExecutingAssembly().Location)!;
        var image = new ImageFromDockerfileBuilder()
            .WithDockerfileDirectory(dockerfileDir)
            .WithDockerfile("Dockerfile.tpm2sim")
            .WithName($"opencertserver-ibmtpm2sim:test-{Guid.NewGuid():N}")
            .WithCleanUp(true)
            .Build();

        await image.CreateAsync().ConfigureAwait(false);
        return image;
    }

    /// <summary>Container hostname, including the configured remote Docker host override.</summary>
    public string Host => _container.Hostname;

    /// <summary>Mapped host port for the TPM command channel (2321 inside the container).</summary>
    public int Port => _container.GetMappedPublicPort(TpmCommandPort);

    /// <summary>Mapped host port for the TPM platform channel (2322 inside the container).</summary>
    public int PlatformPort => _container.GetMappedPublicPort(TpmPlatformPort);

    /// <summary>
    /// Returns a <see cref="TpmCaOptions"/> pre-configured to talk to this container's TPM.
    /// Both the command and platform ports are set explicitly to their independently-mapped
    /// host port values (Testcontainers does not guarantee platform port == command port + 1).
    /// </summary>
    public TpmCaOptions CreateOptions(
        uint rsaKeyHandle = 0x81010001,
        uint ecDsaKeyHandle = 0x81010002) => new()
        {
            Mode = TpmMode.Simulator,
            SimulatorHost = Host,
            SimulatorPort = Port,
            SimulatorPlatformPort = PlatformPort,
            CaSubjectName = $"CN=tpm-test-ca-{Guid.NewGuid():N}",
            RsaKeyHandle = rsaKeyHandle,
            EcDsaKeyHandle = ecDsaKeyHandle,
            CaCertificateValidity = TimeSpan.FromDays(1),
            IssuedCertificateValidity = TimeSpan.FromHours(1),
        };

    public async ValueTask DisposeAsync() => await _container.DisposeAsync().ConfigureAwait(false);
}
