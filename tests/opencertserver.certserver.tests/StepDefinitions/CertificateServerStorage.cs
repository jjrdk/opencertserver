using OpenCertServer.Ca.Utils.Ca;

namespace OpenCertServer.CertServer.Tests.StepDefinitions;

using System.Collections.Concurrent;
using Microsoft.Extensions.DependencyInjection;
using OpenCertServer.Ca;
using OpenCertServer.Data;
using OpenCertServer.Testing;
using Reqnroll;

/// <summary>
/// Selects the persistence used by the <c>Given a certificate server</c> step, as chosen by
/// <c>Given the certificate server storage is "&lt;Storage&gt;"</c> (<c>in-memory</c>, <c>postgresql</c> or <c>mssql</c>).
/// Relational providers share one container per test run; every scenario gets an isolated database.
/// </summary>
[Binding]
public sealed class CertificateServerStorage
{
    private const string StorageKey = "CertificateServerStorage";
    private const string ScenarioStorageKey = "CertificateServerStorageInstance";
    private const string InMemory = "in-memory";
    private static readonly ConcurrentDictionary<string, Lazy<Task<RelationalTestDatabase>>> Databases = new();

    private readonly RelationalTestDatabase? _database;
    private readonly string? _connectionString;

    private CertificateServerStorage(RelationalTestDatabase? database, string? connectionString)
    {
        _database = database;
        _connectionString = connectionString;
    }

    internal static async Task<CertificateServerStorage> Create(
        ScenarioContext scenarioContext,
        CancellationToken cancellationToken)
    {
        var storage = scenarioContext.TryGetValue(StorageKey, out string? selected) && selected is not null
            ? selected
            : InMemory;
        var provider = storage.ToLowerInvariant() switch
        {
            InMemory => null,
            "postgresql" => "PostgreSQL",
            "mssql" => "MSSQL",
            _ => throw new ArgumentException(
                $"Unsupported certificate server storage '{storage}'. Use in-memory, postgresql or mssql.")
        };
        if (provider is null)
        {
            return new CertificateServerStorage(null, null);
        }

        var database = await Databases.GetOrAdd(
            provider,
            p => new Lazy<Task<RelationalTestDatabase>>(() => Start(p))).Value;
        var connectionString = await database.CreateIsolatedDatabaseAsync(cancellationToken);
        var storageInstance = new CertificateServerStorage(database, connectionString);
        scenarioContext[ScenarioStorageKey] = storageInstance;
        return storageInstance;
    }

    internal static void Select(ScenarioContext scenarioContext, string storage) =>
        scenarioContext[StorageKey] = storage;

    internal void Register(IServiceCollection services)
    {
        if (_database is null)
        {
            return;
        }

        _database.RegisterProvider(services);
        services.AddAcmeRelationalStore(_connectionString!).AddCaRelationalStore(_connectionString!);
    }

    internal Task SeedProfilesAsync(IServiceProvider services, CancellationToken cancellationToken) =>
        _database is null
            ? Task.CompletedTask
            : _database.SeedProfilesAsync(_connectionString!,
                services.GetRequiredService<IConfigureCa>().Profiles, cancellationToken);

    private Task DisposeAsync() =>
        _database is null || _connectionString is null
            ? Task.CompletedTask
            : _database.DropIsolatedDatabaseAsync(_connectionString);

    [AfterScenario(Order = int.MaxValue)]
    public static async Task DisposeScenarioDatabase(ScenarioContext scenarioContext)
    {
        if (scenarioContext.TryGetValue(ScenarioStorageKey, out CertificateServerStorage? storageInstance) &&
            storageInstance is not null)
        {
            await storageInstance.DisposeAsync();
        }
    }

    [AfterTestRun]
    public static async Task DisposeDatabases()
    {
        foreach (var database in Databases.Values.Where(d => d.IsValueCreated))
        {
            try
            {
                await (await database.Value).DisposeAsync();
            }
            catch (Exception)
            {
                // A container that failed to start has nothing to dispose.
            }
        }

        Databases.Clear();
    }

    private static async Task<RelationalTestDatabase> Start(string provider)
    {
        var database = new RelationalTestDatabase(provider);
        await database.StartAsync(CancellationToken.None);
        return database;
    }
}
