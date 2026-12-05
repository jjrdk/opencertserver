using System.Diagnostics;
using System.Diagnostics.Metrics;
using System.Numerics;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using CertesSlim.Acme;
using CertesSlim.Acme.Resource;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.DependencyInjection;
using OpenCertServer.Acme.Abstractions.Exceptions;
using OpenCertServer.Acme.Abstractions.Model;
using OpenCertServer.Acme.Abstractions.Storage;
using OpenCertServer.Acme.Server.Extensions;
using OpenCertServer.Ca.Utils.Ca;
using OpenCertServer.Ca.Utils.Ocsp;
using OpenCertServer.Data;
using OpenCertServer.Data.PostgreSql;
using OpenCertServer.Data.Stores;
using OpenCertServer.Testing;
using opencertserver.data.tests.Support;
using Reqnroll;
using Xunit;
#pragma warning disable SYSLIB5006

namespace opencertserver.data.tests.StepDefinitions;

using Account = OpenCertServer.Acme.Abstractions.Model.Account;
using Order = OpenCertServer.Acme.Abstractions.Model.Order;

[Binding]
public sealed class RelationalStoresSteps
{
    private RelationalTestDatabase? _database;
    private ServiceProvider _services = null!;
    private string _connection = null!;
    private readonly List<X509Certificate2> _certificates = [];
    private readonly List<CaProfile> _profiles = [];
    private Account _account = null!;
    private Order _order = null!;
    private ExternalAccountKey _key = null!;
    private ExternalAccountKey _staleKey = null!;

    private IStoreAccounts Accounts => _services.GetRequiredService<IStoreAccounts>();
    private IStoreOrders Orders => _services.GetRequiredService<IStoreOrders>();
    private INonceStore Nonces => _services.GetRequiredService<INonceStore>();
    private IStoreExternalAccountKeys Keys => _services.GetRequiredService<IStoreExternalAccountKeys>();
    private IStoreCertificates Certificates => _services.GetRequiredService<IStoreCertificates>();
    private IStoreCaProfiles Profiles => _services.GetRequiredService<IStoreCaProfiles>();

    [Given("the certificate store is {string}")]
    public async Task StartCertificateStore(string storage)
    {
        if (storage == "in-memory")
        {
            _services = new ServiceCollection()
                .AddSingleton<IStoreCertificates, InMemoryCertificateStore>().BuildServiceProvider();
            return;
        }

        await StartDatabase(storage);
    }

    [Then("profile-scoped certificate operations preserve isolation")]
    public async Task CertificateProfileIsolation()
    {
        var certificate = NewCertificate(101);
        var other = NewCertificate(102);
        var imported = NewCertificate(103);
        var ct = TestContext.Current.CancellationToken;
        await Certificates.AddCertificate(certificate, "profile", ct);
        await Certificates.AddCertificate(other, "other", ct);
        await Certificates.AddCertificate(imported, issuingProfile: null, ct);

        foreach (var item in new[] { certificate, other, imported })
        {
            Assert.Equal(CertificateStatus.Good,
                (await Certificates.GetCertificateStatus(CertId.Create(item, HashAlgorithmName.SHA256), ct)).Item2);
        }

        Assert.Empty(await Certificates.GetCertificatesById("PROFILE", ct, certificate.SerialNumberBytes)
            .ToListAsync(ct));
        Assert.Empty(await Certificates.GetCertificatesById(null, ct, certificate.SerialNumberBytes)
            .ToListAsync(ct));
        Assert.False(await Certificates.RemoveCertificate(certificate.SerialNumber, "PROFILE",
            X509RevocationReason.KeyCompromise, ct));
        Assert.False(await Certificates.RemoveCertificate(certificate.SerialNumber, null,
            X509RevocationReason.KeyCompromise, ct));
        Assert.True(await Certificates.RemoveCertificate(certificate.SerialNumber, "profile",
            X509RevocationReason.KeyCompromise, ct));
        Assert.True(await Certificates.RemoveCertificate(imported.SerialNumber, null,
            X509RevocationReason.CessationOfOperation, ct));
        Assert.Equal(certificate.SerialNumber,
            Assert.Single(await Certificates.GetRevocationList("profile", cancellationToken: ct)
                .ToListAsync(ct)).SerialNumber);
        Assert.Equal(imported.SerialNumber,
            Assert.Single(await Certificates.GetRevocationList(null, cancellationToken: ct)
                .ToListAsync(ct)).SerialNumber);
        Assert.Empty(await Certificates.GetRevocationList("other", cancellationToken: ct).ToListAsync(ct));
        Assert.Equal(CertificateStatus.Revoked,
            (await Certificates.GetCertificateStatus(CertId.Create(certificate, HashAlgorithmName.SHA256), ct)).Item2);
        Assert.Equal(CertificateStatus.Good,
            (await Certificates.GetCertificateStatus(CertId.Create(other, HashAlgorithmName.SHA256), ct)).Item2);
    }

    [Given("the relational database is {string}")]
    public async Task StartDatabase(string database)
    {
        _database = new RelationalTestDatabase(database);
        await _database.StartAsync(TestContext.Current.CancellationToken);
        _connection = _database.ConnectionString;
        _services = CreateServices();
    }

    private ServiceProvider CreateServices()
    {
        var config = new ConfigurationBuilder().AddInMemoryCollection(new Dictionary<string, string?>
        {
            ["ConnectionStrings:TestDatabase"] = _connection
        }).Build();
        var services = new ServiceCollection();
        services.AddAcmeInMemoryStore();
        services.AddSingleton<IStoreCertificates, InMemoryCertificateStore>();
        _database!.RegisterProvider(services)
            .AddAcmeRelationalStore(config, "TestDatabase")
            .AddCaRelationalStore(config, "TestDatabase");
        services.AddSingleton<IStoreCaProfiles, RelationalCaProfileStore>();
        return services.BuildServiceProvider(new ServiceProviderOptions
        { ValidateScopes = true, ValidateOnBuild = true });
    }

    private async Task Reload()
    {
        await _services.DisposeAsync();
        _services = CreateServices();
    }

    [AfterScenario]
    public async Task Dispose()
    {
        foreach (var certificate in _certificates)
        {
            certificate.Dispose();
        }

        foreach (var profile in _profiles)
        {
            profile.Dispose();
        }

        if (_services is not null)
        {
            await _services.DisposeAsync();
        }
        if (_database is not null)
        {
            await _database.DisposeAsync();
        }
    }

    [Then("accounts round trip and support contact updates and key rollover")]
    public async Task AccountRoundTrip()
    {
        Assert.Null(await Accounts.LoadAccount("missing", TestContext.Current.CancellationToken));
        _account = TestData.NewAccount();
        await Accounts.SaveAccount(_account, TestContext.Current.CancellationToken);
        Assert.True(_account.Version > 0);
        var originalJwk = _account.Jwk;
        var duplicate = new Account(originalJwk, [], null);
        await Assert.ThrowsAsync<ConcurrencyException>(() =>
            Accounts.SaveAccount(duplicate, TestContext.Current.CancellationToken));
        Assert.Equal(0, duplicate.Version);
        await Reload();
        var loaded =
            Assert.IsType<Account>(await Accounts.FindAccount(originalJwk, TestContext.Current.CancellationToken));
        Assert.Equal(_account.AccountId, loaded.AccountId);
        Assert.Equal(_account.ExternalAccountId, loaded.ExternalAccountId);
        Assert.Equal(_account.Contacts, loaded.Contacts);
        Assert.Equal(_account.TosAccepted, loaded.TosAccepted);
        Assert.Equal(_account.AccountUri, loaded.AccountUri);
        Assert.Equal(_account.Version, loaded.Version);
        loaded.UpdateContacts(["mailto:updated@example.com"]);
        loaded.ReplaceKey(TestData.NewAccount().Jwk);
        await Accounts.SaveAccount(loaded, TestContext.Current.CancellationToken);
        Assert.Null(await Accounts.FindAccount(originalJwk, TestContext.Current.CancellationToken));
        var updated =
            Assert.IsType<Account>(await Accounts.FindAccount(loaded.Jwk, TestContext.Current.CancellationToken));
        Assert.Equal(loaded.Contacts, updated.Contacts);
        Assert.Equal(loaded.Version, updated.Version);
        _account = updated;
    }

    [Then("concurrent account updates reject stale versions")]
    public async Task AccountConcurrency()
    {
        var stale = Assert.IsType<Account>(await Accounts.LoadAccount(_account.AccountId,
            TestContext.Current.CancellationToken));
        _account.Deactivate();
        await Accounts.SaveAccount(_account, TestContext.Current.CancellationToken);
        await Assert.ThrowsAsync<ConcurrencyException>(() =>
            Accounts.SaveAccount(stale, TestContext.Current.CancellationToken));
        var stored =
            Assert.IsType<Account>(
                await Accounts.LoadAccount(_account.AccountId, TestContext.Current.CancellationToken));
        Assert.Equal(AccountStatus.Deactivated, stored.Status);
        Assert.Equal(_account.Version, stored.Version);
    }

    [Then("orders preserve identities and parent references after reload")]
    public async Task OrderRoundTrip()
    {
        Assert.Null(await Orders.LoadOrder("missing", TestContext.Current.CancellationToken));
        _account = TestData.NewAccount();
        await Accounts.SaveAccount(_account, TestContext.Current.CancellationToken);
        _order = TestData.NewOrder(_account);
        await Orders.SaveOrder(_order, TestContext.Current.CancellationToken);
        await Reload();
        var loaded =
            Assert.IsType<Order>(await Orders.LoadOrder(_order.OrderId, TestContext.Current.CancellationToken));
        Assert.Equal(_order.OrderId, loaded.OrderId);
        Assert.Equal(_order.AccountId, loaded.AccountId);
        Assert.Equal(_order.Profile, loaded.Profile);
        Assert.Equal(_order.Expires, loaded.Expires);
        Assert.Equal(_order.NotBefore, loaded.NotBefore);
        Assert.Equal(_order.NotAfter, loaded.NotAfter);
        var authorization = Assert.Single(loaded.Authorizations);
        var challenge = Assert.Single(authorization.Challenges);
        Assert.Equal(_order.Authorizations[0].AuthorizationId, authorization.AuthorizationId);
        Assert.Equal(_order.Authorizations[0].Challenges[0].ChallengeId, challenge.ChallengeId);
        Assert.Equal(_order.Authorizations[0].Challenges[0].Token, challenge.Token);
        Assert.Equal("valid.example", authorization.Identifier.Value);
        Assert.Same(loaded, authorization.Order);
        Assert.Same(authorization, challenge.Authorization);
        Assert.Contains(loaded.OrderId,
            await Orders.GetOrderIds(_account.AccountId, TestContext.Current.CancellationToken));
        Assert.Empty(await Orders.GetOrderIds("unrelated", TestContext.Current.CancellationToken));
        _order = loaded;
    }

    [Then("only orders with processing challenges are validatable")]
    public async Task ValidationLifecycle()
    {
        Assert.Empty(await Orders.GetValidatableOrders(TestContext.Current.CancellationToken));
        var challenge = _order.Authorizations[0].Challenges[0];
        challenge.SetStatus(ChallengeStatus.Processing);
        challenge.ExtraData = """{"attestation":"evidence"}""";
        await Orders.SaveOrder(_order, TestContext.Current.CancellationToken);
        var processing = Assert.Single(await Orders.GetValidatableOrders(TestContext.Current.CancellationToken));
        Assert.Equal(_order.OrderId, processing.OrderId);
        Assert.Equal(challenge.ExtraData, processing.Authorizations[0].Challenges[0].ExtraData);
        challenge.SetStatus(ChallengeStatus.Valid);
        challenge.Validated = DateTimeOffset.UtcNow;
        _order.Authorizations[0].SetStatus(AuthorizationStatus.Valid);
        _order.SetStatusFromAuthorizations();
        await Orders.SaveOrder(_order, TestContext.Current.CancellationToken);
        Assert.Empty(await Orders.GetValidatableOrders(TestContext.Current.CancellationToken));
    }

    [Then("order updates preserve issuance data and reject stale versions")]
    public async Task OrderUpdate()
    {
        var stale = Assert.IsType<Order>(await Orders.LoadOrder(_order.OrderId, TestContext.Current.CancellationToken));
        _order.SetStatus(OrderStatus.Processing);
        _order.CertificateSigningRequest = "stored-csr";
        _order.Certificate = [1, 2, 3];
        _order.Error = new AcmeError { Type = "test", Detail = "stored error", Identifier = _order.Identifiers[0] };
        _order.SetStatus(OrderStatus.Valid);
        await Orders.SaveOrder(_order, TestContext.Current.CancellationToken);
        await Assert.ThrowsAsync<ConcurrencyException>(() =>
            Orders.SaveOrder(stale, TestContext.Current.CancellationToken));
        await Reload();
        var stored =
            Assert.IsType<Order>(await Orders.LoadOrder(_order.OrderId, TestContext.Current.CancellationToken));
        Assert.Equal(OrderStatus.Valid, stored.Status);
        Assert.Equal(_order.Certificate, stored.Certificate);
        Assert.Equal(_order.CertificateSigningRequest, stored.CertificateSigningRequest);
        Assert.Equal(_order.Error.Detail, stored.Error?.Detail);
        Assert.Equal(_order.Authorizations[0].Challenges[0].Validated,
            stored.Authorizations[0].Challenges[0].Validated);
    }

    [Then("concurrent nonce consumers have exactly one winner")]
    public async Task ConsumeNonce()
    {
        var nonce = new Nonce("AbC-single-use");
        await Task.WhenAll(Enumerable.Range(0, 10)
            .Select(_ => Nonces.SaveNonceAsync(nonce, TestContext.Current.CancellationToken)));
        await Reload();
        var results = await Task.WhenAll(Enumerable.Range(0, 20)
            .Select(_ => Nonces.TryRemoveNonceAsync(nonce, TestContext.Current.CancellationToken)));
        Assert.Equal(1, results.Count(r => r));
        Assert.False(await Nonces.TryRemoveNonceAsync(nonce, TestContext.Current.CancellationToken));
    }

    [Then("nonce tokens are case sensitive")]
    public async Task NonceCase()
    {
        await Nonces.SaveNonceAsync(new Nonce("CaseSensitive"), TestContext.Current.CancellationToken);
        Assert.False(
            await Nonces.TryRemoveNonceAsync(new Nonce("casesensitive"), TestContext.Current.CancellationToken));
        Assert.True(await Nonces.TryRemoveNonceAsync(new Nonce("CaseSensitive"),
            TestContext.Current.CancellationToken));
    }

    [Then("cancelled store operations propagate cancellation")]
    public async Task Cancellation()
    {
        using var cancelled = new CancellationTokenSource();
        await cancelled.CancelAsync();
        await Assert.ThrowsAnyAsync<OperationCanceledException>(() => Accounts.LoadAccount("missing", cancelled.Token));
        await Assert.ThrowsAnyAsync<OperationCanceledException>(() => Orders.LoadOrder("missing", cancelled.Token));
        await Assert.ThrowsAnyAsync<OperationCanceledException>(() =>
            Nonces.SaveNonceAsync(new Nonce("cancelled"), cancelled.Token));
        await Assert.ThrowsAnyAsync<OperationCanceledException>(() =>
            Nonces.TryRemoveNonceAsync(new Nonce("cancelled"), cancelled.Token));
        await Assert.ThrowsAnyAsync<OperationCanceledException>(() => Keys.LoadKey("missing", cancelled.Token));
        var certificateId = CertId.Create(NewCertificate(42), HashAlgorithmName.SHA256);
        await Assert.ThrowsAnyAsync<OperationCanceledException>(() =>
            Certificates.GetCertificateStatus(certificateId, cancelled.Token));
        await Assert.ThrowsAnyAsync<OperationCanceledException>(() => Certificates
            .GetInventory(cancellationToken: cancelled.Token)
            .ToListAsync(cancelled.Token).AsTask());
    }

    [Then("external account keys preserve binding metadata across reloads")]
    public async Task ExternalKeyRoundTrip()
    {
        Assert.Null(await Keys.LoadKey("missing", TestContext.Current.CancellationToken));
        _key = new ExternalAccountKey("eab", Convert.ToBase64String(RandomNumberGenerator.GetBytes(32)), "HS384");
        await Keys.SaveKey(_key, TestContext.Current.CancellationToken);
        _staleKey = Assert.IsType<ExternalAccountKey>(await Keys.FindActiveKey(_key.KeyId,
            TestContext.Current.CancellationToken));
        _key.MarkUsed("account");
        await Keys.SaveKey(_key, TestContext.Current.CancellationToken);
        await Reload();
        Assert.Null(await Keys.FindActiveKey(_key.KeyId, TestContext.Current.CancellationToken));
        var stored =
            Assert.IsType<ExternalAccountKey>(await Keys.LoadKey(_key.KeyId, TestContext.Current.CancellationToken));
        Assert.True(stored.IsUsed);
        var boundAt = Assert.IsType<DateTimeOffset>(_key.BoundAt);
        // Npgsql truncates sub-microsecond ticks; Linux clocks can expose them, unlike macOS clocks.
        var timestampPrecision = _services.GetRequiredService<IRelationalStoreProvider>() is PostgreSqlStoreProvider
            ? TimeSpan.TicksPerMicrosecond
            : 1;
        Assert.Equal(boundAt.AddTicks(-(boundAt.Ticks % timestampPrecision)), stored.BoundAt);
        Assert.Equal(_key.BoundAccountId, stored.BoundAccountId);
        Assert.Equal(_key.MacKey, stored.MacKey);
        Assert.Equal(_key.MacAlgorithm, stored.MacAlgorithm);
        Assert.Equal(_key.Version, stored.Version);
    }

    [Then("stale external account key consumers cannot overwrite the binding")]
    public async Task ExternalKeyConcurrency()
    {
        _staleKey.MarkUsed("different-account");
        await Assert.ThrowsAsync<ConcurrencyException>(() =>
            Keys.SaveKey(_staleKey, TestContext.Current.CancellationToken));
        Assert.Equal("account",
            (await Keys.LoadKey(_key.KeyId, TestContext.Current.CancellationToken))?.BoundAccountId);
    }

    [Then("ca profiles persist and the default is resolved for null or unknown names")]
    public async Task CaProfileRoundTrip()
    {
        var ct = TestContext.Current.CancellationToken;
        var store = Assert.IsType<RelationalCaProfileStore>(Profiles);

        var defaultProfile = NewCaProfile("default", ecdsa: false);
        var ecdsaProfile = NewCaProfile("ecdsa", ecdsa: true);
        _profiles.Add(defaultProfile);
        _profiles.Add(ecdsaProfile);

        await store.SaveProfileAsync(defaultProfile, isDefault: true, ct);
        await store.SaveProfileAsync(ecdsaProfile, isDefault: false, ct);

        await Reload();
        store = Assert.IsType<RelationalCaProfileStore>(Profiles);

        var byName = await store.GetProfile("default", ct);
        _profiles.Add(byName);
        Assert.Equal(defaultProfile.Name, byName.Name);
        Assert.True(byName.AllowPublicEnrollment);
        Assert.Equal(defaultProfile.CertificateValidity, byName.CertificateValidity);
        Assert.Equal(defaultProfile.CrlNumber, byName.CrlNumber);
        Assert.Equal(defaultProfile.KeyUsage, byName.KeyUsage);
        Assert.Equal(defaultProfile.ExtendedKeyUsages!.ToArray(), byName.ExtendedKeyUsages!.ToArray());
        Assert.Equal(defaultProfile.CertificateChain.Select(certificate => certificate.Thumbprint).ToArray(),
            byName.CertificateChain.Select(certificate => certificate.Thumbprint).ToArray());
        Assert.Equal(SubjectPublicKeyInfo(defaultProfile.PrivateKey), SubjectPublicKeyInfo(byName.PrivateKey));
        Assert.IsAssignableFrom<RSA>(byName.PrivateKey);

        var byNull = await store.GetProfile(null, ct);
        Assert.Equal("default", byNull.Name);
        byNull.Dispose();

        var byUnknown = await store.GetProfile("does-not-exist", ct);
        Assert.Equal("default", byUnknown.Name);
        byUnknown.Dispose();

        var all = await store.GetProfiles(ct).ToListAsync(ct);
        try
        {
            Assert.Equal(new[] { "default", "ecdsa" }, all.Select(profile => profile.Name).ToArray());
            Assert.Contains(all, profile => profile.Name == "ecdsa");
        }
        finally
        {
            foreach (var profile in all)
            {
                profile.Dispose();
            }
        }

        var ecdsaReloaded = await store.GetProfile("ecdsa", ct);
        Assert.IsAssignableFrom<ECDsa>(ecdsaReloaded.PrivateKey);
        ecdsaReloaded.Dispose();
    }

    private CaProfile NewCaProfile(string name, bool ecdsa)
    {
        var subject = new X500DistinguishedName($"CN={name}-ca.example.com");
        var now = DateTimeOffset.UtcNow;
        X509Certificate2 ca;
        AsymmetricAlgorithm key;
        if (ecdsa)
        {
            var ecdsaKey = ECDsa.Create(ECCurve.NamedCurves.nistP256);
            ca = new CertificateRequest(subject, ecdsaKey, HashAlgorithmName.SHA256)
                .CreateSelfSigned(now.AddDays(-1), now.AddDays(365));
            key = ecdsaKey;
        }
        else
        {
            var rsaKey = RSA.Create(2048);
            ca = new CertificateRequest(subject, rsaKey, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1)
                .CreateSelfSigned(now.AddDays(-1), now.AddDays(365));
            key = rsaKey;
        }
        _certificates.Add(ca);
        return new CaProfile
        {
            Name = name,
            AllowPublicEnrollment = true,
            PrivateKey = key,
            CertificateChain = new X509Certificate2Collection { ca },
            PublishedCertificateChain = new X509Certificate2Collection { ca },
            CertificateValidity = TimeSpan.FromDays(90),
            CrlNumber = new BigInteger(7),
            KeyUsage = X509KeyUsageFlags.KeyCertSign | X509KeyUsageFlags.CrlSign,
            ExtendedKeyUsages = ["1.3.6.1.5.5.7.3.1", "1.3.6.1.5.5.7.3.2"],
            OcspFreshnessWindow = TimeSpan.FromHours(1),
        };
    }

    private static byte[] SubjectPublicKeyInfo(IDisposable key) => key switch
    {
        RSA rsa => rsa.ExportSubjectPublicKeyInfo(),
        ECDsa ecdsa => ecdsa.ExportSubjectPublicKeyInfo(),
        MLDsa mldsa => mldsa.ExportSubjectPublicKeyInfo(),
        SlhDsa slhdsa => slhdsa.ExportSubjectPublicKeyInfo(),
        _ => throw new NotSupportedException($"Unsupported key type '{key.GetType().Name}'.")
    };

    private X509Certificate2 NewCertificate(int serial)
    {
        using var key = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var request = new CertificateRequest($"CN=certificate-{serial}.example", key, HashAlgorithmName.SHA256);
        using var issuer =
            request.CreateSelfSigned(DateTimeOffset.UtcNow.AddDays(-1), DateTimeOffset.UtcNow.AddDays(30));
        var certificate = request.Create(issuer.SubjectName,
            X509SignatureGenerator.CreateForECDsa(key),
            DateTimeOffset.UtcNow.AddHours(-1), DateTimeOffset.UtcNow.AddDays(2),
            [(byte)(serial >> 8), (byte)serial]);
        _certificates.Add(certificate);
        return certificate;
    }

    [Then("batched certificate provenance matches stored profiles")]
    public async Task BatchedCertificateProvenance()
    {
        var first = NewCertificate(101);
        var second = NewCertificate(102);
        var legacy = NewCertificate(103);
        var ct = TestContext.Current.CancellationToken;
        await Certificates.AddCertificate(first, "rsa", ct);
        await Certificates.AddCertificate(second, "ecdsa", ct);
        await Certificates.AddCertificate(legacy, null, ct);
        var keys = new[] { first.Thumbprint.ToLowerInvariant(), second.Thumbprint, legacy.Thumbprint, "missing" };
        var profiles = await Certificates.GetIssuingProfiles(keys, ct);
        Assert.Equal("rsa", profiles[first.Thumbprint]);
        Assert.Equal("ecdsa", profiles[second.Thumbprint]);
        Assert.True(profiles.TryGetValue(legacy.Thumbprint, out var profile));
        Assert.Null(profile);
        Assert.False(profiles.ContainsKey("missing"));
        Assert.Empty(await Certificates.GetIssuingProfiles([], ct));
        using var cancelled = new CancellationTokenSource();
        await cancelled.CancelAsync();
        await Assert.ThrowsAnyAsync<OperationCanceledException>(() => Certificates.GetIssuingProfiles(keys, cancelled.Token));
    }

    [Then("certificate lookup and OCSP status survive reloads")]
    public async Task CertificateRoundTrip()
    {
        var certificate = NewCertificate(0xABCD);
        const string issuingProfile = "default";
        await Certificates.AddCertificate(certificate, issuingProfile, TestContext.Current.CancellationToken);
        await Reload();
        Assert.Equal(issuingProfile,
            await Certificates.GetIssuingProfile(certificate.Thumbprint, TestContext.Current.CancellationToken));
        var id = CertId.Create(certificate, HashAlgorithmName.SHA256);
        Assert.Equal(CertificateStatus.Good,
            (await Certificates.GetCertificateStatus(id, TestContext.Current.CancellationToken)).Item2);
        var byId = await Certificates
            .GetCertificatesById(issuingProfile, TestContext.Current.CancellationToken, certificate.SerialNumberBytes)
            .ToListAsync(TestContext.Current.CancellationToken);
        using var foundById = Assert.Single(byId);
        Assert.Equal(certificate.RawData, foundById.RawData);
        Assert.False(foundById.HasPrivateKey);
        Assert.Empty(await Certificates
            .GetCertificatesById("other-profile", TestContext.Current.CancellationToken, certificate.SerialNumberBytes)
            .ToListAsync(TestContext.Current.CancellationToken));
        Assert.False(await Certificates.RemoveCertificate(certificate.SerialNumber, "other-profile",
            X509RevocationReason.KeyCompromise, TestContext.Current.CancellationToken));
        var byThumbprint = await Certificates
            .GetCertificatesByThumbprint([certificate.Thumbprint.ToLowerInvariant().AsMemory()],
                TestContext.Current.CancellationToken).ToListAsync(TestContext.Current.CancellationToken);
        using var foundByThumbprint = Assert.Single(byThumbprint);
        Assert.Equal(certificate.RawData, foundByThumbprint.RawData);
        var inventory = Assert.Single(await Certificates
            .GetInventory(cancellationToken: TestContext.Current.CancellationToken)
            .ToListAsync(TestContext.Current.CancellationToken));
        Assert.Equal(certificate.NotBefore.ToUniversalTime(), inventory.NotBefore.UtcDateTime);
        Assert.Equal(certificate.NotAfter.ToUniversalTime(), inventory.NotAfter.UtcDateTime);
        Assert.Equal(TimeSpan.Zero, inventory.NotBefore.Offset);
        Assert.Equal(TimeSpan.Zero, inventory.NotAfter.Offset);
        Assert.True(await Certificates.RemoveCertificate(certificate.SerialNumber, issuingProfile,
            X509RevocationReason.KeyCompromise,
            TestContext.Current.CancellationToken));
        await Reload();
        Assert.Equal(issuingProfile,
            await Certificates.GetIssuingProfile(certificate.Thumbprint, TestContext.Current.CancellationToken));
        var revoked = await Certificates.GetCertificateStatus(id, TestContext.Current.CancellationToken);
        Assert.Equal(CertificateStatus.Revoked, revoked.Item2);
        Assert.NotNull(revoked.Item3);
        Assert.False(await Certificates.RemoveCertificate("missing", issuingProfile, X509RevocationReason.Unspecified,
            TestContext.Current.CancellationToken));
        Assert.Equal(CertificateStatus.Unknown,
            (await Certificates.GetCertificateStatus(CertId.Create(NewCertificate(999), HashAlgorithmName.SHA256),
                TestContext.Current.CancellationToken)).Item2);
    }

    [Then("paginated inventory and revocations match the memory store")]
    public async Task CertificatePagination()
    {
        var memory = new InMemoryCertificateStore();
        // Include the certificate already recorded by the preceding step.
        const string issuingProfile = "default";
        await memory.AddCertificate(_certificates[0], issuingProfile, TestContext.Current.CancellationToken);
        await memory.RemoveCertificate(_certificates[0].SerialNumber, issuingProfile,
            X509RevocationReason.KeyCompromise,
            TestContext.Current.CancellationToken);
        for (var i = 1; i <= 105; i++)
        {
            var certificate = NewCertificate(i);
            await Certificates.AddCertificate(certificate, issuingProfile, TestContext.Current.CancellationToken);
            await memory.AddCertificate(certificate, issuingProfile, TestContext.Current.CancellationToken);
            await Certificates.RemoveCertificate(certificate.SerialNumber, issuingProfile,
                X509RevocationReason.Superseded,
                TestContext.Current.CancellationToken);
            await memory.RemoveCertificate(certificate.SerialNumber, issuingProfile, X509RevocationReason.Superseded,
                TestContext.Current.CancellationToken);
        }

        for (var page = 0; page < 4; page++)
        {
            var expected = await memory.GetInventory(page, 40, TestContext.Current.CancellationToken)
                .ToListAsync(TestContext.Current.CancellationToken);
            var actual = await Certificates.GetInventory(page, 40, TestContext.Current.CancellationToken)
                .ToListAsync(TestContext.Current.CancellationToken);
            Assert.Equal(expected.Select(c => c.SerialNumber), actual.Select(c => c.SerialNumber));
            Assert.Equal(expected.Select(c => c.RevocationReason), actual.Select(c => c.RevocationReason));
            var expectedRevoked = await memory
                .GetRevocationList(issuingProfile, page, 40, TestContext.Current.CancellationToken)
                .ToListAsync(TestContext.Current.CancellationToken);
            var actualRevoked = await Certificates
                .GetRevocationList(issuingProfile, page, 40, TestContext.Current.CancellationToken)
                .ToListAsync(TestContext.Current.CancellationToken);
            Assert.Equal(expected.Select(c => c.SerialNumber), expectedRevoked.Select(c => c.SerialNumber));
            Assert.Equal(expectedRevoked.Select(c => c.SerialNumber), actualRevoked.Select(c => c.SerialNumber));
        }
    }

    [Then("applying the migrations again preserves stored accounts")]
    public async Task Migrations()
    {
        var account = TestData.NewAccount();
        await Accounts.SaveAccount(account, TestContext.Current.CancellationToken);
        await _database!.MigrateAsync(TestContext.Current.CancellationToken);
        await Reload();
        Assert.Equal(account.AccountId,
            (await Accounts.LoadAccount(account.AccountId, TestContext.Current.CancellationToken))?.AccountId);
        await using var scope = _services.CreateAsyncScope();
        Assert.False(scope.ServiceProvider.GetRequiredService<CaDbContext>().Database.HasPendingModelChanges());
    }

    [Then("nonce telemetry contains only fixed operation metadata")]
    public async Task NonceTelemetryIsPrivacySafe()
    {
        var sensitiveNonce = "telemetry-sensitive-nonce";
        var meters = new HashSet<string>(StringComparer.Ordinal);
        var metricTags = new List<KeyValuePair<string, string?>>();
        var activities = new List<(string Source, string Name, int TagCount)>();
        var collecting = new AsyncLocal<bool>();
        var telemetryLock = new object();
        using var meterListener = new MeterListener
        {
            InstrumentPublished = (instrument, listener) =>
            {
                if (instrument.Meter.Name is "opencertserver.data"
                    or "opencertserver.data.postgresql"
                    or "opencertserver.data.mssql")
                {
                    listener.EnableMeasurementEvents(instrument);
                }
            }
        };
        meterListener.SetMeasurementEventCallback<long>((instrument, _, tags, _) =>
        {
            if (!collecting.Value)
            {
                return;
            }

            lock (telemetryLock)
            {
                meters.Add(instrument.Meter.Name);
                foreach (var tag in tags)
                {
                    metricTags.Add(new KeyValuePair<string, string?>(tag.Key, tag.Value?.ToString()));
                }
            }
        });
        meterListener.SetMeasurementEventCallback<double>((instrument, _, tags, _) =>
        {
            if (!collecting.Value)
            {
                return;
            }

            lock (telemetryLock)
            {
                meters.Add(instrument.Meter.Name);
                foreach (var tag in tags)
                {
                    metricTags.Add(new KeyValuePair<string, string?>(tag.Key, tag.Value?.ToString()));
                }
            }
        });
        meterListener.Start();

        using var activityListener = new ActivityListener
        {
            ShouldListenTo = source => source.Name is "opencertserver.data"
                or "opencertserver.data.postgresql"
                or "opencertserver.data.mssql",
            Sample = static (ref ActivityCreationOptions<ActivityContext> _) =>
                ActivitySamplingResult.AllDataAndRecorded,
            ActivityStopped = activity =>
            {
                if (!collecting.Value)
                {
                    return;
                }

                lock (telemetryLock)
                {
                    activities.Add((activity.Source.Name, activity.OperationName, activity.TagObjects.Count()));
                }
            }
        };
        ActivitySource.AddActivityListener(activityListener);

        var startOtherTelemetry = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        var otherTelemetry = Task.Run(async () =>
        {
            await startOtherTelemetry.Task;
            using var otherMeter = new Meter("opencertserver.data");
            using var otherSource = new ActivitySource("opencertserver.data");
            var counter = otherMeter.CreateCounter<long>("other.operations");
            var duration = otherMeter.CreateHistogram<double>("other.duration");
            for (var i = 0; i < 100; i++)
            {
                counter.Add(1, new KeyValuePair<string, object?>("other", "value"));
                duration.Record(1, new KeyValuePair<string, object?>("other", "value"));
                using var activity = otherSource.StartActivity("other.operation");
                activity?.SetTag("other", "value");
                await Task.Yield();
            }
        });

        collecting.Value = true;
        try
        {
            startOtherTelemetry.SetResult();
            var nonce = new Nonce(sensitiveNonce);
            await Nonces.SaveNonceAsync(nonce, TestContext.Current.CancellationToken);
            Assert.True(await Nonces.TryRemoveNonceAsync(nonce, TestContext.Current.CancellationToken));
            await otherTelemetry;
        }
        finally
        {
            collecting.Value = false;
        }

        lock (telemetryLock)
        {
            Assert.Contains("opencertserver.data", meters);
            Assert.Contains(meters, meter => meter is "opencertserver.data.postgresql" or "opencertserver.data.mssql");
            Assert.Contains(activities, activity => activity.Source == "opencertserver.data" && activity.Name == "nonce.save");
            Assert.Contains(activities, activity => activity.Source == "opencertserver.data" && activity.Name == "nonce.consume");
            Assert.Contains(activities, activity => activity.Source != "opencertserver.data" && activity.Name == "save_nonce");
            Assert.Contains(activities, activity => activity.Source != "opencertserver.data" && activity.Name == "consume_nonce");
            Assert.DoesNotContain(activities, activity => activity.Name == "other.operation");
            Assert.NotEmpty(metricTags);
            Assert.All(metricTags, tag => Assert.Equal("operation", tag.Key));
            Assert.DoesNotContain(metricTags, tag => tag.Value?.Contains(sensitiveNonce, StringComparison.Ordinal) == true);
            Assert.All(activities, activity => Assert.Equal(0, activity.TagCount));
        }
    }

    [Then("omitting relational registration preserves the existing stores")]
    public void Defaults()
    {
        var services = new ServiceCollection().AddAcmeInMemoryStore();
        services.AddSingleton<IStoreCertificates, InMemoryCertificateStore>();
        Assert.DoesNotContain(services, d => d.ServiceType == typeof(CaDbContext));
        using var provider = services.BuildServiceProvider();
        Assert.IsType<InMemoryCertificateStore>(provider.GetRequiredService<IStoreCertificates>());
        Assert.DoesNotContain("Relational", provider.GetRequiredService<IStoreAccounts>().GetType().Name);
    }

    [Then("explicit relational registration uses the named standard connection regardless of persistence settings")]
    public void NamedConnection()
    {
        foreach (var mode in new[] { "file", "memory", "relational" })
        {
            const string connection = "Host=selected;Database=test";
            var configuration = new ConfigurationBuilder().AddInMemoryCollection(new Dictionary<string, string?>
            {
                ["AcmeServer:Persistence"] = mode,
                ["Ca:Persistence"] = mode,
                ["ConnectionStrings:Selected"] = connection,
                ["ConnectionStrings:Other"] = "Host=other",
                ["AcmeServer:Relational:Connection"] = "Host=legacy",
                ["OCS_RELATIONAL_CONN"] = "Host=legacy"
            }).Build();
            var services = new ServiceCollection().AddAcmeInMemoryStore();
            services.AddSingleton<IStoreCertificates, InMemoryCertificateStore>();
            services.AddPostgreSqlStore()
                .AddAcmeRelationalStore(configuration, "Selected")
                .AddCaRelationalStore(configuration, "Selected");
            Assert.DoesNotContain(services, descriptor =>
                descriptor.ServiceType == typeof(IStoreCaProfiles) &&
                descriptor.ImplementationType == typeof(RelationalCaProfileStore));
            using var provider = services.BuildServiceProvider();
            using var scope = provider.CreateScope();
            Assert.Equal(connection,
                scope.ServiceProvider.GetRequiredService<CaDbContext>().Database.GetConnectionString());
            Assert.IsType<OpenCertServer.Data.Stores.RelationalAccountStore>(
                provider.GetRequiredService<IStoreAccounts>());
            Assert.IsType<OpenCertServer.Data.Stores.RelationalCertificateStore>(
                provider.GetRequiredService<IStoreCertificates>());
        }
    }

    [Then("invalid relational configuration is rejected")]
    public void InvalidConfiguration()
    {
        foreach (var value in new[] { null, "", " " })
        {
            var configuration = new ConfigurationBuilder().AddInMemoryCollection(new Dictionary<string, string?>
            {
                ["ConnectionStrings:Missing"] = value,
                ["AcmeServer:Relational:Connection"] = "Host=legacy",
                ["Ca:Relational:Connection"] = "Host=legacy",
                ["OCS_RELATIONAL_CONN"] = "Host=legacy"
            }).Build();
            var services = new ServiceCollection().AddPostgreSqlStore();
            Assert.Contains("ConnectionStrings:Missing",
                Assert
                    .Throws<InvalidOperationException>(() => services.AddAcmeRelationalStore(configuration, "Missing"))
                    .Message);
            Assert.Throws<InvalidOperationException>(() => services.AddCaRelationalStore(configuration, "Missing"));
            Assert.Throws<ArgumentException>(() => services.AddAcmeRelationalStore(configuration, " "));
            Assert.Throws<ArgumentException>(() => services.AddCaRelationalStore(configuration, ""));
            Assert.DoesNotContain(services, d => d.ServiceType == typeof(CaDbContext));
        }

        var connections = new ConfigurationBuilder().AddInMemoryCollection(new Dictionary<string, string?>
        {
            ["ConnectionStrings:Acme"] = "Host=first",
            ["ConnectionStrings:Ca"] = "Host=second"
        }).Build();
        var registered = new ServiceCollection().AddPostgreSqlStore().AddAcmeRelationalStore(connections, "Acme");
        Assert.Throws<InvalidOperationException>(() => registered.AddCaRelationalStore(connections, "Ca"));
    }

    [Then("migration tooling reads named standard connection strings")]
    public void MigrationConnection()
    {
        var name = $"MigrationTest_{Guid.NewGuid():N}";
        var variable = $"ConnectionStrings__{name}";
        const string connection = "Host=migrations;Database=test";
        try
        {
            Environment.SetEnvironmentVariable(variable, connection);
            using (var context = new CaDbContextFactory().CreateDbContext([name]))
            {
                Assert.Equal(connection, context.Database.GetConnectionString());
            }

            Environment.SetEnvironmentVariable(variable, " ");
            Assert.Contains($"ConnectionStrings:{name}",
                Assert.Throws<InvalidOperationException>(() => new CaDbContextFactory().CreateDbContext([name]))
                    .Message);
            Environment.SetEnvironmentVariable(variable, null);
            Assert.Throws<InvalidOperationException>(() => new CaDbContextFactory().CreateDbContext([name]));
        }
        finally
        {
            Environment.SetEnvironmentVariable(variable, null);
        }
    }
}
