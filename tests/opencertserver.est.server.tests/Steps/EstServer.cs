namespace OpenCertServer.Est.Tests.Steps;

using System.Formats.Asn1;
using System.Net.Http;
using System.Net.Http.Headers;
using System.Numerics;
using System.Security.Authentication;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using Microsoft.AspNetCore.Authentication.Certificate;
using Microsoft.AspNetCore.Authentication.JwtBearer;
using Microsoft.AspNetCore.Authorization;
using OpenCertServer.Est.Server.BasicAuthentication;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Hosting;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Server.Kestrel.Core;
using Microsoft.AspNetCore.Server.Kestrel.Https;
using Microsoft.AspNetCore.TestHost;
using Microsoft.AspNetCore.WebUtilities;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Logging;
using Ca;
using OpenCertServer.Ca.Server;
using OpenCertServer.Ca.Utils.Ca;
using Ca.Utils;
using Ca.Utils.Pkcs7;
using Ca.Utils.X509;
using Ca.Utils.X509.Templates;
using Client;
using Server;
using Configuration;
using Reqnroll;
using Xunit;

[Binding]
public partial class EstServer
{
    private readonly ScenarioContext _context;
    private TestServer _server = null!;

    public EstServer(ScenarioContext context)
    {
        _context = context;
    }

    private async Task<X509Certificate2> GetCertificate<TKey>(TKey key) where TKey : AsymmetricAlgorithm
    {
        var ca = _server.Services.GetRequiredService<ICertificateAuthority>();
        var subjectName = new X500DistinguishedName("CN=test");
        var profile = key is RSA ? "rsa" : "ecdsa";
        var csr = key switch
        {
            RSA rsa => new CertificateRequest(subjectName, rsa, HashAlgorithmName.SHA256, RSASignaturePadding.Pss),
            ECDsa ecdsa => new CertificateRequest(subjectName, ecdsa, HashAlgorithmName.SHA256),
            _ => throw new ArgumentOutOfRangeException(nameof(key), key, null)
        };
        var response = await ca.SignCertificateRequest(csr, profile).ConfigureAwait(false);
        return response switch
        {
            SignCertificateResponse.Success success => key switch
            {
                RSA rsa => success.Certificate.CopyWithPrivateKey(rsa),
                ECDsa ecdsa => success.Certificate.CopyWithPrivateKey(ecdsa),
                _ => throw new ArgumentOutOfRangeException(nameof(key))
            },
            _ => throw new Exception($"Certificate error: {response}")
        };
    }

    [Given("a certificate server that complies with EST \\(RFC 7030\\)")]
    public async Task GivenACertificateServerThatCompliesWithEstRfc()
    {
        using var ecdsa = ECDsa.Create();
        var ecdsaReq = new CertificateRequest("CN=ECDsa Test Server", ecdsa, HashAlgorithmName.SHA256);
        ecdsaReq.CertificateExtensions.Add(new X509BasicConstraintsExtension(true, false, 5, false));
        ecdsaReq.CertificateExtensions.Add(new X509SubjectKeyIdentifierExtension(ecdsaReq.PublicKey, false));
        ecdsaReq.CertificateExtensions.Add(new X509KeyUsageExtension(
            X509KeyUsageFlags.DigitalSignature | X509KeyUsageFlags.KeyCertSign | X509KeyUsageFlags.CrlSign, true));
        var ecdsaCert = ecdsaReq.CreateSelfSigned(
            DateTimeOffset.UtcNow.Date,
            DateTimeOffset.UtcNow.Date.AddYears(1));
        using var rsa = RSA.Create();
        var rsaReq = new CertificateRequest(
            "CN=RSA Test Server",
            rsa,
            HashAlgorithmName.SHA256,
            RSASignaturePadding.Pkcs1);
        rsaReq.CertificateExtensions.Add(new X509BasicConstraintsExtension(true, false, 0, true));
        rsaReq.CertificateExtensions.Add(new X509SubjectKeyIdentifierExtension(rsaReq.PublicKey, false));
        rsaReq.CertificateExtensions.Add(new X509KeyUsageExtension(
            X509KeyUsageFlags.DigitalSignature | X509KeyUsageFlags.KeyCertSign | X509KeyUsageFlags.CrlSign, true));
        var rsaCert = rsaReq.CreateSelfSigned(DateTimeOffset.UtcNow.Date, DateTimeOffset.UtcNow.Date.AddYears(1));

        var trustAnchors = _context.TryGetValue("estTrustAnchors", out var configuredAnchors)
            ? configuredAnchors as X509Certificate2Collection
            : null;
        var host = CreateHostBuilder(
                rsaCert,
                ecdsaCert,
                rsaCert,
                ProfileSettings,
                BasicUsers,
                BasicUsersFile,
                trustAnchors,
                _context.TryGetValue("profileTrustAnchors", out var profileAnchors)
                    ? profileAnchors as X509Certificate2Collection
                    : null,
                _context.TryGetValue("profileChainCertificates", out var profileChain)
                    ? profileChain as X509Certificate2Collection
                    : null,
                _context.TryGetValue("estChainCertificates", out var commonChain)
                    ? commonChain as X509Certificate2Collection
                    : null,
                testValidator: _context.TryGetValue("failureValidator", out var failureValidator)
                    ? failureValidator as IValidateCertificateRequests
                    : null,
                testLogger: _context.TryGetValue("failureLogger", out var failureLogger)
                    ? failureLogger as Microsoft.Extensions.Logging.ILoggerProvider
                    : null)
            .Build();
        await host.StartAsync().ConfigureAwait(false);
        _server = host.GetTestServer();
    }

    /// <summary>What a scenario fixes on the "rsa" profile before the server starts; null for the defaults.</summary>
    private ProfileSettings? ProfileSettings =>
        _context.TryGetValue(nameof(ProfileSettings), out var value) ? value as ProfileSettings : null;

    /// <summary>The Basic users a scenario configured before the server starts; null for none.</summary>
    private Dictionary<string, string>? BasicUsers =>
        _context.TryGetValue(nameof(BasicUsers), out var value) ? value as Dictionary<string, string> : null;

    /// <summary>The Basic users file a scenario pointed the server at; null for none.</summary>
    private string? BasicUsersFile =>
        _context.TryGetValue(nameof(BasicUsersFile), out var value) ? value as string : null;

    private static IHostBuilder CreateHostBuilder(
        X509Certificate2 rsaPrivate,
        X509Certificate2 ecdsaPrivate,
        X509Certificate2 webCert,
        ProfileSettings? rsaSettings = null,
        Dictionary<string, string>? basicUsers = null,
        string? basicUsersFile = null,
        X509Certificate2Collection? estTrustAnchors = null,
        X509Certificate2Collection? profileTrustAnchors = null,
        X509Certificate2Collection? profileChainCertificates = null,
        X509Certificate2Collection? estChainCertificates = null,
        bool realTls = false,
        Action<HttpContext>? observeRequest = null,
        IValidateCertificateRequests? testValidator = null,
        Microsoft.Extensions.Logging.ILoggerProvider? testLogger = null)
    {
        var caProfiles = new CaProfileSet(
            "rsa",
            new CaProfile
            {
                CertificateChain =
                    [X509Certificate2.CreateFromPem(rsaPrivate.ExportCertificatePem())],
                Name = "rsa",
                CertificateValidity = TimeSpan.FromDays(90),
                CrlNumber = BigInteger.Zero,
                PrivateKey = rsaPrivate.GetRSAPrivateKey()!,
                AllowedCsrExtensions = rsaSettings?.AllowedCsrExtensions
                 ?? [Oids.SubjectAltName, Oids.EnhancedKeyUsage, Oids.KeyUsage],
                CertificatePolicies = rsaSettings?.CertificatePolicies ?? [],
                KeyUsage = rsaSettings?.KeyUsage,
                ExtendedKeyUsages = rsaSettings?.ExtendedKeyUsages,
                TrustAnchors = profileTrustAnchors ?? [],
                AdditionalChainCertificates = profileChainCertificates ?? []
            },
            new CaProfile
            {
                CertificateChain =
                    [X509Certificate2.CreateFromPem(ecdsaPrivate.ExportCertificatePem())],
                Name = "ecdsa",
                CertificateValidity = TimeSpan.FromDays(90),
                CrlNumber = BigInteger.Zero,
                PrivateKey = ecdsaPrivate.GetECDsaPrivateKey()!,
                AllowedCsrExtensions = [Oids.SubjectAltName, Oids.EnhancedKeyUsage, Oids.KeyUsage]
            }
        );

        var webBuilder = new HostBuilder().ConfigureWebHost(builder =>
        {
            if (realTls)
            {
                builder.UseKestrel(options => options.Listen(System.Net.IPAddress.Loopback, 0,
                    listen => listen.UseHttps(webCert, https =>
                    {
                        https.ClientCertificateMode = ClientCertificateMode.AllowCertificate;
                        https.AllowAnyClientCertificate();
                    })));
            }
            else
            {
                builder.UseTestServer();
            }

            builder.ConfigureAppConfiguration(b => { b.AddEnvironmentVariables(); });
            if (testLogger != null)
            {
                builder.ConfigureLogging(logging => logging.AddProvider(testLogger));
            }
            builder.ConfigureServices(sc =>
                {
                    if (testValidator != null)
                    {
                        sc.AddSingleton(testValidator);
                    }
                    sc.AddCors(o => o.AddPolicy("AllowAll", b =>
                    {
                        b.AllowAnyOrigin()
                            .AllowAnyMethod()
                            .AllowAnyHeader();
                    }));
                    sc.AddRouting();
                    sc.AddAuthorization();
                    sc.AddAuthentication(CertificateAuthenticationDefaults.AuthenticationScheme)
                        .AddCertificate()
                        .AddJwtBearer(JwtBearerDefaults.AuthenticationScheme)
                        .AddEstBasicAuthentication(o =>
                        {
                            foreach (var (name, hash) in basicUsers ?? [])
                            {
                                o.Users[name] = hash;
                            }

                            o.UsersFile = basicUsersFile;
                        });
                    sc.AddInMemoryCertificateStore()
                        .AddCertificateAuthority(
                            new StaticCaConfiguration(
                                caProfiles,
                                ["test"],
                                [],
                                []))
                        .AddEstServer<TestCsrAttributesLoader>()
                        .AddEstTrustAnchors(options =>
                        {
                            options.TrustAnchors.AddRange(estTrustAnchors ?? []);
                            options.AdditionalChainCertificates.AddRange(estChainCertificates ?? []);
                        })
                        .ConfigureOptions<ConfigureCertificateAuthenticationOptions>()
                        .ConfigureOptions<ConfigureOauthOptions>();
                })
                .Configure(app =>
                    app.Use(async (context, next) =>
                    {
                        observeRequest?.Invoke(context);
                        await next().ConfigureAwait(false);
                    }).UseCors("AllowAll").UseEstServer(
                        enrollPolicy: EstPolicy(),
                        reEnrollPolicy: EstPolicy(),
                        serverKeyGenPolicy: EstPolicy())
                    .Use(async (context, next) =>
                    {
                        if (context.Request.Path == "/non-est-probe")
                        {
                            await context.Response.WriteAsync(
                                context.User.Identity?.IsAuthenticated == true ? "authenticated" : "unauthenticated")
                                .ConfigureAwait(false);
                            return;
                        }

                        await next().ConfigureAwait(false);
                    }))
                .ConfigureKestrel(k =>
                {
                    k.AddServerHeader = false;
                    k.ConfigureEndpointDefaults(d => { d.Protocols = HttpProtocols.Http1AndHttp2; });
                    k.ConfigureHttpsDefaults(d =>
                    {
                        d.ServerCertificate = webCert;
                        d.ClientCertificateMode = ClientCertificateMode.AllowCertificate;
                        d.SslProtocols = SslProtocols.Tls12 | SslProtocols.Tls13;
                        d.AllowAnyClientCertificate();
                        d.CheckCertificateRevocation = false;
                    });
                });
        });

        return webBuilder;
    }

    /// <summary>Token, certificate or - where users are configured - user name and password, as certserver wires it.</summary>
    private static AuthorizationPolicy EstPolicy() =>
        new AuthorizationPolicyBuilder()
            .AddAuthenticationSchemes(
                JwtBearerDefaults.AuthenticationScheme,
                CertificateAuthenticationDefaults.AuthenticationScheme,
                EstBasicAuthenticationDefaults.AuthenticationScheme)
            .RequireAuthenticatedUser()
            .Build();

    [When(
        """^a client submits a valid (.+?) certificate signing request \(CSR\) using the "(.+?)" certificate profile$""")]
    public async Task WhenAClientSubmitsAValidCertificateSigningRequestCsrUsingTheCertificateProfile(
        string profile,
        string profileName)
    {
        AsymmetricAlgorithm key = null!;
        switch (profile.ToLowerInvariant())
        {
            case "rsa":
                var rsa = RSA.Create();
                key = rsa;
                _context["privateKey"] = rsa.ExportRSAPrivateKey();
                _context["publicKey"] = key.ExportSubjectPublicKeyInfo();
                _context["certificate"] = await GetCertificate(rsa).ConfigureAwait(false);
                break;
            case "ecdsa":
                var ecDsa = ECDsa.Create();
                key = ecDsa;
                _context["privateKey"] = ecDsa.ExportECPrivateKey();
                _context["publicKey"] = key.ExportSubjectPublicKeyInfo();
                _context["certificate"] = await GetCertificate(ecDsa).ConfigureAwait(false);
                break;
        }

        var client = new EstClient(
            new Uri("https://localhost/"),
            options: null,
            profileName: profile.ToLowerInvariant(),
            messageHandler: new TestMessageHandler(_server, _context["certificate"] as X509Certificate2));
        var (_, cert) = await client.Enroll(
            new X500DistinguishedName("CN=Test, OU=Test Department"),
            key,
            X509KeyUsageFlags.DigitalSignature | X509KeyUsageFlags.DataEncipherment,
            certificate: _context["certificate"] as X509Certificate2
        ).ConfigureAwait(false);
        _context["enrolledCertificate"] = cert;
    }

    [When(
        """^a client submits a valid (.+?) certificate signing request \(CSR\) containing a SAN URI using the "(.+?)" certificate profile$""")]
    public async Task WhenAClientSubmitsAValidCsrContainingASanUriUsingTheCertificateProfile(
        string profile,
        string profileName)
    {
        // Mirrors the real-world case of a urn:uuid SAN entry that must survive simpleenroll.
        var (request, clientCertificate) = await CreateSanUriRequestAsync(profile).ConfigureAwait(false);
        var (_, cert) = await SubmitSimpleEnrollAsync(request, profile.ToLowerInvariant(), clientCertificate).ConfigureAwait(false);
        _context["enrolledCertificate"] = cert;
    }

    [When(
        """^a client submits a valid (.+?) CSR containing a SAN URI encoded as (.+?) using the "(.+?)" certificate profile$""")]
    public async Task WhenAClientSubmitsAValidCsrContainingASanUriEncodedAs(
        string profile,
        string encoding,
        string profileName)
    {
        var (request, clientCertificate) = await CreateSanUriRequestAsync(profile).ConfigureAwait(false);
        var base64 = request.ToPkcs10Base64();
        var body = encoding switch
        {
            // RFC 8951 §3.1: CR, LF, space and tab inside base64 content are to be tolerated.
            "base64 with line breaks" => string.Join("\r\n", base64.Chunk(64).Select(c => new string(c))),
            "base64 with spaces" => string.Join(" ", base64.Chunk(16).Select(c => new string(c))),
            "PEM" => request.ToPkcs10Pem(),
            _ => throw new ArgumentOutOfRangeException(nameof(encoding), encoding, null)
        };

        var (error, cert) = await SubmitSimpleEnrollAsync(request, profileName, clientCertificate, body)
            .ConfigureAwait(false);
        Assert.True(error == null, error);
        _context["enrolledCertificate"] = cert;
    }

    [When(
        "^a client requests server-side key generation with a (.+?) CSR for a (\\d+) key containing a SAN URI and key usage$")]
    public async Task WhenAClientRequestsServerSideKeyGeneration(string profile, int size)
    {
        AsymmetricAlgorithm csrKey = profile switch
        {
            "rsa" => RSA.Create(size),
            "ecdsa" => ECDsa.Create(size switch
            {
                256 => ECCurve.NamedCurves.nistP256,
                384 => ECCurve.NamedCurves.nistP384,
                521 => ECCurve.NamedCurves.nistP521,
                _ => throw new ArgumentOutOfRangeException(nameof(size), size, null)
            }),
            _ => throw new ArgumentOutOfRangeException(nameof(profile), profile, null)
        };
        var (request, clientCertificate) = await CreateSanUriRequestAsync(profile, csrKey).ConfigureAwait(false);

        using var handler = new TestMessageHandler(_server, clientCertificate);
        // ReSharper disable once ShortLivedHttpClient
        using var httpClient = new HttpClient(handler);
        var response = await httpClient.PostAsync(
            new Uri($"https://localhost/.well-known/est/{profile}/serverkeygen"),
            new StringContent(request.ToPkcs10Base64(), Encoding.UTF8, "application/pkcs10")).ConfigureAwait(false);
        Assert.True(response.IsSuccessStatusCode, await response.Content.ReadAsStringAsync().ConfigureAwait(false));

        var boundary = response.Content.Headers.ContentType!.Parameters
            .Single(p => p.Name.Equals("boundary", StringComparison.OrdinalIgnoreCase)).Value!.Trim('"');
        var reader = new MultipartReader(boundary,
            await response.Content.ReadAsStreamAsync().ConfigureAwait(false));
        var parts = new List<(MediaTypeHeaderValue ContentType, string Body)>();
        while (await reader.ReadNextSectionAsync().ConfigureAwait(false) is { } section)
        {
            using var sectionReader = new StreamReader(section.Body);
            parts.Add((MediaTypeHeaderValue.Parse(section.ContentType!),
                await sectionReader.ReadToEndAsync().ConfigureAwait(false)));
        }

        Assert.Equal(2, parts.Count);
        _context["serverKeyPart"] = parts[0];
        _context["certificatePart"] = parts[1];
    }

    [Then("^the server-generated key is a (.+?) key of size (\\d+)$")]
    public void ThenTheServerGeneratedKeyIsOfSize(string profile, int size)
    {
        var (contentType, body) = ((MediaTypeHeaderValue, string))_context["serverKeyPart"]!;
        Assert.Equal("application/pkcs8", contentType.MediaType);
        var pkcs8 = Convert.FromBase64String(body);
        AsymmetricAlgorithm key = profile == "rsa" ? RSA.Create() : ECDsa.Create();
        switch (key)
        {
            case RSA rsa:
                rsa.ImportPkcs8PrivateKey(pkcs8, out _);
                break;
            case ECDsa ecdsa:
                ecdsa.ImportPkcs8PrivateKey(pkcs8, out _);
                break;
        }

        Assert.Equal(size, key.KeySize);
        _context["serverGeneratedKey"] = key;
    }

    [Then("the certificate part is a certs-only response containing only the issued certificate")]
    public void ThenTheCertificatePartIsACertsOnlyResponse()
    {
        var (contentType, body) = ((MediaTypeHeaderValue, string))_context["certificatePart"]!;
        Assert.Equal("application/pkcs7-mime", contentType.MediaType);
        Assert.Equal("certs-only", contentType.Parameters
            .Single(p => p.Name.Equals("smime-type", StringComparison.OrdinalIgnoreCase)).Value?.Trim('"'));

        var contentInfo = new CmsContentInfo(new AsnReader(Convert.FromBase64String(body), AsnEncodingRules.DER));
        Assert.Equal(Oids.Pkcs7Signed, contentInfo.ContentType.Value);
        var signedData = new SignedData(new AsnReader(contentInfo.EncodedContent, AsnEncodingRules.DER));
        var certificates = new X509Certificate2Collection(signedData.Certificates ?? []);
        Assert.Single(certificates);
        _context["enrolledCertificate"] = certificates;
    }

    [Then("the issued certificate belongs to the server-generated key")]
    public void ThenTheIssuedCertificateBelongsToTheServerGeneratedKey()
    {
        var certificates = (X509Certificate2Collection)_context["enrolledCertificate"]!;
        var key = (AsymmetricAlgorithm)_context["serverGeneratedKey"]!;
        Assert.Equal(key.ExportSubjectPublicKeyInfo(), certificates[0].PublicKey.ExportSubjectPublicKeyInfo());
    }

    [Then("the response contains only the issued certificate")]
    public void ThenTheResponseContainsOnlyTheIssuedCertificate()
    {
        var certificates = (X509Certificate2Collection)_context["enrolledCertificate"]!;
        Assert.Single(certificates);
        Assert.DoesNotContain(certificates[0].Extensions.OfType<X509BasicConstraintsExtension>(),
            constraints => constraints.CertificateAuthority);
    }

    private async Task<(CertificateRequest Request, X509Certificate2 ClientCertificate)> CreateSanUriRequestAsync(
        string profile,
        AsymmetricAlgorithm? key = null)
    {
        var sanUri = new Uri($"urn:uuid:{Guid.NewGuid()}");
        _context["requestedSanUri"] = sanUri;
        var sanBuilder = new SubjectAlternativeNameBuilder();
        sanBuilder.AddUri(sanUri);

        var subjectName = new X500DistinguishedName("CN=Test, OU=Test Department");
        CertificateRequest request;
        X509Certificate2 clientCertificate;
        switch (profile.ToLowerInvariant())
        {
            case "rsa":
                var rsa = key as RSA ?? RSA.Create();
                clientCertificate = await GetCertificate(rsa).ConfigureAwait(false);
                request = new CertificateRequest(subjectName, rsa, HashAlgorithmName.SHA256, RSASignaturePadding.Pss);
                break;
            case "ecdsa":
                var ecDsa = key as ECDsa ?? ECDsa.Create();
                clientCertificate = await GetCertificate(ecDsa).ConfigureAwait(false);
                request = new CertificateRequest(subjectName, ecDsa, HashAlgorithmName.SHA256);
                break;
            default:
                throw new ArgumentOutOfRangeException(nameof(profile), profile, null);
        }

        request.CertificateExtensions.Add(new X509BasicConstraintsExtension(false, false, 0, false));
        request.CertificateExtensions.Add(new X509KeyUsageExtension(
            X509KeyUsageFlags.DigitalSignature | X509KeyUsageFlags.DataEncipherment, false));
        request.CertificateExtensions.Add(sanBuilder.Build());

        var (_, cert) = await SubmitSimpleEnrollAsync(request, profile.ToLowerInvariant(), clientCertificate)
            .ConfigureAwait(false);
        _context["enrolledCertificate"] = cert;
        return (request, clientCertificate);
    }

    private async Task<(string? Error, X509Certificate2Collection? Certificates)> SubmitSimpleEnrollAsync(
        CertificateRequest request,
        string profileName,
        X509Certificate2 clientCertificate,
        string? body = null)
    {
        using var handler = new TestMessageHandler(_server, clientCertificate);
        // ReSharper disable once ShortLivedHttpClient
        using var httpClient = new HttpClient(handler);
        var requestMessage = new HttpRequestMessage
        {
            Method = HttpMethod.Post,
            RequestUri = new Uri($"https://localhost/.well-known/est/{profileName}/simpleenroll"),
            Content = new StringContent(body ?? request.ToPkcs10Base64(), Encoding.UTF8, "application/pkcs10")
        };
        requestMessage.Headers.TransferEncoding.Add(new TransferCodingHeaderValue("base64"));

        var response = await httpClient.SendAsync(requestMessage).ConfigureAwait(false);
        if (!response.IsSuccessStatusCode)
        {
            return (await response.Content.ReadAsStringAsync().ConfigureAwait(false), null);
        }

        var b64 = await response.Content.ReadAsStringAsync().ConfigureAwait(false);
        var bytes = b64.Base64DecodeBytes();
        var reader = new AsnReader(bytes, AsnEncodingRules.DER);
        var contentInfo = new CmsContentInfo(reader);
        if (contentInfo.ContentType.Value != Oids.Pkcs7Signed)
        {
            throw new InvalidOperationException("Expected signed data from server");
        }

        reader = new AsnReader(contentInfo.EncodedContent, AsnEncodingRules.DER);
        var signedData = new SignedData(reader);
        return (null, new X509Certificate2Collection(signedData.Certificates ?? []));
    }

    [When(@"^an unauthenticated client submits a valid (.+?) certificate signing request \(CSR\)$")]
    public async Task WhenAnUnauthenticatedClientSubmitsAValidRsaCertificateSigningRequestCsr(string profile)
    {
        using var rsa = RSA.Create();
        var c = await GetCertificate(rsa).ConfigureAwait(false);
        var client = new EstClient(
            new Uri("https://localhost/"),
            options: null,
            messageHandler: _server.CreateHandler(),
            profileName: profile);
        var (error, cert) = await client.Enroll(
            new X500DistinguishedName("CN=Test, OU=Test Department"),
            rsa,
            X509KeyUsageFlags.DigitalSignature | X509KeyUsageFlags.DataEncipherment,
            certificate: c
        ).ConfigureAwait(false);
        _context["errorMessage"] = error;
        _context["enrolledCertificate"] = cert;
    }

    [When("a client submits an invalid CSR")]
    public async Task WhenAClientSubmitsAnInvalidCsr()
    {
        using var handler = _server.CreateHandler();
        using var rsa = ECDsa.Create();
        var c = await GetCertificate(rsa).ConfigureAwait(false);
        var client = new EstClient(
            new Uri("https://localhost/"),
            options: null,
            messageHandler: new TestMessageHandler(_server, c));
        var (error, cert) = await client.Enroll(
            new X500DistinguishedName(""),
            rsa,
            X509KeyUsageFlags.DigitalSignature | X509KeyUsageFlags.DataEncipherment,
            certificate: c
        ).ConfigureAwait(false);
        _context["errorMessage"] = error;
        _context["enrolledCertificate"] = cert;
    }

    [When("^an authenticated client requests the server attributes for the (.+?) certificate profile$")]
    public async Task WhenAnAuthenticatedClientRequestsTheServerAttributes(string profile)
    {
        var client = new EstClient(
            new Uri("https://localhost/"),
            options: null,
            messageHandler: _server.CreateHandler(),
            profileName: profile);
        var attributes = await client.GetCsrAttributes(
            new AuthenticationHeaderValue("Bearer", "valid-jwt")).ConfigureAwait(false);

        Assert.NotNull(attributes);
        _context["csrAttributes"] = attributes;
    }

    [When("the server returns a signed certificate")]
    [Then("the server returns a signed certificate")]
    public void ThenTheServerReturnsASignedCertificate()
    {
        Assert.NotNull(_context["enrolledCertificate"]);
    }

    [Then("the issued certificate contains the key usage extension requested in the CSR")]
    public void ThenTheIssuedCertificateContainsTheKeyUsageExtensionRequestedInTheCsr()
    {
        var certificates = Assert.IsType<X509Certificate2Collection>(_context["enrolledCertificate"]);
        var keyUsage = certificates[0].Extensions.OfType<X509KeyUsageExtension>().SingleOrDefault();

        Assert.NotNull(keyUsage);
        Assert.Equal(
            X509KeyUsageFlags.DigitalSignature | X509KeyUsageFlags.DataEncipherment,
            keyUsage.KeyUsages);
    }

    [Then("the issued certificate contains the SAN URI requested in the CSR")]
    public void ThenTheIssuedCertificateContainsTheSanUriRequestedInTheCsr()
    {
        var certificates = Assert.IsType<X509Certificate2Collection>(_context["enrolledCertificate"]);
        var requestedSanUri = Assert.IsType<Uri>(_context["requestedSanUri"]);

        var sanExtension = certificates[0].Extensions.SingleOrDefault(ext => ext.Oid?.Value == "2.5.29.17");
        Assert.NotNull(sanExtension);

        var sanUris = new GeneralNames(sanExtension.RawData).Names
            .Where(name => name.Type == GeneralName.GeneralNameType.UniformResourceIdentifier)
            .Select(name => ((AsnString)name.Value).Value)
            .ToArray();

        Assert.Contains(requestedSanUri.ToString(), sanUris);
    }

    [When("the issued certificate is revoked")]
    public async Task WhenTheIssuedCertificateIsRevoked()
    {
        var issued = ((X509Certificate2Collection)_context["enrolledCertificate"]!)[0];
        var ca = _server.Services.GetRequiredService<ICertificateAuthority>();
        var store = _server.Services.GetRequiredService<IStoreCertificates>();
        var issuingProfile = await store.GetIssuingProfile(issued.Thumbprint, TestContext.Current.CancellationToken);
        Assert.NotNull(issuingProfile);
        Assert.True(await ca.RevokeCertificate(issued.SerialNumber, issuingProfile, X509RevocationReason.KeyCompromise)
            .ConfigureAwait(false));
    }

    [When("^the (.+) client uses the previously issued certificate for re-enrollment$")]
    public async Task WhenTheClientUsesThePreviouslyIssuedCertificateForReEnrollment(string keytype)
    {
        var cert = (X509Certificate2Collection)_context["enrolledCertificate"]!;
        var client = new EstClient(
            new Uri("https://localhost/"),
            options: null,
            profileName: keytype.ToLowerInvariant(),
            messageHandler: new TestMessageHandler(_server, cert[0]));
        var privateKey = (byte[])_context["privateKey"]!;
        var publicKey = (byte[])_context["publicKey"]!;
        switch (keytype)
        {
            case "RSA":
                {
                    using var rsa = RSA.Create();
                    rsa.ImportSubjectPublicKeyInfo(publicKey, out _);
                    rsa.ImportRSAPrivateKey(privateKey, out _);
                    var (error, c) = await client.ReEnroll(rsa, cert[0]).ConfigureAwait(false);
                    _context["errorMessage"] = error;
                    cert = c;
                    break;
                }
            case "ECDsa":
                {
                    using var ecdsa = ECDsa.Create();
                    ecdsa.ImportSubjectPublicKeyInfo(publicKey, out _);
                    ecdsa.ImportECPrivateKey(privateKey, out _);
                    var (error, c) = await client.ReEnroll(ecdsa, cert[0]).ConfigureAwait(false);
                    _context["errorMessage"] = error;
                    cert = c;
                    break;
                }
            default:
                throw new InvalidOperationException($"Unknown key type: {keytype}");
        }

        _context["enrolledCertificate"] = cert;
    }

    [When("""^a client authenticated as "([^"]+)" requests a ([a-z]+) certificate for the subject "([^"]+)"$""")]
    public async Task WhenAClientAuthenticatedAsRequestsACertificateForTheSubject(
        string clientSubject,
        string profile,
        string requestedSubject)
    {
        AsymmetricAlgorithm key = profile.ToLowerInvariant() == "rsa" ? RSA.Create() : ECDsa.Create();
        var clientCertificate = await GetCertificate(key).ConfigureAwait(false);
        Assert.Equal(clientSubject, clientCertificate.Subject);

        var request = key switch
        {
            RSA rsa => new CertificateRequest(requestedSubject, rsa, HashAlgorithmName.SHA256, RSASignaturePadding.Pss),
            ECDsa ecDsa => new CertificateRequest(requestedSubject, ecDsa, HashAlgorithmName.SHA256),
            _ => throw new ArgumentOutOfRangeException(nameof(profile), profile, null)
        };
        request.CertificateExtensions.Add(new X509KeyUsageExtension(X509KeyUsageFlags.DigitalSignature, false));

        var (error, cert) = await SubmitSimpleEnrollAsync(request, profile.ToLowerInvariant(), clientCertificate)
            .ConfigureAwait(false);
        _context["errorMessage"] = error;
        _context["enrolledCertificate"] = cert;
    }

    [When("""^a client authenticated as "([^"]+)" requests a ([a-z]+) certificate for the subject "([^"]+)" with the (rfc822Name|user principal name) "([^"]+)"$""")]
    public async Task WhenAClientAuthenticatedAsRequestsACertificateWithTheSan(
        string clientSubject,
        string profile,
        string requestedSubject,
        string sanKind,
        string sanValue)
    {
        AsymmetricAlgorithm key = profile.ToLowerInvariant() == "rsa" ? RSA.Create() : ECDsa.Create();
        var clientCertificate = await GetCertificate(key).ConfigureAwait(false);
        Assert.Equal(clientSubject, clientCertificate.Subject);

        var request = key switch
        {
            RSA rsa => new CertificateRequest(requestedSubject, rsa, HashAlgorithmName.SHA256, RSASignaturePadding.Pss),
            ECDsa ecDsa => new CertificateRequest(requestedSubject, ecDsa, HashAlgorithmName.SHA256),
            _ => throw new ArgumentOutOfRangeException(nameof(profile), profile, null)
        };
        var san = new SubjectAlternativeNameBuilder();
        if (sanKind == "rfc822Name")
        {
            san.AddEmailAddress(sanValue);
        }
        else
        {
            san.AddUserPrincipalName(sanValue);
        }

        request.CertificateExtensions.Add(san.Build());
        request.CertificateExtensions.Add(new X509KeyUsageExtension(X509KeyUsageFlags.DigitalSignature, false));

        var (error, cert) = await SubmitSimpleEnrollAsync(request, profile.ToLowerInvariant(), clientCertificate)
            .ConfigureAwait(false);
        _context["errorMessage"] = error;
        _context["enrolledCertificate"] = cert;
    }

    [When("the client re-enrolls the issued certificate with the same subject and subject alternative name")]
    public async Task WhenTheClientReEnrollsTheIssuedCertificateWithTheSameSubjectAndSan()
    {
        var current = ((X509Certificate2Collection)_context["enrolledCertificate"]!)[0];
        // A new key (rekeying), the same subject and the same SAN - RFC 7030 §4.2.2.
        var profile = current.GetRSAPublicKey() is not null ? "rsa" : "ecdsa";
        AsymmetricAlgorithm key = profile == "rsa" ? RSA.Create() : ECDsa.Create();
        var request = key switch
        {
            RSA rsa => new CertificateRequest(current.SubjectName, rsa, HashAlgorithmName.SHA256, RSASignaturePadding.Pss),
            ECDsa ecDsa => new CertificateRequest(current.SubjectName, ecDsa, HashAlgorithmName.SHA256),
            _ => throw new InvalidOperationException()
        };
        foreach (var extension in current.Extensions.Where(e => e.Oid?.Value == Oids.SubjectAltName))
        {
            request.CertificateExtensions.Add(new X509Extension(extension.Oid!, extension.RawData, extension.Critical));
        }

        using var handler = new TestMessageHandler(_server, current);
        using var httpClient = new HttpClient(handler);
        var message = new HttpRequestMessage
        {
            Method = HttpMethod.Post,
            RequestUri = new Uri($"https://localhost/.well-known/est/{profile}/simplereenroll"),
            Content = new StringContent(request.ToPkcs10Base64(), Encoding.UTF8, "application/pkcs10")
        };
        var response = await httpClient.SendAsync(message).ConfigureAwait(false);
        if (!response.IsSuccessStatusCode)
        {
            _context["errorMessage"] = await response.Content.ReadAsStringAsync().ConfigureAwait(false);
            _context["enrolledCertificate"] = null;
            return;
        }

        var bytes = (await response.Content.ReadAsStringAsync().ConfigureAwait(false)).Base64DecodeBytes();
        var contentInfo = new CmsContentInfo(new AsnReader(bytes, AsnEncodingRules.DER));
        var signedData = new SignedData(new AsnReader(contentInfo.EncodedContent, AsnEncodingRules.DER));
        _context["errorMessage"] = null;
        _context["enrolledCertificate"] = new X509Certificate2Collection(signedData.Certificates ?? []);
    }

    [Then("the server should return an error message indicating the reason for the failure")]
    public void ThenTheServerShouldReturnAnErrorMessageIndicatingTheReasonForTheFailure()
    {
        Assert.NotNull(_context["errorMessage"]);
        Assert.Null(_context["enrolledCertificate"]);
    }

    [When("^a client requests the CA certificates for the \"(.+?)\" certificate profile$")]
    public async Task WhenAClientRequestsTheCaCertificates(string profileName)
    {
        var client = new EstClient(
            new Uri("https://localhost/"),
            options: null,
            messageHandler: _server.CreateHandler(),
            profileName: profileName);
        var certs = await client.ServerCertificates().ConfigureAwait(false);
        _context["certificates"] = certs;
    }

    [Then("the server should return the CA certificates in the correct format")]
    public void ThenTheServerShouldReturnTheCaCertificatesInTheCorrectFormat()
    {
        Assert.IsType<X509Certificate2Collection>(_context["certificates"]);
        Assert.Single((X509Certificate2Collection)_context["certificates"]);
    }

    [Then("the server should return the server attributes in the correct format")]
    public void ThenTheServerShouldReturnTheServerAttributesInTheCorrectFormat()
    {
        Assert.IsType<CertificateSigningRequestTemplate>(_context["csrAttributes"]);
    }
}
