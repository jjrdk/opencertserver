namespace OpenCertServer.Ca.Utils.Ca;

public interface IConfigureCa : IDisposable
{
    /// <summary>
    /// Gets the profiles for the CA.
    /// </summary>
    IStoreCaProfiles Profiles { get; }

    /// <summary>
    /// Gets the FIPS configuration for the CA.
    /// </summary>
    FipsConfig Fips { get; }

    /// <summary>
    /// Gets the configured OCSP responder URLs.
    /// </summary>
    string[] OcspUrls { get; }

    /// <summary>
    /// Gets the configured CRL distribution point URL templates. A template may contain the
    /// <see cref="ProfileToken"/> placeholder, which is replaced by the issuing profile name.
    /// </summary>
    string[] CrlUrls { get; }

    string[] CaIssuersUrls { get; }

    /// <summary>
    /// Gets a value indicating whether strict OCSP HTTP binding is enforced, including content-type validation for POST requests.
    /// </summary>
    bool StrictOcspHttpBinding { get; }

    /// <summary>
    /// Resolves the CRL distribution point URLs for the given profile by substituting
    /// <see cref="ProfileToken"/> with the URL-escaped profile name.
    /// </summary>
    /// <param name="profileName">The issuing profile name.</param>
    /// <returns>The profile-specific CRL URLs.</returns>
    string[] GetCrlUrls(string profileName);

    /// <summary>
    /// Ensures that CRL URLs are partitioned per profile. Every profile publishes a CRL scoped to the
    /// certificates it issued, so when more than one profile exists every configured CRL URL must contain
    /// <see cref="ProfileToken"/>; otherwise certificates from different profiles would point relying parties
    /// at the same distribution point while each profile's CRL only covers its own certificates.
    /// </summary>
    /// <param name="cancellationToken">The cancellation token.</param>
    /// <returns>A task that represents the asynchronous validation operation.</returns>
    Task ValidateCrlUrlsAsync(CancellationToken cancellationToken = default);
}
