namespace OpenCertServer.Ca.Utils.Ca;

/// <summary>
/// Validates proposed CA profile material before a rollover is committed.
/// </summary>
public interface IValidateCaProfileRollover
{
    /// <summary>
    /// Validates the proposed post-rollover profile.
    /// </summary>
    /// <param name="profile">The profile containing the proposed rollover material.</param>
    void Validate(CaProfile profile);
}
