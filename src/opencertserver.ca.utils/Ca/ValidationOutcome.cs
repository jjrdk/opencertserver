namespace OpenCertServer.Ca.Utils.Ca;

/// <summary>
/// The outcome of a single <see cref="IValidateCertificateRequests"/>.
/// </summary>
public enum ValidationOutcome
{
    /// <summary>The request passed this validator.</summary>
    Passed = 0,

    /// <summary>The request is rejected and should not be issued.</summary>
    Rejected = 1,

    /// <summary>The request is not invalid but cannot be issued unconditionally — it needs human approval (T04).</summary>
    NeedsApproval = 2,
}