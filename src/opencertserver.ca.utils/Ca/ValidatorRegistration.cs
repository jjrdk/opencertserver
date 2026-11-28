namespace OpenCertServer.Ca.Utils.Ca;

/// <summary>
/// A validator together with the phase and order the <see cref="ValidatorPipeline"/> should run it in, plus the
/// operator/config <c>name</c> used to bind per-validator settings (e.g. <c>Validators__&lt;Name&gt;__Enabled</c>).
/// </summary>
public sealed record ValidatorRegistration(
    string Name,
    ValidatorPhase Phase,
    int Order,
    IValidateCertificateRequests Validator);