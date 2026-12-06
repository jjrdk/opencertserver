# opencertserver.tpm.tests

This project validates the TPM-backed key-storage and certificate integration used by OpenCertServer. It covers the components that provision and manage TPM-backed private keys while also exercising the required containerized TPM simulator setup.

## Functionality
- Verifies TPM-backed certificate and key workflows
- Starts the IBM TPM2 simulator container used by the tests
- Confirms integrations with the CA and certificate utilities remain correct

## Simulator lifecycle

Parallel feature contexts own independent simulator containers and share one image
build per test process. The image has a unique run tag, so parallel scenarios and
target-framework processes cannot replace or delete each other's image. Docker
still reuses cached build layers; Testcontainers' resource reaper cleans up the
run-owned image when the test process exits.

The lifecycle regression starts simulators concurrently, disposes one, and checks
that the surviving simulator and a newly started replacement can provision keys.
The tests require a Linux Docker daemon, including when .NET runs on Windows;
see [the test setup guide](../../docs/getting-started.md#run-the-tests).

## Dependencies
- `../../src/opencertserver.tpm/opencertserver.tpm.csproj`
- `../../src/opencertserver.ca/opencertserver.ca.csproj`
- `../../src/opencertserver.ca.utils/opencertserver.ca.utils.csproj`
- `Reqnroll.xUnit.v3`, `xunit.v3.mtp-v2`, and `Testcontainers`

This project is focused on hardware-backed key management and its compatibility with the core CA logic.
