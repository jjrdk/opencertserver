# opencertserver.build

The build and packaging automation for OpenCertServer, implemented as a
[Cake](https://cakebuild.net/) application on the [Frosting](https://cakebuild.net/docs/overview/frosting)
framework. Each task is a `FrostingTask` and is invoked from the command line; tasks declare
their ordering with `IsDependentOn`, so a single entry point runs the whole pipeline.

## Tasks

| Task | Runs after | Purpose |
|---|---|---|
| `Version` | — | Derives the build version with `GitVersion` (`GitVersion.Tool`). |
| `Clean` | `Version` | Removes build artifacts. |
| `Restore-Nuget-Packages` | `Clean` | `dotnet restore`. |
| `Build` | `Restore-Nuget-Packages` | Compiles the solution. |
| `Tests` | `Build` | Runs the test suites. |
| `Pack` | `Tests` | Produces the NuGet packages. |
| `Linux-Docker-Build` | `Pack` | Publishes the .NET 10 Linux server and builds the Docker image (`Cake.Docker`).
| `CLI Publish` | `Linux-Docker-Build` | Publishes the `opencert` CLI as trimmed, self-contained single-file binaries. |
| `Default` | `CLI Publish` | Runs the build, Linux image, and CLI publish chain. |

## Run

From the repository root, Frosting runs a task by its name as the last argument:

```sh
# Default pipeline (version, clean, restore, build, Docker, CLI publish):
dotnet run --project build/opencertserver.build -- Default

# Or run a single task (its dependencies run first):
dotnet run --project build/opencertserver.build -- Pack
dotnet run --project build/opencertserver.build -- Tests
```

`CLI Publish` emits one binary per runtime to `artifacts/publish/cli/{runtime}/`
(`linux-musl-x64`, `linux-x64`, `linux-arm64`, `osx-arm64`, `win-x64`, `win-x86`,
`win-arm64`), each published trimmed and self-contained as a single file with compression.

`Linux-Docker-Build` tags the image with `latest` and `<version>`. The current task does not emit framework-qualified or .NET 11 tags.

`Directory.Build.props` packs each project's own `README.md` at the package root
and sets `PackageReadmeFile` to identify it as the readme displayed on NuGet.org.
Including the file alone does not set the package's readme metadata.

## Dependencies

- `Cake.Frosting` — the task runner.
- `Cake.Docker` — the Linux Docker image build.
- `GitVersion.MsBuild` / `GitVersion.Tool` — semantic versioning. Frosting installs
  `GitVersion.Tool` 6.3.0 at host startup, and the Version task uses Cake's
  GitVersion API with `NoNormalize` and `CommitsSinceVersionSource`.
- `System.Security.Cryptography.Pkcs` — used by the packaging tasks.

The version is not hard-coded; it is read from Git history by `GitVersion`, so tag the
repository to control release versions.
For a `beta/<name>` branch, the build version is `<MajorMinorPatch>-<name>.<CommitsSinceVersionSource>`.
