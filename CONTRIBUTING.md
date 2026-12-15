# Contributing to *jellyfin-plugin-seerr-proxy*

Issues and pull requests are welcome!

## Getting Started

1. Fork the repository
2. Create a feature branch from `main`
3. Make your changes
4. Submit a pull request

## Building

```bash
dotnet build --configuration Release
```

## Testing

Run tests locally before opening a PR. The test project lives outside the plugin
project's directory so that `dotnet build` at the repository root still resolves to the
plugin alone, so give it an explicit path:

```bash
dotnet test tests/Jellyfin.Plugin.SeerrProxy.Tests --configuration Release
```

Anything under [Security/](Security/) is covered by tests, and should stay that way —
see [docs/SECURITY.md](docs/SECURITY.md) for the invariants those tests exist to protect.

## Fuzzing

The fuzz tests feed the allowlist, the identity stripping, the log sanitizer, the operator
secret and the whole proxy pipeline thousands of hostile variations, each checked against
the promise in `docs/SECURITY.md`. A plain `dotnet test` runs 64 inputs per test; the
**Fuzz** workflow runs 2,000, and 10,000 weekly. To run or replay a campaign:

```bash
FUZZ_SEED=7331 FUZZ_ITERATIONS=2000 dotnet test tests/Jellyfin.Plugin.SeerrProxy.Tests \
  --configuration Release --filter 'Category=Fuzz'
```

A failure writes the input, seed and iteration to `artifacts/fuzz/<target>.json` (or
`FUZZ_ARTIFACTS`), and the workflow keeps them as an artifact. Fix the check, then add the
input as a unit test beside the others it belongs with.

## Coverage

The coverage badge in the README is a **manually updated** number, measured the same way
as the sibling [`jellyfin-plugin-session-provisioning`](https://github.com/voc0der/jellyfin-plugin-session-provisioning)
repository: coverlet's raw overall line rate, with no exclusions and no filtering. Refresh
it in the same commit as any change that moves it meaningfully.

Lint fails when line coverage from its Release run is below **98.5%** (`coverage-minimum` in
`.github/workflows/lint.yml`), counted without rounding.

`coverlet.collector` is already referenced by the test project, so no extra tooling is
needed:

```bash
dotnet test tests/Jellyfin.Plugin.SeerrProxy.Tests \
  --configuration Release \
  --collect:"XPlat Code Coverage" \
  --results-directory /tmp/seerr-proxy-coverage
```

That writes `coverage.cobertura.xml` under a GUID-named subdirectory. The badge number is
the top-level `line-rate` attribute of that file, as a percentage, rounded to the nearest
whole number:

```bash
python3 - <<'EOF'
import glob, xml.etree.ElementTree as ET
report = glob.glob("/tmp/seerr-proxy-coverage/**/coverage.cobertura.xml", recursive=True)[0]
root = ET.parse(report).getroot()
rate = float(root.get("line-rate")) * 100
print("line-rate %.2f%% (%s/%s lines) -> badge %d%%" % (
    rate, root.get("lines-covered"), root.get("lines-valid"), round(rate)))
EOF
```

Then update the badge URL in [README.md](README.md), keeping the shields.io colour honest
(`red` under 40, `orange` under 60, `yellow` under 75, `yellowgreen` under 85, `green`
under 95, `brightgreen` at or above 95).

### What the number does and does not say

Two caveats worth knowing before reading it as a quality signal.

It counts **generated code**. The `[GeneratedRegex]` partial methods in
[Security/ApiAllowlist.cs](Security/ApiAllowlist.cs) and
[Security/LogSanitizer.cs](Security/LogSanitizer.cs) expand into a few hundred lines of
generated matcher under `obj/`, which the tests exercise heavily. Excluding it would
*lower* this repository's figure, not raise it. It is left in because the reference
repository leaves it in, and a badge comparable across the two is worth more than a badge
that is arguably purer.

It counts **model boilerplate alongside logic**. Property getters on the response types
score the same as a gate. Read the per-file breakdown, not just the headline: every type
under [Security/](Security/), plus [Seerr/SeerrUriBuilder.cs](Seerr/SeerrUriBuilder.cs) and
[PluginServiceRegistrator.cs](PluginServiceRegistrator.cs), sits at 100%, and those are the
pieces carrying the security argument in [docs/SECURITY.md](docs/SECURITY.md).

### Testing the controller and the client

Both need faking, and the patterns are already in the suite — copy them rather than
inventing a third approach.

`SeerrProxyController` reads configuration through the static `Plugin.Instance`, so
[PluginTestHost](tests/Jellyfin.Plugin.SeerrProxy.Tests/PluginTestHost.cs) stands a plugin
up by answering `IXmlSerializer.DeserializeFromFile` with the configuration under test —
no disk, no `UpdateConfiguration` write-back. Because `Plugin.Instance` is process-wide,
every test class that constructs a plugin must join the `PluginInstance` xUnit collection
so they cannot run concurrently.

Jellyfin's `AuthorizationInfo.UserId` is computed as `User?.Id ?? Guid.Empty` and has no
setter, so presenting an authenticated user means attaching a real
`Jellyfin.Database.Implementations.Entities.User`. Leaving `User` null and setting
`IsApiKey` is how you simulate an API-key caller — the case that must never be able to
proxy.

`SeerrClient` is driven through a stub `HttpMessageHandler`
([SeerrClientTests](tests/Jellyfin.Plugin.SeerrProxy.Tests/SeerrClientTests.cs)) that
records what left the process. Request content has to be captured inside the handler:
`SeerrClient` disposes the request as soon as the call returns.

## Plugin GUID Safety

Before the first release, and any time plugin metadata changes, verify that the plugin GUID is consistent and not already used by a known catalog:

Lint and every release run the shared check. To run it yourself, with
[voc0der/jellyfin-plugins](https://github.com/voc0der/jellyfin-plugins) checked out beside this repository:

```bash
GUID_FILES="Plugin.cs Configuration/configPage.html" \
  ../jellyfin-plugins/plugin-ci/check-guid.sh --remote
```

Do not copy GUIDs from Jellyfin's plugin template or from another plugin repository.

## Linting

Run lint checks locally before opening a PR:

```bash
dotnet format whitespace --verify-no-changes
dotnet format style --verify-no-changes --severity warn
```

## Reporting Issues

- Search existing issues before opening a new one
- Include Jellyfin version, plugin version, and relevant logs
- Include Seerr version and whether the Jellyfin user is linked in Seerr

## Rules

- Keep branches, commits, and PRs focused. Do not mix unrelated local changes into the same PR.
- Use semantic names by default.

## Naming

- Branches: `fix/<scope>-<summary>`, `feat/<scope>-<summary>`, `refactor/<scope>-<summary>`
- Commits: `fix(scope): summary`, `feat(scope): summary`, `refactor(scope): summary`
- PR titles: `fix(scope): summary`, `feat(scope): summary`, `refactor(scope): summary`

## Pull Requests

- Keep changes focused and minimal
- Test against a running Jellyfin instance before submitting
- Describe what your PR changes and why
- Merging to `main` does not publish anything by itself. Add the `release` label before merging to cut a new tag and release; unlabelled changes go out with the next labelled merge

## Release Metadata

- `manifest.json` is updated by the release workflow when a new version is published.

## CI

The workflows in `.github/workflows` call the shared plugin workflows in
[voc0der/jellyfin-plugins](https://github.com/voc0der/jellyfin-plugins/blob/main/plugin-ci/README.md),
which build, test, scan and release every plugin in the catalogue the same way. This repository
supplies their inputs, and `build.sh`, which runs the tests, builds the plugin and packages the
installable archive into `artifacts/`:

```bash
./build.sh                  # versioned as the project file says
VERSION=1.0.0.1 ./build.sh  # what a release does
```

Every pull request's **Build and Release** run keeps a develop build as an artifact, versioned
`0.0.0.<pull request>` so it can never outrank a release, for trying it on a server before it
merges. `<JellyfinTargetAbi>` is the Jellyfin ABI the archive and the catalogue declare; revisit
it whenever the Jellyfin packages move.

## Disclose AI/LLM Usage

- In all PR's please disclose to what extent if any AI helped in the solution.