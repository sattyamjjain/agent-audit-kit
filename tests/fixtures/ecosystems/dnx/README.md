# `dnx` launches of NuGet packages

.NET 10's `dnx` downloads a NuGet tool package and runs it, without installing
it. It is how NuGet.org tells a user to start an MCP server published there: the
"MCP Server" tab of a package prints a VS Code config such as

```json
{"servers": {"Contoso.SampleMcpServer": {"type": "stdio", "command": "dnx",
  "args": ["Contoso.SampleMcpServer@0.0.1-beta", "--yes"]}}}
```

(Microsoft Learn, "Quickstart - Create a minimal MCP server and publish to
NuGet", https://learn.microsoft.com/en-us/dotnet/ai/quickstarts/build-mcp-server,
updated 2026-11-26).

The grammar AAK reads is `dotnet tool exec`'s, which `dnx` runs
(https://learn.microsoft.com/en-us/dotnet/core/tools/dotnet-tool-exec, updated
2026-09-18), checked against dotnet/sdk at cb0e97eb (2026-12-03):

- `dnx <PACKAGE_NAME>[@<VERSION>] [options] [--] [<tool-arguments>...]`. The
  package is split at `@` and its first two parts read
  (`src/Cli/Microsoft.DotNet.Cli.Definitions/Common/CommonArguments.cs`).
- Options may come before or after the package, as NuGet.org's `--yes` does;
  everything after `--` is the tool's. Options taking a value: `--version`,
  `--source`, `--add-source`, `--configfile`, `-v|--verbosity`, and the
  synopsis's `-a|--arch` and `--framework`. Flags: `-y|--yes`, `--prerelease`,
  `--allow-roll-forward`, `--disable-parallel`, `--ignore-failed-sources`,
  `--no-cache`, `--no-http-cache`; `--interactive` takes an optional `true` or
  `false` (`Commands/Tool/ToolExecuteCommandDefinition.cs`, `ToolAppliedOption.cs`,
  `Common/NuGetRestoreOptions.cs`, `Common/CommonOptions.cs`).
- A bare version is exactly that release (`1.2.3` becomes `[1.2.3]`); a range
  (`[1.0,2.0)`) or a floating version (`1.*`) is a range. A version both after
  `@` and in `--version` is refused, and so is a version beside `--prerelease`;
  `--prerelease` alone floats to `*-*`
  (`src/Cli/dotnet/Commands/Tool/Install/VersionRangeUtilities.cs`).
- With no version, dnx first runs the version a local tool manifest
  (`.config/dotnet-tools.json`) names, when one lists the package
  (`src/Cli/dotnet/Commands/Tool/Execute/ToolExecuteCommand.cs`).

The packages are the NuGet records of the test feed (`tests/_ecosystem_feeds.py`):
`Modernial.UI.WinForm` 3.8.0.7 (MAL-2024-11509), `Microsoft.SemanticKernel.Core`
below 1.71.0 (GHSA-2ww3-72rp-wpp4) and `Newtonsoft.Json` below 13.0.1
(GHSA-5crp-9r3c-p9vr). None of them is an MCP server; the launches only carry
their names.

- `vulnerable/`: an unpinned launch of each listed package (AAK-MALICIOUS-RELEASE-002,
  AAK-KNOWN-VULN-003, standing AAK-SUPPLY-001 down), and launches pinned to a
  listed release, by `@` and by `--version`, and through `dotnet tool exec`
  (AAK-MALICIOUS-RELEASE-001, AAK-KNOWN-VULN-001).
- `negative/`: the same packages pinned outside the lists (`@3.8.0.8`, `@[1.71.0]`,
  `--version 1.71.0`, `@13.0.1`), and a launch dnx refuses because it names a
  version both ways, which runs nothing.
- `limitation/`: what the rules state they do not read. A NuGet range that admits
  no listed release (`@[4.0,5.0)`, `@[2.0,3.0)`) is still reported, a versionless
  launch is reported although `.config/dotnet-tools.json` pins the package, and
  AAK-SUPPLY-001 does not read `dotnet tool exec`.
