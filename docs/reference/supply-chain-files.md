# Supply-chain files

[AAK-KNOWN-VULN-001](../rules/AAK-KNOWN-VULN-001.md) (published advisories) and
[AAK-MALICIOUS-RELEASE-001](../rules/AAK-MALICIOUS-RELEASE-001.md) (releases
published as malware) match the versions a project's files name against two
offline feeds that `aak update` builds from OSV's exports. This page lists the
files each registry is read from, what is read in them, and what is not. A scan
reads the files anywhere under the project root outside AAK's skip directories,
and never touches the network.

| Registry | Lockfiles (what resolved) | Manifests (what the build asks for) |
|---|---|---|
| PyPI | `uv.lock`, `poetry.lock`, `Pipfile.lock`; installed `*.dist-info` | `requirements*.txt`, `pyproject.toml`, `Pipfile`, MCP config launches |
| npm | `package-lock.json`, `npm-shrinkwrap.json`, `pnpm-lock.yaml`, `yarn.lock` (v1) | `package.json` (not its `scripts`), MCP config launches |
| crates.io | `Cargo.lock` (blocks with a `source` line) | not read |
| Go | not read (`go.sum` lists modules outside the build) | `go.mod` `require` lines, after its `replace` lines |
| Maven | `gradle.lockfile`, `gradle/dependency-locks/*.lockfile` | `pom.xml`, `build.gradle`, `build.gradle.kts`, `libs.versions.toml` |
| NuGet | `packages.lock.json` | `*.csproj`, `*.fsproj`, `*.vbproj`, `Directory.Packages.props`, `packages.config`, MCP config `dnx` launches |
| RubyGems | `Gemfile.lock` | not read (`Gemfile`) |
| Packagist | `composer.lock` | not read (`composer.json`) |
| Swift (OSV's `SwiftURL`) | `Package.resolved` (formats 1, 2 and 3; an Xcode project's or workspace's too) | not read (`Package.swift`) |

A lockfile finding says the file *resolves* a release. A manifest finding says
the file *requires* it: the version is what the build asks for, and conflict
resolution (Maven's nearest-wins, Gradle's highest-wins, NuGet's lowest
applicable version) may install another one. Where both exist, the lockfile is
the better witness.

## Maven

- `pom.xml`: every `<dependency>`, `<plugin>` and `<extension>` element, those
  under `<dependencyManagement>` and a plugin's own `<dependencies>` included,
  with its `groupId`, `artifactId` and `version`. A plugin without a `groupId`
  is `org.apache.maven.plugins`. `${name}` resolves against the same file's
  top-level `<properties>`, and `${project.version}`, `${project.groupId}`,
  `${project.parent.version}` and their `pom.` forms against the file's own
  coordinates (the parent's when it states none), at most 8 levels deep.
  XML comments are skipped; nothing outside the file is fetched.
- `build.gradle` and `build.gradle.kts`: string notation
  (`"group:artifact:version"`, a classifier or `@ext` allowed) and map notation
  (`group: 'g', name: 'a', version: 'v'`, or `=` in Kotlin), with `$name` and
  `${name}` resolved against an assignment in the same file
  (`ext.mcpVersion = '1.1.0'`, `val mcpLine = "0.18.2"`). Whole-line `//`
  comments and `/* */` blocks are skipped.
- `libs.versions.toml`: `[libraries]` entries written as `"g:a:v"`, or with
  `module` (or `group` and `name`) and `version` or `version.ref`, looked up
  in `[versions]`.
- `gradle.lockfile`: each `group:artifact:version=configurations` line;
  `empty=` and comments are skipped.

Not judged: a version range (`[1.0,2.0)`), a Gradle dynamic version (`1.+`,
`latest.release`), a property set in a parent POM, a BOM, `gradle.properties`
or on the command line, and a dependency with no version. Against the
malicious-release feed such a dependency still matches an entry that lists
every release of the package (a typosquat), as a range in a requirements file
does. A package OSV lists under another repository (an ecosystem of
`Maven:<url>`) is not matched.

## NuGet

- `*.csproj`, `*.fsproj`, `*.vbproj`: every `<PackageReference Include=...>`
  with a `Version` or `VersionOverride` attribute or child element; the override
  wins.
- `Directory.Packages.props`: `<PackageVersion>` and `<GlobalPackageReference>`.
  A project's versionless `PackageReference` takes its version from here, so the
  finding is on this file, where the version is written and changed, not
  repeated in every project.
- `packages.config`: every `<package id=... version=...>`.
- `packages.lock.json`: each target framework's (and runtime's) `resolved`
  version; a project reference has none and is skipped.

Not judged: a version range (`[12.0.1,13.0.0)`, `[12.0.3]`), a floating version
(`12.*`) and an MSBuild property (`$(NewtonsoftVersion)`).

### `dnx` launches

.NET 10's `dnx` fetches a NuGet tool package and runs it, and NuGet.org prints an
MCP server's config as a `dnx` launch:

```json
{"servers": {"Contoso.SampleMcpServer": {"type": "stdio", "command": "dnx",
  "args": ["Contoso.SampleMcpServer@0.0.1-beta", "--yes"]}}}
```

AAK reads it, and `dotnet tool exec` (the command `dnx` runs), with the grammar of
[`dotnet tool exec`](https://learn.microsoft.com/en-us/dotnet/core/tools/dotnet-tool-exec):
the first argument that is no option and no option's value is the package,
`Package` or `Package@version`; options may come before or after it, up to `--`;
`--version`, `--source`, `--add-source`, `--configfile`, `-v|--verbosity`,
`-a|--arch` and `--framework` take a value. A bare version is that one release, as
dnx reads it, and so are `--version 1.2.3` and `@[1.2.3]`; dnx refuses a launch
that names a version both ways, or beside `--prerelease`, so such a launch runs
nothing and is not judged.

| Launch | AAK-SUPPLY-001 | Feed rules |
|---|---|---|
| `dnx Some.Server@1.2.3 --yes` | pinned | AAK-MALICIOUS-RELEASE-001 and AAK-KNOWN-VULN-001 judge 1.2.3 |
| `dnx Some.Server --version 1.2.3` | pinned | as above |
| `dnx Some.Server --yes` | no version pin | AAK-MALICIOUS-RELEASE-002 and AAK-KNOWN-VULN-003, any release |
| `dnx Some.Server@1.*`, `@[1.0,2.0)`, `--prerelease` | not pinned | as above: a NuGet range is not read |
| `dotnet tool exec Some.Server` | not read | as above |

A launch with no version runs the version a local tool manifest
(`.config/dotnet-tools.json`) names when one lists the package; the manifest is
not read, so such a launch is still reported. `aak scan --include-user-config`
reads npx's and uv's caches, not the NuGet packages folder dnx runs a tool from
(`dotnet nuget locals global-packages --list` prints it).

AAK-MCP-007 gives each `dnx` launch the verdict AAK-SUPPLY-001 gives it and stands
down where AAK-SUPPLY-001 reports it; AAK-MCP-005 reports `dnx` as the command as it
reports `npx`, and AAK-MCP-006 reads neither `dnx` nor `dotnet` as a relative path.
Those three key on the command word, so `dotnet dnx` and `dotnet tool exec` are
not read by them.

An [MCP Registry](https://github.com/modelcontextprotocol/registry/blob/main/docs/reference/server-json/generic-server-json.md)
`server.json` package with `registryType` `nuget`, what the .NET MCP server
template writes to `.mcp/server.json`, is read as the launch VS Code builds from
it: `dnx <identifier>@<version> --yes`, then `--` before its `packageArguments`.
Both feeds judge that version, at any depth. A skill's `dnx` run is read by
AAK-SKILL-INSTALL-MALICIOUS-001 and -UNPINNED-002; a skill's `dotnet tool install`
or `dotnet add package` is not.

## RubyGems, Packagist and Swift

Only the lockfiles are read: a `Gemfile`, a `composer.json` and a `Package.swift`
state ranges, and their lockfiles say what was installed.

- `Gemfile.lock`: each gem in the `specs:` of a `GEM` section, four spaces in
  (`mcp (0.22.0)`), every `GEM` section when the lockfile names several sources.
  A platform after the version (`nokogiri (1.16.7-x86_64-linux)`) is dropped.
  The six-space lines under a gem are its own requirements and are not read, nor
  are `PLATFORMS`, `DEPENDENCIES` and `CHECKSUMS`.
- `composer.lock`: each package's `name` and `version`, in `packages` and
  `packages-dev` alike.
- `Package.resolved`: each pin's repository (`repositoryURL` in format 1,
  `location` in formats 2 and 3) and its `state`'s `version`. The repository is
  compared as OSV's `SwiftURL` names it: lower case, with no scheme, user, port,
  `www.`, trailing `/` or `.git`, so `git@github.com:apple/swift-nio.git` is
  `github.com/apple/swift-nio`.

Not judged: a gem from a `GIT` or `PATH` section (it comes from a repository or
a directory, not rubygems.org), a Composer development version (`dev-main`,
`2.7.x-dev`), a Swift pin to a branch or a revision (no version), and a Swift
version short of three numbers. Against the malicious-release feed such an
entry still matches an entry that lists every release of the package. A gem
name compares as written, a Packagist name and a Swift repository without case.

## Version order

Each registry's versions are compared in its own order, so a range in an
advisory means what it says:

| Registry | Order | Examples |
|---|---|---|
| PyPI | PEP 440 | `3.12.0rc0` < `3.12.0`, `1.107` = `1.107.0` |
| npm, crates.io, Go, Swift | SemVer 2.0 | `1.0.0-beta.2` < `1.0.0-beta.11`; a Go pseudo-version is a pre-release |
| Maven | Maven's `ComparableVersion` | `2.0-beta9` < `2.0-rc1` < `2.0`; `1.0` = `1.0.0` = `1-ga`; `5.3.18.RELEASE` = `5.3.18`; `1-rc1` < `1` < `1-sp` |
| NuGet | NuGet's order | `1.0` = `1.0.0.0`; `3.8.0` < `3.8.0.7` < `3.8.1-beta`; `1.0.0-RC1` = `1.0.0-rc1` |
| RubyGems | RubyGems' `Gem::Version` | `1.0.0.a` < `1.0.0.rc1` < `1.0.0` < `1.0.0.1`; `2.0.0.pre.rc1` < `2.0.0.rc1`; `1.0.0.rc1` = `1.rc1` |
| Packagist | Composer's (normalised, then PHP's `version_compare`) | `1.0.0-beta1` < `1.0.0-RC1` < `1.0.0` < `1.0.0-pl` < `1.0.1`; `v1.0` = `1.0.0.0`; `1.0.0-rc.1` = `1.0.0-RC1` |

## Size limits

A manifest over 2 MB and a lockfile over 32 MiB are not read. `aak update`
downloads about 300 MB for all nine registries; `aak update --ecosystems
Maven,NuGet` downloads only those (about 10 MB), `--ecosystems gem,composer,swift`
RubyGems', Packagist's and Swift's (about 20 MB), and the registries it leaves
out keep the entries bundled with the release.
