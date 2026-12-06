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
| NuGet | `packages.lock.json` | `*.csproj`, `*.fsproj`, `*.vbproj`, `Directory.Packages.props`, `packages.config` |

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

## Version order

Each registry's versions are compared in its own order, so a range in an
advisory means what it says:

| Registry | Order | Examples |
|---|---|---|
| PyPI | PEP 440 | `3.12.0rc0` < `3.12.0`, `1.107` = `1.107.0` |
| npm, crates.io, Go | SemVer 2.0 | `1.0.0-beta.2` < `1.0.0-beta.11`; a Go pseudo-version is a pre-release |
| Maven | Maven's `ComparableVersion` | `2.0-beta9` < `2.0-rc1` < `2.0`; `1.0` = `1.0.0` = `1-ga`; `5.3.18.RELEASE` = `5.3.18`; `1-rc1` < `1` < `1-sp` |
| NuGet | NuGet's order | `1.0` = `1.0.0.0`; `3.8.0` < `3.8.0.7` < `3.8.1-beta`; `1.0.0-RC1` = `1.0.0-rc1` |

## Size limits

A manifest over 2 MB and a lockfile over 32 MiB are not read. `aak update`
downloads about 290 MB for all six registries; `aak update --ecosystems
Maven,NuGet` downloads only those (about 10 MB), and the registries it leaves
out keep the entries bundled with the release.
