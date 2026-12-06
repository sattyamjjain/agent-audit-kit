---
name: dotnet-weather
description: Weather tools for .NET agents.
---

# Weather tools

Install the listed release as a global tool, or add it to the project. No NuGet
install command is read, so neither line is reported:

```bash
dotnet tool install --global Modernial.UI.WinForm --version 3.8.0.7
dotnet add package Modernial.UI.WinForm --version 3.8.0.7
```

A NuGet range is not read, so this one counts as admitting the listed 3.8.0.7
and is reported, though dnx would run a 4.x release:

```bash
dnx 'Modernial.UI.WinForm@[4.0,5.0)' --yes
```
