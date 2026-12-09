# Azul JDK X-Ray Tool

Version: 1.2.4 - December 9, 2026

A single-file script that answers one question: **is there a vulnerable Java on this machine?**

The Azul JDK X-Ray Tool is not an inventory tool. It does not tell you where the Java is or how much of it there is.

The Azul JDK X-Ray Tool looks for Java *files*.

The tool requires no arguments, no configuration, and no network calls. Simply download and run.

```
windows/azul-jdk-xray.ps1            Windows
macos-linux/azul-jdk-xray.sh         macOS and Linux
```

The two scripts are independent and behave identically. There is no shared code.

---

## Design

The Azul JDK X-Ray Tool runs in two phases and stops as soon as it finds any remnant of Java.

1. **Standard install locations**, depth-limited. Fast. Takes a second or two.
2. **Full disk**, only if phase 1 found nothing outdated. Catches a JDK that is just sitting somewhere on the disk. Maybe just unpacked or released by a third party application.

Note that phase 2 runs whenever phase 1 found nothing **outdated**, not whenever phase 1 found nothing at all.

---

## Run on Windows

* **File:** `windows/azul-jdk-xray.ps1`
* **Requires:** Windows PowerShell 5.1, built into Windows 10 and 11.

### Run

Download the script from the [windows folder](windows/) and then run it in PowerShell:

```powershell
powershell -ExecutionPolicy Bypass -File azul-jdk-xray.ps1
```

### Run without downloading

You can run the tool without downloading it first. As with any script, review its source before running it.

```powershell
powershell -NoProfile -ExecutionPolicy Bypass -Command "irm https://raw.githubusercontent.com/AzulSystems/azul-jdk-xray/main/windows/azul-jdk-xray.ps1 | iex"
```

(`irm` is `Invoke-RestMethod`, `iex` is `Invoke-Expression`.) The script runs in a child PowerShell process on purpose: the script calls `exit`, which would otherwise close your current PowerShell window when run through `iex`. The exit code of the child process is the tool's exit code.

---

## Run on macOS and Linux

* **File:** `macos-linux/azul-jdk-xray.sh`
* **Requires:** any POSIX shell.

### Run

Download the script from the [macOS and Linux folder](macos-linux/) and then run it in a shell:

```sh
sh azul-jdk-xray.sh
```

### Run without downloading

You can run the tool without downloading it first. As with any script, review its source before running it.

```sh
(script=$(curl -fsSL https://raw.githubusercontent.com/AzulSystems/azul-jdk-xray/main/macos-linux/azul-jdk-xray.sh) && printf '%s\n' "$script" | sh)
```

or, if `curl` is not installed:

```sh
wget -qO- https://raw.githubusercontent.com/AzulSystems/azul-jdk-xray/main/macos-linux/azul-jdk-xray.sh | sh
```


## Detectable Java versions

Azul, Temurin, Microsoft, Corretto, SapMachine, Liberica and Oracle all build from the same OpenJDK upstream and ship the same version numbers. So the comparison needs only a feature release and a minimum patch level.

_Current table_ (Oracle/OpenJDK November 2026 CSPU, 11 CVEs incl. CVE-2026-114938, released 2026-11-17):

| Feature release | Minimum acceptable |
|-----------------|--------------------|
| 8               | 8u513              |
| 11              | 11.0.33.1          |
| 17              | 17.0.21.1          |
| 21              | 21.0.13.1          |
| 25              | 25.0.5.1           |
| 27              | 27.0.1.1           |

Azul Zulu is checked differently. A Zulu install is judged on its Zulu build number, taken from `IMPLEMENTOR_VERSION`.

_Current Zulu builds_ (CPU tracks: Azul Zulu December 2026 OOC post-quantum TLS, 2026-12-08; PSU/July-based: November 2026 CSPU, 2026-11-17). Azul runs several supported tracks per release and each has its own floor.

| Feature release | PSU (CA, free) | CPU (SA)    | July-based CPU (SA) |
|-----------------|----------------|-------------|---------------------|
| 8               | 8.98.0.201     | 8.97.0.201  | 8.95.0.304          |
| 11              | 11.92.201      | 11.91.201   | 11.89.304           |
| 17              | 17.70.201      | 17.69.205   | 17.67.304           |
| 21              | 21.54.201      | 21.53.203   | 21.51.304           |
| 25              | 25.38.201      | 25.37.203   | 25.35.304           |
| 27              | 27.30.201      | —           | —                   |

A feature release **not** in the table is handled by comparing it to the newest
release the table knows about:

- Java 6, 7, 9, 10, 12–16, 18–20, 22–24 and 26 are all flagged as **outdated**.
- If a newer Java version (28) is found, it is flagged as **unidentifiable**.

NOTE: The Azul JDK X-Ray Tool does not check for Zing versions explicitly, which may raise false flags if Zing is present.

### Maintaining the table

At each release, the `TableSource` / `TABLE_SOURCE` must be updated.

### What counts as a finding

A directory is examined if it contains **any** of these, whether or not the install is complete or runnable:

| Marker | Meaning |
|--------|---------|
| `bin/java` / `bin\java.exe` | A runnable runtime |
| `release` containing `JAVA_VERSION` | Version metadata (JDK 9+) |
| `lib/rt.jar` | Class library, JDK 8 and earlier |
| `lib/modules` | Class library, JDK 9+ (the jimage **file**) |
| `libjvm.so` / `libjvm.dylib` / `jvm.dll` | The VM itself |

Requiring a working `bin/java` is the wrong approach. A half-removed JDK 8 with no launcher but with `rt.jar` and `jvm.dll` are still on disk is still loadable by anything that embeds a JVM. The `libjvm` marker also catches an application that embeds a JVM through JNI and ships no launcher at all.

- **Markers must be files.**
- **Only a confirmed Java home ends the run.**

### How versions are determined

In order of preference:

1. **The `release` file**
2. **The VM string inside `libjvm.so` / `jvm.dll`**
3. **The PE version resource** on Windows (`java.exe`)
4. **`java -version`**. Last resort before guessing.
5. **The directory name**
6. If no version is found, simply classify the remnants as "unidentifiable."

### Exit codes

| Code | Meaning                                                     |
|------|-------------------------------------------------------------|
| 0    | Java found, everything up-to-date                           |
| 1    | Outdated Java found                                         |
| 2    | Nothing confirmed outdated, but unidentifiable Java present |
| 3    | No Java detected                                            |

---

## Versioning

`MM.VV.TV`

- **MM**: The tool's major version. Only changes in case of a major overhaul. 0 indicates a pre-production build. 1 or higher indicates a release build.
- **VV**: Version of this tool. Changes when there are updates to the code itself - improvements, bug fixes in the code base, etc.
- **TV**: Table version. Bumps up every time the version table is updated.

---

## License

Copyright (c) 2026, Azul Systems, Inc. All rights reserved.

Licensed under the BSD 3-Clause License. See [LICENSE](LICENSE) for the full
text.
