# Collector installer

`./build.ps1 installer` builds `LepideCollector-<version>-x64.msi` into `artifacts/dev/packages/collector` and checks it without installing it.
The version is the one in `Version.props`.

| Folder | Holds |
|---|---|
| `Lepide.Collector.Installer` | The WiX 5.0.2 package: files, the service, the order of the steps |
| `Lepide.Collector.Installer.Actions` | The installer's own steps. They check the command line and run `Lepide.Collector.exe setup ...` |
| `../src/collector/Lepide.Collector/Setup` | What setup does to the machine: `collector.json`, the data folder's permissions, a file server's rights |

**Signing.** Without a parameter `scripts/build-collector-installer.ps1` signs with a self-signed test certificate it keeps in
`artifacts/dev/signing`. That is for development and the lab only. For a release pass `-CertificateThumbprint` of the real certificate.

**Serving it.** The server hands out `<packages folder>/collector/LepideCollector-<version>-x64.msi`; the folder is
`%ProgramData%\Lepide\packages`, or `LEPIDE_PACKAGES_DIR` in development.
