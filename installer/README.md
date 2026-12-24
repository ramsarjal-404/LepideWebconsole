# Collector installer

`./build.ps1 installer` builds `LepideCollector-<version>-x64.msi` into `artifacts/dev/packages/collector` and checks it without installing it.
The version is the one in `Version.props`.

| Folder | Holds |
|---|---|
| `Lepide.Collector.Installer` | The WiX 5.0.2 package: files, the service, the order of the steps |
| `Lepide.Collector.Installer.Actions` | The installer's own steps. They check the command line and run `Lepide.Collector.exe setup ...` |
| `../src/collector/Lepide.Collector/Setup` | What setup does to the machine: `collector.json`, the data folder's permissions, a file server's rights |
| `../src/collector/Lepide.Collector/Update` | Self-update: the collector's check, and the updater service that installs |
| `../src/tools/Lepide.PackageSigner` | Makes the release key and signs an installer for self-update |

**Signing.** Without a parameter `scripts/build-collector-installer.ps1` signs with a self-signed test certificate it keeps in
`artifacts/dev/signing`. That is for development and the lab only. For a release pass `-CertificateThumbprint` of the real certificate and
`-ReleaseKeyFile` of the real release key.

**Self-update.** Beside the MSI lies `<msi>.json`: version, size, SHA-256 and an Ed25519 signature made with the release key. The key's public half is
built into the collector, which refuses an update signed with any other. Development builds make their own key in `artifacts/dev/signing`; a collector
updates only to an installer signed with the key it was built with, so keep that file while a lab uses it. The collector cannot install anything itself:
it starts the service `LepideCollectorUpdater`, which checks a copy of its own and installs that.

**Serving it.** The server hands out `<packages folder>/collector/LepideCollector-<version>-x64.msi`; the folder is
`%ProgramData%\Lepide\packages`, or `LEPIDE_PACKAGES_DIR` in development.
Put the `.json` there with it: without it the installer can be downloaded, but Update agent has nothing to send.
