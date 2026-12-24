using System;
using System.Diagnostics;
using System.IO;
using System.Linq;
using System.ServiceProcess;
using System.Text.RegularExpressions;
using WixToolset.Dtf.WindowsInstaller;

namespace Lepide.Collector.Installer
{
    /// <summary>
    /// The installer's own steps (core-collection.md 9.1, 9.2 step 2). They stay thin: what is done to the machine is in the collector itself
    /// (Lepide.Collector.exe setup ...), where it is tested. The enrolment token travels in hidden properties and on the process's standard
    /// input, never on a command line and never in the installer's log.
    /// </summary>
    public static class CollectorActions
    {
        private const string ServiceName = "LepideCollector";
        private static readonly TimeSpan ServiceWait = TimeSpan.FromSeconds(60);

        /// <summary>Immediate: checks what the command line gave and packs it for the step that runs with the installer's rights.</summary>
        [CustomAction]
        public static ActionResult CheckSettings(Session session)
        {
            var url = session["SERVER_URL"].Trim();
            var thumbprint = session["SERVER_THUMBPRINT"].Trim();
            var token = session["ENROLMENT_TOKEN"].Trim();
            if (url.Length + thumbprint.Length + token.Length > 0)
            {
                if (!Uri.TryCreate(url, UriKind.Absolute, out var uri) || uri.Scheme != Uri.UriSchemeHttps || url.Any(char.IsControl))
                {
                    return Refuse(session, "SERVER_URL must be the console's address, starting with https://.");
                }

                if (!Regex.IsMatch(thumbprint, @"\A([0-9A-Fa-f]{2}:?){31}[0-9A-Fa-f]{2}\z"))
                {
                    return Refuse(session, "SERVER_THUMBPRINT must be the SHA-256 thumbprint of the server's certificate: 64 hexadecimal digits.");
                }

                if (!Regex.IsMatch(token, @"\Alpe_[A-Za-z0-9]+_[A-Za-z0-9_-]+\z"))
                {
                    return Refuse(session, "ENROLMENT_TOKEN is not an enrolment token. Copy the whole command from the console.");
                }
            }

            var data = new CustomActionData
            {
                { "Folder", session["CollectorFolder"] },
                { "Url", url },
                { "Thumbprint", thumbprint },
                { "Token", token },
                { "FileServer", session["FILESERVER"] == "1" ? "1" : "0" },
                { "Restart", session["Installed"].Length > 0 ? "1" : "0" },
            };
            session["ConfigureCollector"] = data.ToString();
            return ActionResult.Success;
        }

        /// <summary>Deferred, as Local System: writes collector.json, protects the data folder and, on a file server, grants the service account its rights.</summary>
        [CustomAction]
        public static ActionResult ConfigureCollector(Session session)
        {
            var data = session.CustomActionData;
            var input = string.Join("\n", "url=" + data["Url"], "thumbprint=" + data["Thumbprint"], "token=" + data["Token"], "fileServer=" + data["FileServer"]);
            if (data["Restart"] != "1")
            {
                return RunSetup(session, data["Folder"], "configure", input);
            }

            // Run again over an installed collector with new settings: Windows Installer leaves the service alone, so it is restarted here.
            using (var service = new ServiceController(ServiceName))
            {
                if (service.Status != ServiceControllerStatus.Stopped)
                {
                    service.Stop();
                    service.WaitForStatus(ServiceControllerStatus.Stopped, ServiceWait);
                }

                var result = RunSetup(session, data["Folder"], "configure", input);
                service.Start();
                service.WaitForStatus(ServiceControllerStatus.Running, ServiceWait);
                return result;
            }
        }

        /// <summary>Deferred, on uninstall and when a first installation is rolled back: takes the service account's rights away again.</summary>
        [CustomAction]
        public static ActionResult UnconfigureCollector(Session session)
        {
            RunSetup(session, session.CustomActionData["Folder"], "unconfigure", "");
            return ActionResult.Success;
        }

        /// <summary>Commit, on uninstall only: the data folder holds the collector's private key, so it does not outlive the collector.</summary>
        [CustomAction]
        public static ActionResult RemoveData(Session session)
        {
            var folders = new[]
            {
                Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData), "Lepide", "Collector"),
                // Left by the updater: the last update's package and log. This step is 64-bit, as the updater is, so both mean the same Program Files.
                Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles), "Lepide", "Updater"),
            };
            foreach (var folder in folders)
            {
                try
                {
                    if (Directory.Exists(folder))
                    {
                        Directory.Delete(folder, true);
                    }
                }
                catch (Exception e) when (e is IOException || e is UnauthorizedAccessException)
                {
                    session.Log("The folder {0} could not be removed: {1}", folder, e.Message);
                }
            }

            return ActionResult.Success;
        }

        private static ActionResult RunSetup(Session session, string folder, string verb, string input)
        {
            var start = new ProcessStartInfo(Path.Combine(folder, "Lepide.Collector.exe"), "setup " + verb)
            {
                UseShellExecute = false,
                CreateNoWindow = true,
                RedirectStandardInput = true,
                RedirectStandardOutput = true,
                WorkingDirectory = folder,
            };
            using (var process = Process.Start(start))
            {
                process.StandardInput.Write(input);
                process.StandardInput.Close();
                var output = process.StandardOutput.ReadToEnd().Trim();
                process.WaitForExit();
                session.Log("Collector setup {0}: exit {1}. {2}", verb, process.ExitCode, output);
                return process.ExitCode == 0 ? ActionResult.Success : Refuse(session, output);
            }
        }

        private static ActionResult Refuse(Session session, string message)
        {
            using (var record = new Record(1))
            {
                record[0] = "[1]";
                record[1] = message;
                session.Message(InstallMessage.Error, record);
            }

            return ActionResult.Failure;
        }
    }
}
