// Fjord VPN standalone uninstaller (installed as <InstallLocation>\uninstall.exe).
//
// Compiled separately by build.ps1 WITHOUT the 40 MB payload archive so it stays
// tiny (~55 KB) inside <InstallLocation>. Invoked by Windows Settings -> Installed
// Apps -> Uninstall (UninstallString / QuietUninstallString) even after the user
// deletes the downloaded Fjord-Setup-x64.exe.
//
// Modes:
//   uninstall.exe                                  interactive RU/EN confirmation + uninstall
//   uninstall.exe --quiet [--dir <path>]           headless quiet uninstall
//   uninstall.exe --selftest-isolated <store> <dir> isolated test mode (FileStore, no HKCU)

using System;
using System.Diagnostics;
using System.IO;
using System.Windows.Forms;

namespace FjordSetup
{
    public static class UninstallerProgram
    {
        [STAThread]
        public static int Main(string[] args)
        {
            L.EnableHighDpi();
            L.Detect();

            bool quiet = false;
            string explicitDir = null;

            // Isolated self-test hook: never touches real HKCU registry.
            if (args.Length >= 3 && args[0] == "--selftest-isolated")
            {
                return RunIsolatedSelfTest(args[1], args[2], args.Length >= 4 && args[3] == "--self-delete");
            }

            for (int i = 0; i < args.Length; i++)
            {
                string a = args[i];
                if (a == "--quiet" || a == "--silent" || a == "/S" || a == "/quiet")
                {
                    quiet = true;
                }
                else if (a == "--lang" && i + 1 < args.Length)
                {
                    L.SetOverride(args[++i]);
                }
                else if (a == "--dir" && i + 1 < args.Length)
                {
                    explicitDir = args[++i];
                }
                else
                {
                    Console.Error.WriteLine("Usage: uninstall.exe [--quiet] [--dir <path>] [--lang ru|en]");
                    return 2;
                }
            }

            if (!quiet)
            {
                Application.EnableVisualStyles();
                Application.SetCompatibleTextRenderingDefault(false);
            }

            string title = L.T("Удаление Fjord VPN", "Uninstall Fjord VPN");
            IInstallStore store = new RegistryStore();
            InstallInfo info = InstallEngine.ReadInfo(store);

            string targetDir = explicitDir;
            if (string.IsNullOrEmpty(targetDir) && info.RecordExists && !string.IsNullOrEmpty(info.InstallLocation))
            {
                targetDir = info.InstallLocation.TrimEnd('\\', '/');
            }
            // Fallback when registry record was deleted externally but uninstall.exe is invoked from its own folder.
            if (string.IsNullOrEmpty(targetDir))
            {
                string baseDir = AppDomain.CurrentDomain.BaseDirectory.TrimEnd('\\', '/');
                if (File.Exists(Path.Combine(baseDir, InstallEngine.ClientExeName))
                    || Directory.Exists(Path.Combine(baseDir, "cores")))
                {
                    targetDir = baseDir;
                }
            }

            if (string.IsNullOrEmpty(targetDir))
            {
                string err = L.T(
                    "Не удалось определить папку установки Fjord VPN (запись в реестре отсутствует).",
                    "Could not determine Fjord VPN installation folder (registry record is missing).");
                if (!quiet)
                {
                    MessageBox.Show(err, title, MessageBoxButtons.OK, MessageBoxIcon.Error);
                }
                else
                {
                    Console.Error.WriteLine("ERROR: " + err);
                }
                return 1;
            }

            if (!quiet)
            {
                string confirmMsg = L.T(
                    "Удалить Fjord VPN из папки:\r\n" + targetDir
                    + "\r\n\r\nБудут удалены только файлы установки. Ярлыки, настройки и профили сохранятся.",
                    "Uninstall Fjord VPN from:\r\n" + targetDir
                    + "\r\n\r\nOnly installation files will be removed. Shortcuts, settings and profiles will be kept.");
                if (MessageBox.Show(confirmMsg, title, MessageBoxButtons.YesNo, MessageBoxIcon.Question) != DialogResult.Yes)
                {
                    return 0;
                }

                while (InstallEngine.IsClientRunning(targetDir))
                {
                    DialogResult closeAns = MessageBox.Show(
                        L.T("Fjord VPN сейчас запущен. Закрыть его перед удалением?",
                            "Fjord VPN is currently running. Close it before uninstalling?"),
                        title, MessageBoxButtons.YesNo, MessageBoxIcon.Warning);
                    if (closeAns != DialogResult.Yes)
                    {
                        return 0;
                    }
                    if (!InstallEngine.TryCloseClient(targetDir))
                    {
                        DialogResult retryAns = MessageBox.Show(
                            L.T("Не удалось закрыть Fjord VPN (возможно, он запущен от имени администратора для режима TUN).\r\nЗакройте клиент вручную через системный трей и нажмите «Повтор».",
                                "Could not close Fjord VPN (it may be running as Administrator for TUN mode).\r\nPlease exit Fjord VPN from the system tray and click Retry."),
                            title, MessageBoxButtons.RetryCancel, MessageBoxIcon.Warning);
                        if (retryAns != DialogResult.Retry)
                        {
                            return 1;
                        }
                    }
                }
            }

            string selfExe = CurrentProcessExe();
            bool deferredSelfDelete;
            InstallOutcome outcome = InstallEngine.Uninstall(store, targetDir, selfExe, out deferredSelfDelete);
            if (!outcome.Success)
            {
                if (!quiet)
                {
                    MessageBox.Show(
                        L.T("Ошибка удаления:\r\n", "Uninstall failed:\r\n") + outcome.Error,
                        title, MessageBoxButtons.OK, MessageBoxIcon.Error);
                }
                else
                {
                    Console.Error.WriteLine("ERROR: " + outcome.Error);
                }
                return 1;
            }

            if (!quiet)
            {
                MessageBox.Show(
                    L.T("Fjord VPN удалён.\r\nПользовательские настройки, профили и ярлыки сохранены.",
                        "Fjord VPN has been uninstalled.\r\nYour settings, profiles and shortcuts were preserved."),
                    title, MessageBoxButtons.OK, MessageBoxIcon.Information);
            }

            if (deferredSelfDelete)
            {
                InstallEngine.ScheduleSelfCleanup(selfExe, outcome.InstallDir);
            }
            return 0;
        }

        private static int RunIsolatedSelfTest(string storeFile, string installDir, bool allowSelfDelete)
        {
            IInstallStore store = new FileStore(storeFile);
            string selfExe = allowSelfDelete ? CurrentProcessExe() : null;
            bool deferred;
            InstallOutcome o = InstallEngine.Uninstall(store, installDir, selfExe, new MockClientController(), out deferred);
            if (!o.Success)
            {
                Console.Error.WriteLine("ERROR: " + o.Error);
                return 1;
            }
            if (deferred && allowSelfDelete)
            {
                InstallEngine.ScheduleSelfCleanup(selfExe, o.InstallDir);
            }
            return 0;
        }

        private static string CurrentProcessExe()
        {
            try
            {
                return Process.GetCurrentProcess().MainModule.FileName;
            }
            catch (Exception)
            {
                return null;
            }
        }
    }
}
