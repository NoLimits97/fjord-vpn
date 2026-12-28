// Fjord VPN Setup - install/uninstall engine.
//
// Design guarantees:
// - Single uninstall record in HKCU\Software\Microsoft\Windows\CurrentVersion\Uninstall\FjordVPN
//   with persistent InstallId GUID and accurate DisplayVersion from delivery metadata.
// - Standalone uninstall.exe is installed into InstallLocation so Windows Settings ->
//   Installed Apps -> Uninstall continues working even after the downloaded Setup.exe
//   is moved or deleted.
// - Installed copy is detected strictly by the uninstall record, never by shortcuts.
// - First install creates shortcuts (Start Menu ON, Desktop OFF by default) per checkboxes.
//   Repair / update create missing shortcuts only by explicit request.
// - Pre-flight writability check probes the nearest existing ancestor directory so
//   cancelling or failing pre-flight leaves zero newly created directories on disk.
// - Replace uses a same-volume staging directory + per-file backup of changed files,
//   with full rollback (files + newly created empty folders) on any error.
// - Foreign files, user settings and profiles are never deleted or overwritten.

using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.Globalization;
using System.IO;
using System.Reflection;
using System.Runtime.InteropServices;
using System.Text;
using System.Threading;

namespace FjordSetup
{
    public sealed class InstallInfo
    {
        public bool RecordExists;
        public string InstallId;
        public string InstallLocation;
        public string DisplayName;
        public string DisplayVersion;
        public string UninstallString;
        public string QuietUninstallString;
        public string InstallDate;
    }

    public interface IInstallStore
    {
        bool HasRecord();
        string Get(string name);
        void Set(string name, string value);
        void SetDword(string name, int value);
        void RemoveRecord();
    }

    // Real store: one key under HKCU\Software\Microsoft\Windows\CurrentVersion\Uninstall\FjordVPN.
    // Read paths never create the key; the key is created only on Set/SetDword.
    public sealed class RegistryStore : IInstallStore
    {
        private const string UninstallRoot = @"Software\Microsoft\Windows\CurrentVersion\Uninstall";
        private const string KeyName = "FjordVPN";
        private const string FullKey = UninstallRoot + "\\" + KeyName;

        public bool HasRecord()
        {
            using (Microsoft.Win32.RegistryKey k = Microsoft.Win32.Registry.CurrentUser.OpenSubKey(FullKey))
            {
                return k != null;
            }
        }

        public string Get(string name)
        {
            using (Microsoft.Win32.RegistryKey k = Microsoft.Win32.Registry.CurrentUser.OpenSubKey(FullKey))
            {
                if (k == null) return null;
                object v = k.GetValue(name);
                return v == null ? null : Convert.ToString(v, CultureInfo.InvariantCulture);
            }
        }

        public void Set(string name, string value)
        {
            using (Microsoft.Win32.RegistryKey k = Microsoft.Win32.Registry.CurrentUser.CreateSubKey(FullKey))
            {
                if (k == null)
                {
                    throw new IOException("Cannot open uninstall registry key: " + FullKey);
                }
                k.SetValue(name, value, Microsoft.Win32.RegistryValueKind.String);
            }
        }

        public void SetDword(string name, int value)
        {
            using (Microsoft.Win32.RegistryKey k = Microsoft.Win32.Registry.CurrentUser.CreateSubKey(FullKey))
            {
                if (k == null)
                {
                    throw new IOException("Cannot open uninstall registry key: " + FullKey);
                }
                k.SetValue(name, value, Microsoft.Win32.RegistryValueKind.DWord);
            }
        }

        public void RemoveRecord()
        {
            Microsoft.Win32.Registry.CurrentUser.DeleteSubKeyTree(FullKey, false);
        }
    }

    // File-backed store for isolated self-tests and UI previews (no registry writes).
    public sealed class FileStore : IInstallStore
    {
        private readonly string _path;

        public FileStore(string filePath)
        {
            _path = filePath;
        }

        public bool HasRecord()
        {
            return File.Exists(_path);
        }

        public string Get(string name)
        {
            if (!File.Exists(_path)) return null;
            foreach (string line in File.ReadAllLines(_path, Encoding.UTF8))
            {
                int eq = line.IndexOf('=');
                if (eq > 0 && string.Equals(line.Substring(0, eq), name, StringComparison.Ordinal))
                {
                    return line.Substring(eq + 1);
                }
            }
            return null;
        }

        public void Set(string name, string value)
        {
            Dictionary<string, string> all = ReadAll();
            all[name] = value ?? "";
            WriteAll(all);
        }

        public void SetDword(string name, int value)
        {
            Set(name, value.ToString(CultureInfo.InvariantCulture));
        }

        public void RemoveRecord()
        {
            if (File.Exists(_path)) File.Delete(_path);
        }

        private Dictionary<string, string> ReadAll()
        {
            Dictionary<string, string> all = new Dictionary<string, string>(StringComparer.Ordinal);
            if (!File.Exists(_path)) return all;
            foreach (string line in File.ReadAllLines(_path, Encoding.UTF8))
            {
                int eq = line.IndexOf('=');
                if (eq > 0) all[line.Substring(0, eq)] = line.Substring(eq + 1);
            }
            return all;
        }

        private void WriteAll(Dictionary<string, string> all)
        {
            string parent = Path.GetDirectoryName(_path);
            if (!string.IsNullOrEmpty(parent)) Directory.CreateDirectory(parent);
            StringBuilder sb = new StringBuilder();
            List<string> keys = new List<string>(all.Keys);
            keys.Sort(StringComparer.Ordinal);
            foreach (string k in keys)
            {
                sb.Append(k).Append('=').Append(all[k]).Append('\n');
            }
            File.WriteAllText(_path, sb.ToString(), new UTF8Encoding(false));
        }
    }

    public sealed class ShortcutResult
    {
        public bool Created;
        public string Path;
        public string Error;
    }

    // Creates and inspects .lnk files via WScript.Shell COM (late binding, no interop assembly).
    public static class ShortcutMaker
    {
        public static ShortcutResult Create(string lnkPath, string targetExe, string workingDir)
        {
            ShortcutResult r = new ShortcutResult();
            r.Path = lnkPath;
            try
            {
                Type t = Type.GetTypeFromProgID("WScript.Shell");
                if (t == null)
                {
                    r.Error = "WScript.Shell is not available";
                    return r;
                }
                object shell = Activator.CreateInstance(t);
                object lnk = t.InvokeMember("CreateShortcut",
                    BindingFlags.InvokeMethod, null, shell, new object[] { lnkPath });
                t.InvokeMember("TargetPath",
                    BindingFlags.SetProperty, null, lnk, new object[] { targetExe });
                t.InvokeMember("WorkingDirectory",
                    BindingFlags.SetProperty, null, lnk, new object[] { workingDir });
                t.InvokeMember("Description",
                    BindingFlags.SetProperty, null, lnk, new object[] { "Fjord VPN" });
                t.InvokeMember("Save",
                    BindingFlags.InvokeMethod, null, lnk, null);
                r.Created = true;
            }
            catch (Exception ex)
            {
                r.Error = ex.Message;
            }
            return r;
        }

        public static string ReadTargetPath(string lnkPath)
        {
            if (string.IsNullOrEmpty(lnkPath) || !File.Exists(lnkPath)) return null;
            Type t = Type.GetTypeFromProgID("WScript.Shell");
            if (t == null) return null;
            object shell = Activator.CreateInstance(t);
            object lnk = t.InvokeMember("CreateShortcut",
                BindingFlags.InvokeMethod, null, shell, new object[] { lnkPath });
            object val = t.InvokeMember("TargetPath",
                BindingFlags.GetProperty, null, lnk, null);
            return val == null ? null : Convert.ToString(val, CultureInfo.InvariantCulture);
        }
    }

    public interface IClientController
    {
        bool IsRunning(string installDir);
        bool TryClose(string installDir);
    }

    // Production process controller: checks fjord-vpn (and cores inside installDir)
    // using Win32 QueryFullProcessImageNameW, which works even on elevated processes.
    public sealed class RealClientController : IClientController
    {
        private const uint PROCESS_QUERY_LIMITED_INFORMATION = 0x1000;

        [DllImport("kernel32.dll", SetLastError = true)]
        private static extern IntPtr OpenProcess(uint desiredAccess, bool inheritHandle, int processId);

        [DllImport("kernel32.dll", SetLastError = true)]
        private static extern bool CloseHandle(IntPtr handle);

        [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
        private static extern bool QueryFullProcessImageNameW(IntPtr hProcess, uint flags, StringBuilder exeName, ref int size);

        private static string TryGetProcessPath(Process p)
        {
            IntPtr h = IntPtr.Zero;
            try
            {
                h = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, false, p.Id);
                if (h != IntPtr.Zero)
                {
                    int cap = 1024;
                    StringBuilder sb = new StringBuilder(cap);
                    if (QueryFullProcessImageNameW(h, 0, sb, ref cap))
                    {
                        return sb.ToString();
                    }
                }
            }
            catch (Exception) { }
            finally
            {
                if (h != IntPtr.Zero) CloseHandle(h);
            }
            return null;
        }

        private static bool IsInsideDir(string filePath, string installDir)
        {
            if (string.IsNullOrEmpty(filePath) || string.IsNullOrEmpty(installDir)) return false;
            try
            {
                string fullFile = Path.GetFullPath(filePath);
                string prefix = Path.GetFullPath(installDir).TrimEnd('\\', '/') + "\\";
                return fullFile.StartsWith(prefix, StringComparison.OrdinalIgnoreCase);
            }
            catch (Exception)
            {
                return false;
            }
        }

        public bool IsRunning(string installDir)
        {
            Process[] clients = Process.GetProcessesByName("fjord-vpn");
            bool found = clients.Length > 0;
            for (int i = 0; i < clients.Length; i++) clients[i].Dispose();
            if (found) return true;

            if (!string.IsNullOrEmpty(installDir))
            {
                string[] cores = new string[] { "mihomo", "clash-rs" };
                for (int c = 0; c < cores.Length; c++)
                {
                    Process[] ps = Process.GetProcessesByName(cores[c]);
                    for (int i = 0; i < ps.Length; i++)
                    {
                        if (!found && IsInsideDir(TryGetProcessPath(ps[i]), installDir))
                        {
                            found = true;
                        }
                        ps[i].Dispose();
                    }
                }
            }
            return found;
        }

        public bool TryClose(string installDir)
        {
            Process[] ps = Process.GetProcessesByName("fjord-vpn");
            for (int i = 0; i < ps.Length; i++)
            {
                Process p = ps[i];
                try
                {
                    if (!p.HasExited)
                    {
                        if (p.CloseMainWindow())
                        {
                            p.WaitForExit(3000);
                        }
                        if (!p.HasExited)
                        {
                            p.Kill();
                            p.WaitForExit(3000);
                        }
                    }
                }
                catch (Exception) { }
                finally { p.Dispose(); }
            }

            if (!string.IsNullOrEmpty(installDir))
            {
                string[] cores = new string[] { "mihomo", "clash-rs" };
                for (int c = 0; c < cores.Length; c++)
                {
                    Process[] cps = Process.GetProcessesByName(cores[c]);
                    for (int i = 0; i < cps.Length; i++)
                    {
                        Process cp = cps[i];
                        try
                        {
                            if (!cp.HasExited && IsInsideDir(TryGetProcessPath(cp), installDir))
                            {
                                if (!cp.WaitForExit(1500))
                                {
                                    cp.Kill();
                                    cp.WaitForExit(2000);
                                }
                            }
                        }
                        catch (Exception) { }
                        finally { cp.Dispose(); }
                    }
                }
            }

            return !IsRunning(installDir);
        }
    }

    // Hermetically isolated process controller for --selftest (never touches host processes).
    public sealed class MockClientController : IClientController
    {
        public bool SimulatedRunning;
        public bool AllowClose = true;
        public int CloseAttempts;

        public bool IsRunning(string installDir)
        {
            return SimulatedRunning;
        }

        public bool TryClose(string installDir)
        {
            CloseAttempts++;
            if (AllowClose)
            {
                SimulatedRunning = false;
                return true;
            }
            return false;
        }
    }

    public sealed class InstallOptions
    {
        public string InstallDir;
        public string DisplayVersionOverride; // optional (used in version A -> B self-test)
        public bool CreateStartMenu;
        public bool CreateDesktop;
        public string StartMenuDir;           // production: real Start Menu; selftest: isolated dir
        public string DesktopDir;             // production: real Desktop;     selftest: isolated dir
        public IClientController ClientController; // null -> RealClientController
        public Action<string, int, int> Progress;
        public Func<int, bool> ConfirmForeignFiles;
        public Func<bool> ConfirmCloseClient;
    }

    public sealed class InstallOutcome
    {
        public bool Success;
        public bool Canceled;
        public string Error;
        public int FilesInstalled;
        public List<ShortcutResult> Shortcuts = new List<ShortcutResult>();
        public List<string> Warnings = new List<string>();
        public string InstallId;
        public string InstallDir;
        public string DisplayVersion;
        public bool RolledBack;
    }

    internal sealed class BackupPair
    {
        public readonly string Original;
        public readonly string Backup;
        public BackupPair(string original, string backup)
        {
            Original = original;
            Backup = backup;
        }
    }

    public static class InstallEngine
    {
        private const int SHCNE_ASSOCCHANGED = 0x08000000;
        private const uint SHCNF_IDLIST = 0;

        [DllImport("shell32.dll")]
        private static extern void SHChangeNotify(int eventId, uint flags, IntPtr item1, IntPtr item2);

        private static void EnsureShortcut(InstallOutcome outcome, string folder, string target, string dir)
        {
            if (string.IsNullOrEmpty(folder)) return;
            string path = Path.Combine(folder, "Fjord VPN.lnk");
            try
            {
                if (File.Exists(path))
                {
                    if (!string.Equals(ShortcutMaker.ReadTargetPath(path), target, StringComparison.OrdinalIgnoreCase))
                        throw new IOException(L.T("Имя занято другим ярлыком.", "Another shortcut already uses this name."));
                    return;
                }
                Directory.CreateDirectory(folder);
                outcome.Shortcuts.Add(ShortcutMaker.Create(path, target, dir));
            }
            catch (Exception ex)
            {
                outcome.Shortcuts.Add(new ShortcutResult { Path = path, Error = ex.Message });
            }
        }

        public const string ClientExeName = "fjord-vpn.exe";
        public const string UninstallerExeName = "uninstall.exe";
        public const long SpaceMarginBytes = 16L * 1024 * 1024;
        // Leaves headroom for "\.fjord-stg-12345678\cores\clash-rs.exe" within Win32 MAX_PATH (260).
        public const int MaxInstallDirLength = 200;

        // ---- detection -------------------------------------------------------
        public static InstallInfo ReadInfo(IInstallStore store)
        {
            InstallInfo info = new InstallInfo();
            info.RecordExists = store.HasRecord();
            if (!info.RecordExists) return info;
            info.InstallId = store.Get("InstallId");
            info.InstallLocation = store.Get("InstallLocation");
            info.DisplayName = store.Get("DisplayName");
            info.DisplayVersion = store.Get("DisplayVersion");
            info.UninstallString = store.Get("UninstallString");
            info.QuietUninstallString = store.Get("QuietUninstallString");
            info.InstallDate = store.Get("InstallDate");
            return info;
        }

        public static bool IsClientRunning()
        {
            return IsClientRunning(null);
        }

        public static bool IsClientRunning(string installDir)
        {
            return new RealClientController().IsRunning(installDir);
        }

        public static bool TryCloseClient()
        {
            return TryCloseClient(null);
        }

        public static bool TryCloseClient(string installDir)
        {
            return new RealClientController().TryClose(installDir);
        }

        // ---- non-destructive directory & disk checks -------------------------
        // Validates path syntax, length, file-vs-directory collisions, and write
        // permission on the deepest EXISTING ancestor WITHOUT creating new folders.
        public static bool CanWriteDirectory(string rawDir, out string normalizedDir, out string error)
        {
            normalizedDir = null;
            error = null;
            if (string.IsNullOrEmpty(rawDir) || rawDir.Trim().Length == 0)
            {
                error = L.T("Укажите папку установки.", "Please specify the installation folder.");
                return false;
            }
            string full;
            try
            {
                full = Path.GetFullPath(rawDir.Trim()).TrimEnd(Path.DirectorySeparatorChar, Path.AltDirectorySeparatorChar);
                // Keep trailing backslash only if user somehow selected a drive root ("D:"), which we reject below.
            }
            catch (Exception ex)
            {
                error = L.T("Некорректный путь: ", "Invalid path: ") + ex.Message;
                return false;
            }

            string root = Path.GetPathRoot(full);
            if (string.IsNullOrEmpty(root) || string.Equals(full + "\\", root, StringComparison.OrdinalIgnoreCase)
                || string.Equals(full, root, StringComparison.OrdinalIgnoreCase))
            {
                error = L.T("Выберите отдельную папку, а не корень диска.", "Please choose a dedicated folder, not a drive root.");
                return false;
            }

            if (full.Length > MaxInstallDirLength)
            {
                error = L.T("Путь установки слишком длинный (максимум 200 символов).",
                            "Installation path is too long (maximum 200 characters).");
                return false;
            }

            // Walk upward: reject if target or any ancestor is an existing file, and find
            // the deepest existing directory to probe write access without side effects.
            string probeDir = null;
            string cur = full;
            while (!string.IsNullOrEmpty(cur))
            {
                if (File.Exists(cur))
                {
                    error = L.T("Указанный путь занят файлом: ", "Path points to an existing file: ") + cur;
                    return false;
                }
                if (Directory.Exists(cur))
                {
                    probeDir = cur;
                    break;
                }
                string parent = Path.GetDirectoryName(cur);
                if (string.Equals(parent, cur, StringComparison.OrdinalIgnoreCase)) break;
                cur = parent;
            }

            if (string.IsNullOrEmpty(probeDir))
            {
                error = L.T("Диск недоступен: ", "Drive is not available: ") + full;
                return false;
            }

            string probeFile = Path.Combine(probeDir, ".fjord-write-probe-" + Guid.NewGuid().ToString("N").Substring(0, 8));
            try
            {
                using (FileStream fs = new FileStream(probeFile, FileMode.CreateNew, FileAccess.Write, FileShare.None))
                {
                    fs.WriteByte(1);
                }
                File.Delete(probeFile);
            }
            catch (Exception)
            {
                TryDeleteFile(probeFile);
                error = L.T("Нет прав на запись в каталог: ", "Directory is not writable: ") + probeDir;
                return false;
            }

            normalizedDir = full;
            return true;
        }

        public static long FreeSpaceBytes(string path)
        {
            string full = Path.GetFullPath(path);
            DirectoryInfo d = new DirectoryInfo(full);
            while (d != null && !d.Exists)
            {
                d = d.Parent;
            }
            if (d == null)
            {
                throw new IOException("Cannot determine drive for: " + path);
            }
            DriveInfo di = new DriveInfo(d.Root.FullName);
            return di.AvailableFreeSpace;
        }

        // Files in dir that are NOT part of the installation (5 payload files + uninstall.exe).
        public static IList<string> ForeignFiles(string dir)
        {
            List<string> foreign = new List<string>();
            if (string.IsNullOrEmpty(dir) || !Directory.Exists(dir)) return foreign;
            string root = Path.GetFullPath(dir).TrimEnd(Path.DirectorySeparatorChar);
            HashSet<string> owned = BuildOwnedRelativeSet();
            foreach (string f in Directory.GetFiles(root, "*", SearchOption.AllDirectories))
            {
                string rel = f.Substring(root.Length).TrimStart(Path.DirectorySeparatorChar);
                if (rel.IndexOf(".fjord-write-probe-", StringComparison.OrdinalIgnoreCase) >= 0)
                {
                    continue;
                }
                if (!owned.Contains(rel))
                {
                    foreign.Add(rel);
                }
            }
            return foreign;
        }

        public static HashSet<string> BuildOwnedRelativeSet()
        {
            HashSet<string> owned = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
            IList<PayloadFile> files = EmbeddedPayload.ReadManifest();
            for (int i = 0; i < files.Count; i++)
            {
                owned.Add(files[i].RelativePath.Replace('/', '\\'));
            }
            owned.Add(UninstallerExeName);
            return owned;
        }

        // Records missing directories from root down to target and creates them in order.
        private static List<string> CreateDirectoryChainTracked(string dir)
        {
            List<string> missing = new List<string>();
            string cur = Path.GetFullPath(dir).TrimEnd(Path.DirectorySeparatorChar);
            while (!string.IsNullOrEmpty(cur) && !Directory.Exists(cur))
            {
                missing.Add(cur);
                string parent = Path.GetDirectoryName(cur);
                if (string.Equals(parent, cur, StringComparison.OrdinalIgnoreCase)) break;
                cur = parent;
            }
            missing.Reverse();
            List<string> created = new List<string>();
            for (int i = 0; i < missing.Count; i++)
            {
                Directory.CreateDirectory(missing[i]);
                created.Add(missing[i]);
            }
            return created;
        }

        // ---- install / repair / update ---------------------------------------
        public static InstallOutcome Install(IInstallStore store, InstallOptions opts)
        {
            InstallOutcome outcome = new InstallOutcome();
            string version = string.IsNullOrEmpty(opts.DisplayVersionOverride)
                ? DeliveryMetadata.AppVersion
                : opts.DisplayVersionOverride;
            outcome.DisplayVersion = version;

            string dir;
            string dirError;
            if (!CanWriteDirectory(opts.InstallDir, out dir, out dirError))
            {
                outcome.Success = false;
                outcome.Error = dirError;
                return outcome;
            }
            outcome.InstallDir = dir;

            string backupDir = null;
            string stagingDir = null;
            List<string> createdDirs = new List<string>();
            List<BackupPair> backups = new List<BackupPair>();
            List<string> replaced = new List<string>();
            List<string> createdFiles = new List<string>();

            try
            {
                Report(opts, "check", 0, 10);
                IClientController clientCtrl = opts.ClientController ?? new RealClientController();

                // 1. Running client check (before creating any directory!)
                if (clientCtrl.IsRunning(dir))
                {
                    if (opts.ConfirmCloseClient != null && !opts.ConfirmCloseClient())
                    {
                        outcome.Canceled = true;
                        throw new OperationCanceledException(
                            L.T("Установка отменена: клиент Fjord VPN остаётся запущенным.",
                                "Installation canceled: Fjord VPN client is still running."));
                    }
                    if (!clientCtrl.TryClose(dir))
                    {
                        throw new IOException(L.T(
                            "Не удалось закрыть Fjord VPN (возможно, он запущен от имени администратора для TUN). Завершите клиент через трей и повторите попытку.",
                            "Could not close Fjord VPN (it may be running as Administrator for TUN). Please exit Fjord VPN from the system tray and try again."));
                    }
                }

                // 2. Foreign files check (only if directory already exists; never creates directory yet!)
                IList<string> foreign = ForeignFiles(dir);
                if (foreign.Count > 0 && opts.ConfirmForeignFiles != null)
                {
                    if (!opts.ConfirmForeignFiles(foreign.Count))
                    {
                        outcome.Canceled = true;
                        throw new OperationCanceledException(
                            L.T("Установка отменена пользователем.",
                                "Installation canceled by user."));
                    }
                }

                // 3. Plan replacements & required disk space (still before mutating disk!)
                Report(opts, "plan", 1, 10);
                IList<PayloadFile> manifest = EmbeddedPayload.ReadManifest();
                byte[] uninstallerBytes = EmbeddedPayload.ReadUninstallerBytes();
                if (uninstallerBytes == null || uninstallerBytes.Length == 0)
                {
                    throw new InvalidDataException("Embedded uninstaller resource is missing.");
                }
                string uninstallerSha = PayloadExtractor.Sha256OfBytes(uninstallerBytes);

                List<string> targetPaths = new List<string>();
                List<string> expectedHashes = new List<string>();
                for (int i = 0; i < manifest.Count; i++)
                {
                    targetPaths.Add(Path.Combine(dir, manifest[i].RelativePath.Replace('/', '\\')));
                    expectedHashes.Add(manifest[i].Sha256);
                }
                string uninstTarget = Path.Combine(dir, UninstallerExeName);
                targetPaths.Add(uninstTarget);
                expectedHashes.Add(uninstallerSha);

                List<string> needBackup = new List<string>();
                long backupTotal = 0;
                if (Directory.Exists(dir))
                {
                    for (int i = 0; i < targetPaths.Count; i++)
                    {
                        string t = targetPaths[i];
                        if (File.Exists(t))
                        {
                            string actual = PayloadExtractor.Sha256OfFile(t);
                            if (!string.Equals(actual, expectedHashes[i], StringComparison.OrdinalIgnoreCase))
                            {
                                needBackup.Add(t);
                                backupTotal += new FileInfo(t).Length;
                            }
                        }
                    }
                }

                Report(opts, "space", 2, 10);
                long cabBytes = EmbeddedPayload.GetCabLength();
                long required = DeliveryMetadata.TotalPayloadBytes + cabBytes + uninstallerBytes.Length + backupTotal + SpaceMarginBytes;
                long free = FreeSpaceBytes(dir);
                if (free < required)
                {
                    throw new IOException(L.T(
                        "Недостаточно места на диске: требуется " + (required / (1024 * 1024)) + " МБ, доступно " + (free / (1024 * 1024)) + " МБ.",
                        "Not enough disk space: need " + (required / (1024 * 1024)) + " MB, available " + (free / (1024 * 1024)) + " MB."));
                }

                // 4. Create destination directory chain (tracked for clean rollback)
                createdDirs = CreateDirectoryChainTracked(dir);
                string tag = Guid.NewGuid().ToString("N").Substring(0, 8);

                // 5. Per-file backups of existing installation files that will change
                Report(opts, "backup", 3, 10);
                if (needBackup.Count > 0)
                {
                    backupDir = Path.Combine(dir, ".fjord-bak-" + tag);
                    Directory.CreateDirectory(backupDir);
                    for (int i = 0; i < needBackup.Count; i++)
                    {
                        string rel = needBackup[i].Substring(dir.Length + 1);
                        string dest = Path.Combine(backupDir, rel);
                        string bParent = Path.GetDirectoryName(dest);
                        if (!string.IsNullOrEmpty(bParent)) Directory.CreateDirectory(bParent);
                        File.Copy(needBackup[i], dest, true);
                        backups.Add(new BackupPair(needBackup[i], dest));
                    }
                }

                // 6. Extract payload + uninstaller into same-volume staging with SHA-256 verification
                Report(opts, "extract", 4, 10);
                stagingDir = Path.Combine(dir, ".fjord-stg-" + tag);
                PayloadExtractor.Extract(stagingDir, true, delegate(string fileRel, int idx, int total)
                {
                    // Progress steps 4..8 reflect per-file extraction
                    int step = 4 + Math.Min(4, idx);
                    Report(opts, "extract:" + fileRel, step, 10);
                });

                string stagedUninst = Path.Combine(stagingDir, UninstallerExeName);
                File.WriteAllBytes(stagedUninst, uninstallerBytes);
                if (!string.Equals(PayloadExtractor.Sha256OfFile(stagedUninst), uninstallerSha, StringComparison.OrdinalIgnoreCase))
                {
                    throw new InvalidDataException("Staged uninstaller SHA-256 verification failed.");
                }

                List<string> stagedPaths = new List<string>();
                for (int i = 0; i < manifest.Count; i++)
                {
                    string s = Path.Combine(stagingDir, manifest[i].RelativePath.Replace('/', '\\'));
                    if (!File.Exists(s))
                    {
                        throw new InvalidDataException("Staging is missing payload file: " + manifest[i].RelativePath);
                    }
                    stagedPaths.Add(s);
                }
                stagedPaths.Add(stagedUninst);

                // 7. Atomic per-file replacement (full rollback on any error)
                Report(opts, "replace", 9, 10);
                for (int i = 0; i < targetPaths.Count; i++)
                {
                    string target = targetPaths[i];
                    string staged = stagedPaths[i];
                    string tdir = Path.GetDirectoryName(target);
                    if (!string.IsNullOrEmpty(tdir) && !Directory.Exists(tdir))
                    {
                        Directory.CreateDirectory(tdir);
                        createdDirs.Add(tdir);
                    }
                    if (File.Exists(target))
                    {
                        File.Replace(staged, target, null);
                    }
                    else
                    {
                        File.Move(staged, target);
                        createdFiles.Add(target);
                    }
                    replaced.Add(target);
                    if (i < manifest.Count)
                    {
                        outcome.FilesInstalled++; // counts the 5 payload files
                    }
                }

                // 8. Single Windows uninstall record (persistent InstallId, local uninstall.exe)
                bool hadRecordBefore = store.HasRecord();
                Dictionary<string, string> prevRecord = new Dictionary<string, string>(StringComparer.Ordinal);
                if (hadRecordBefore)
                {
                    string[] knownKeys = new string[] {
                        "InstallId", "InstallLocation", "DisplayName", "DisplayVersion",
                        "Publisher", "DisplayIcon", "InstallDate", "UninstallString", "QuietUninstallString"
                    };
                    for (int k = 0; k < knownKeys.Length; k++)
                    {
                        string kv = store.Get(knownKeys[k]);
                        if (kv != null) prevRecord[knownKeys[k]] = kv;
                    }
                }
                bool registryTouched = false;
                try
                {
                    string installId = store.Get("InstallId");
                    if (string.IsNullOrEmpty(installId))
                    {
                        installId = Guid.NewGuid().ToString("D");
                    }
                    string clientExePath = Path.Combine(dir, ClientExeName);
                    int estimatedKiB = (int)((DeliveryMetadata.TotalPayloadBytes + uninstallerBytes.Length + 1023L) / 1024L);

                    registryTouched = true;
                    store.Set("InstallId", installId);
                    store.Set("InstallLocation", dir + "\\");
                    store.Set("DisplayName", "Fjord VPN");
                    store.Set("DisplayVersion", version);
                    store.Set("Publisher", "Fjord VPN");
                    store.Set("DisplayIcon", "\"" + clientExePath + "\",0");
                    store.Set("InstallDate", DateTime.Now.ToString("yyyyMMdd", CultureInfo.InvariantCulture));
                    store.Set("UninstallString", "\"" + uninstTarget + "\"");
                    store.Set("QuietUninstallString", "\"" + uninstTarget + "\" --quiet");
                    store.SetDword("EstimatedSize", estimatedKiB);
                    store.SetDword("NoModify", 1);
                    store.SetDword("NoRepair", 1);
                    outcome.InstallId = installId;

                    if (opts.CreateStartMenu) EnsureShortcut(outcome, opts.StartMenuDir, clientExePath, dir);
                    if (opts.CreateDesktop) EnsureShortcut(outcome, opts.DesktopDir, clientExePath, dir);
                }
                catch (Exception)
                {
                    if (registryTouched)
                    {
                        try
                        {
                            if (!hadRecordBefore)
                            {
                                store.RemoveRecord();
                            }
                            else
                            {
                                foreach (KeyValuePair<string, string> kv in prevRecord)
                                {
                                    store.Set(kv.Key, kv.Value);
                                }
                            }
                        }
                        catch (Exception) { }
                    }
                    throw;
                }

                Report(opts, "done", 10, 10);
                CleanupDir(backupDir);
                backupDir = null;
                CleanupDir(stagingDir);
                stagingDir = null;

                // Skip Explorer notifications for the isolated self-test store.
                if (store is RegistryStore)
                    SHChangeNotify(SHCNE_ASSOCCHANGED, SHCNF_IDLIST, IntPtr.Zero, IntPtr.Zero);
                outcome.Success = true;
                return outcome;
            }
            catch (Exception ex)
            {
                outcome.Success = false;
                outcome.Error = ex.Message;
                CleanupDir(stagingDir);
                outcome.RolledBack = Rollback(backups, replaced, createdFiles, backupDir, createdDirs);
                CleanupDir(backupDir);
                return outcome;
            }
        }

        private static void Report(InstallOptions opts, string phase, int current, int total)
        {
            if (opts.Progress != null)
            {
                opts.Progress(phase, current, total);
            }
        }

        private static bool Rollback(
            List<BackupPair> backups,
            List<string> replaced,
            List<string> createdFiles,
            string backupDir,
            List<string> createdDirs)
        {
            bool did = false;
            for (int i = 0; i < backups.Count; i++)
            {
                BackupPair b = backups[i];
                if (replaced.Contains(b.Original))
                {
                    try
                    {
                        File.Copy(b.Backup, b.Original, true);
                        did = true;
                    }
                    catch (Exception) { }
                }
            }
            for (int i = 0; i < createdFiles.Count; i++)
            {
                string f = createdFiles[i];
                try
                {
                    if (File.Exists(f))
                    {
                        File.Delete(f);
                        did = true;
                    }
                }
                catch (Exception) { }
            }
            CleanupDir(backupDir);
            if (createdDirs != null)
            {
                for (int i = createdDirs.Count - 1; i >= 0; i--)
                {
                    if (TryRemoveEmptyDir(createdDirs[i]))
                    {
                        did = true;
                    }
                }
            }
            return did;
        }

        private static void CleanupDir(string dir)
        {
            try
            {
                if (!string.IsNullOrEmpty(dir) && Directory.Exists(dir))
                {
                    Directory.Delete(dir, true);
                }
            }
            catch (Exception) { }
        }

        private static void TryDeleteFile(string path)
        {
            try
            {
                if (!string.IsNullOrEmpty(path) && File.Exists(path))
                {
                    File.Delete(path);
                }
            }
            catch (Exception) { }
        }

        // ---- uninstall -------------------------------------------------------
        // Deletes ONLY installation files (5 payload files + uninstall.exe) + registry record.
        // Never touches shortcuts, %APPDATA%\FjordVPN profiles/settings, or foreign files.
        // When runningSelfExe is inside installDir (e.g. Windows Settings invoked uninstall.exe),
        // deletes the 5 payload files and registry record synchronously and defers deleting
        // runningSelfExe + empty installDir to a short post-exit cleanup helper.
        public static InstallOutcome Uninstall(IInstallStore store, string installDir)
        {
            return Uninstall(store, installDir, null, null, out _unusedDeferred);
        }

        public static InstallOutcome Uninstall(IInstallStore store, string installDir, IClientController clientController)
        {
            return Uninstall(store, installDir, null, clientController, out _unusedDeferred);
        }

        private static bool _unusedDeferred;

        public static InstallOutcome Uninstall(
            IInstallStore store,
            string installDir,
            string runningSelfExe,
            out bool deferredSelfDelete)
        {
            return Uninstall(store, installDir, runningSelfExe, null, out deferredSelfDelete);
        }

        public static InstallOutcome Uninstall(
            IInstallStore store,
            string installDir,
            string runningSelfExe,
            IClientController clientController,
            out bool deferredSelfDelete)
        {
            deferredSelfDelete = false;
            InstallOutcome outcome = new InstallOutcome();
            try
            {
                InstallInfo info = ReadInfo(store);
                string dir = installDir;
                if (string.IsNullOrEmpty(dir) && info.RecordExists && !string.IsNullOrEmpty(info.InstallLocation))
                {
                    dir = info.InstallLocation;
                }
                if (string.IsNullOrEmpty(dir))
                {
                    throw new IOException(L.T(
                        "Каталог установки неизвестен (запись в реестре отсутствует; передайте путь: --uninstall \"<папка>\").",
                        "Install directory is unknown (registry record is missing; pass a folder: --uninstall \"<dir>\")."));
                }
                dir = Path.GetFullPath(dir.TrimEnd('\\', '/'));

                IClientController ctrl = clientController ?? new RealClientController();
                if (ctrl.IsRunning(dir))
                {
                    if (!ctrl.TryClose(dir))
                    {
                        throw new IOException(L.T(
                            "Не удалось закрыть запущенный Fjord VPN (возможно, он запущен от имени администратора). Завершите клиент через трей и повторите удаление.",
                            "Could not close running Fjord VPN (it may be running as Administrator). Please exit Fjord VPN from the system tray and try uninstalling again."));
                    }
                }

                IList<PayloadFile> manifest = EmbeddedPayload.ReadManifest();
                for (int i = 0; i < manifest.Count; i++)
                {
                    string target = Path.Combine(dir, manifest[i].RelativePath.Replace('/', '\\'));
                    if (File.Exists(target))
                    {
                        DeleteWithRetry(target);
                        outcome.FilesInstalled++;
                    }
                }

                TryRemoveEmptyDir(Path.Combine(dir, "cores"));

                string uninstPath = Path.Combine(dir, UninstallerExeName);
                if (File.Exists(uninstPath))
                {
                    bool isSelf = !string.IsNullOrEmpty(runningSelfExe)
                        && string.Equals(Path.GetFullPath(runningSelfExe), Path.GetFullPath(uninstPath), StringComparison.OrdinalIgnoreCase);
                    if (isSelf)
                    {
                        deferredSelfDelete = true;
                    }
                    else
                    {
                        DeleteWithRetry(uninstPath);
                    }
                }

                if (!deferredSelfDelete)
                {
                    TryRemoveEmptyDir(dir);
                }

                if (info.RecordExists)
                {
                    string recordedDir = string.IsNullOrEmpty(info.InstallLocation)
                        ? null
                        : Path.GetFullPath(info.InstallLocation.TrimEnd('\\', '/'));
                    if (string.IsNullOrEmpty(recordedDir)
                        || string.Equals(recordedDir, dir, StringComparison.OrdinalIgnoreCase))
                    {
                        store.RemoveRecord();
                    }
                }

                outcome.Success = true;
                outcome.InstallDir = dir;
                return outcome;
            }
            catch (Exception ex)
            {
                outcome.Success = false;
                outcome.Error = ex.Message;
                return outcome;
            }
        }

        public static void ScheduleSelfCleanup(string selfExePath, string installDir)
        {
            try
            {
                string cmdExe = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.System), "cmd.exe");
                ProcessStartInfo psi = new ProcessStartInfo();
                psi.FileName = cmdExe;
                // Retry loop (up to ~4 seconds) ensures reliable cleanup even under AV/Defender image release delay.
                // Paths are passed via environment variables (safe for spaces, Cyrillic, &, (, )).
                // Non-recursive `rmdir` deletes installDir ONLY when it is completely empty (foreign files are untouched).
                psi.Arguments = "/d /c \"for /L %i in (1,1,8) do @(if exist \"%FJORD_UNINST_SELF%\" (ping 127.0.0.1 -n 2 >nul 2>nul & del /f /q \"%FJORD_UNINST_SELF%\" >nul 2>nul & rmdir \"%FJORD_UNINST_DIR%\" >nul 2>nul))\"";
                psi.WorkingDirectory = Path.GetTempPath();
                psi.UseShellExecute = false;
                psi.CreateNoWindow = true;
                psi.WindowStyle = ProcessWindowStyle.Hidden;
                psi.EnvironmentVariables["FJORD_UNINST_SELF"] = Path.GetFullPath(selfExePath);
                psi.EnvironmentVariables["FJORD_UNINST_DIR"] = Path.GetFullPath(installDir);
                Process p = Process.Start(psi);
                if (p != null) p.Dispose();
            }
            catch (Exception) { }
        }

        private static void DeleteWithRetry(string path)
        {
            for (int attempt = 0; attempt < 10; attempt++)
            {
                try
                {
                    if (File.Exists(path))
                    {
                        File.Delete(path);
                    }
                    return;
                }
                catch (IOException)
                {
                    if (attempt == 9) throw;
                    Thread.Sleep(150);
                }
            }
        }

        public static bool TryRemoveEmptyDir(string dir)
        {
            try
            {
                if (!string.IsNullOrEmpty(dir) && Directory.Exists(dir)
                    && Directory.GetFileSystemEntries(dir).Length == 0)
                {
                    Directory.Delete(dir);
                    return true;
                }
            }
            catch (Exception) { }
            return false;
        }
    }
}
