// Fjord VPN Setup - core: OS language detection, embedded payload access,
// LZX:21 Cabinet extraction via Win32 setupapi.dll, and SHA-256 verification.
//
// Build target: .NET Framework 4.x x64, compiled with Framework64 csc.exe (C# 5).
// Embedded resources (added by build.ps1):
//   fjord.payload.cab    - deterministic LZX:21 solid Cabinet with the 5 payload files
//   fjord.payload.sha256 - manifest, one "<sha256>  <relative/path>" line per file
//   fjord.uninstall.exe  - standalone per-user uninstaller placed into InstallLocation

using System;
using System.Collections.Generic;
using System.ComponentModel;
using System.Globalization;
using System.IO;
using System.Reflection;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Text;

namespace FjordSetup
{
    // OS UI language detection (GetUserDefaultUILanguage primary LANGID == 0x19 -> RU, else EN).
    public static class L
    {
        public static bool Ru;

        [DllImport("kernel32.dll")]
        private static extern ushort GetUserDefaultUILanguage();

        [DllImport("user32.dll")]
        private static extern bool SetProcessDPIAware();

        public static void EnableHighDpi()
        {
            try
            {
                SetProcessDPIAware();
            }
            catch (Exception) { }
        }

        public static void Detect()
        {
            try
            {
                ushort langId = GetUserDefaultUILanguage();
                if (langId != 0)
                {
                    int primary = langId & 0x3FF;
                    Ru = (primary == 0x19); // LANG_RUSSIAN
                    return;
                }
            }
            catch (Exception) { }

            try
            {
                string two = CultureInfo.InstalledUICulture.TwoLetterISOLanguageName;
                if (string.IsNullOrEmpty(two))
                {
                    two = CultureInfo.CurrentUICulture.TwoLetterISOLanguageName;
                }
                Ru = string.Equals(two, "ru", StringComparison.OrdinalIgnoreCase);
            }
            catch (Exception)
            {
                Ru = false;
            }
        }

        public static void SetOverride(string code)
        {
            if (string.Equals(code, "ru", StringComparison.OrdinalIgnoreCase))
            {
                Ru = true;
            }
            else if (string.Equals(code, "en", StringComparison.OrdinalIgnoreCase))
            {
                Ru = false;
            }
        }

        public static string T(string ru, string en)
        {
            return Ru ? ru : en;
        }
    }

    public sealed class PayloadFile
    {
        public readonly string RelativePath;
        public readonly string Sha256;

        public PayloadFile(string relativePath, string sha256)
        {
            RelativePath = relativePath;
            Sha256 = sha256;
        }
    }

    public static class EmbeddedPayload
    {
        public const string CabResourceName = "fjord.payload.cab";
        public const string ManifestResourceName = "fjord.payload.sha256";
        public const string UninstallerResourceName = "fjord.uninstall.exe";

        public static bool HasCabResource()
        {
            Stream s = Assembly.GetExecutingAssembly().GetManifestResourceStream(CabResourceName);
            if (s == null) return false;
            s.Dispose();
            return true;
        }

        public static Stream OpenCabStream()
        {
            Stream s = Assembly.GetExecutingAssembly().GetManifestResourceStream(CabResourceName);
            if (s == null)
            {
                throw new InvalidDataException("Embedded resource '" + CabResourceName + "' is missing.");
            }
            return s;
        }

        public static long GetCabLength()
        {
            using (Stream s = OpenCabStream())
            {
                return s.Length;
            }
        }

        // Returns null when running inside standalone uninstall.exe (which does not embed itself).
        public static byte[] ReadUninstallerBytes()
        {
            using (Stream s = Assembly.GetExecutingAssembly().GetManifestResourceStream(UninstallerResourceName))
            {
                if (s == null) return null;
                using (MemoryStream ms = new MemoryStream())
                {
                    s.CopyTo(ms);
                    return ms.ToArray();
                }
            }
        }

        // Manifest format: lines "<sha256 lowercase>  <relative/path with '/' separators>".
        public static IList<PayloadFile> ReadManifest()
        {
            Stream s = Assembly.GetExecutingAssembly().GetManifestResourceStream(ManifestResourceName);
            if (s == null)
            {
                throw new InvalidDataException("Embedded resource '" + ManifestResourceName + "' is missing.");
            }
            IList<PayloadFile> files = new List<PayloadFile>();
            using (StreamReader r = new StreamReader(s, Encoding.UTF8))
            {
                string line;
                while ((line = r.ReadLine()) != null)
                {
                    line = line.Trim();
                    if (line.Length == 0)
                    {
                        continue;
                    }
                    int sep = line.IndexOf("  ", StringComparison.Ordinal);
                    if (sep <= 0 || sep + 2 >= line.Length)
                    {
                        throw new InvalidDataException("Malformed manifest line: " + line);
                    }
                    string sha = line.Substring(0, sep).Trim().ToLowerInvariant();
                    string path = line.Substring(sep + 2).Trim().Replace('\\', '/');
                    files.Add(new PayloadFile(path, sha));
                }
            }
            return files;
        }
    }

    public static class PayloadExtractor
    {
        private const uint SPFILENOTIFY_FILEINCABINET = 0x11;
        private const uint SPFILENOTIFY_NEEDNEWCABINET = 0x12;
        private const uint SPFILENOTIFY_FILEEXTRACTED = 0x13;
        private const uint FILEOP_ABORT = 0;
        private const uint FILEOP_DOIT = 1;
        private const uint FILEOP_SKIP = 2;
        private const uint NO_ERROR = 0;
        private const int MAX_WIN32_PATH = 260;

        private delegate uint PspFileCallback(IntPtr context, uint notification, IntPtr param1, IntPtr param2);

        [DllImport("setupapi.dll", CharSet = CharSet.Unicode, SetLastError = true)]
        private static extern bool SetupIterateCabinetW(
            string cabinetFile,
            uint reserved,
            PspFileCallback msgHandler,
            IntPtr context);

        [DllImport("kernel32.dll", CharSet = CharSet.Unicode)]
        private static extern uint GetShortPathNameW(string path, StringBuilder buffer, uint length);

        // The cabinet engine can convert paths to the system code page even
        // behind SetupIterateCabinetW. Keep the final destination Unicode.
        private static string CabinetPath(string directory)
        {
            Encoding ansi = Encoding.Default;
            if (ansi.GetString(ansi.GetBytes(directory)) == directory) return directory;
            StringBuilder buffer = new StringBuilder(MAX_WIN32_PATH);
            uint n = GetShortPathNameW(directory, buffer, (uint)buffer.Capacity);
            if (n == 0 || n >= buffer.Capacity) return null;
            string path = buffer.ToString();
            return ansi.GetString(ansi.GetBytes(path)) == path ? path : null;
        }

        public static string Sha256OfFile(string path)
        {
            using (SHA256 sha = SHA256.Create())
            using (FileStream fs = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.Read))
            {
                byte[] hash = sha.ComputeHash(fs);
                return FormatHex(hash);
            }
        }

        public static string Sha256OfBytes(byte[] bytes)
        {
            using (SHA256 sha = SHA256.Create())
            {
                return FormatHex(sha.ComputeHash(bytes));
            }
        }

        private static string FormatHex(byte[] hash)
        {
            StringBuilder sb = new StringBuilder(hash.Length * 2);
            for (int i = 0; i < hash.Length; i++)
            {
                sb.Append(hash[i].ToString("x2"));
            }
            return sb.ToString();
        }

        public static string NormalizeAndValidateRelativePath(string rawEntryName)
        {
            if (string.IsNullOrEmpty(rawEntryName))
            {
                throw new InvalidDataException("Empty archive entry path.");
            }
            string name = rawEntryName.Replace('\\', '/');
            string[] segments = name.Split('/');
            for (int i = 0; i < segments.Length; i++)
            {
                string seg = segments[i];
                if (seg.Length == 0 || seg == "." || seg == ".." || seg.IndexOf(':') >= 0)
                {
                    throw new InvalidDataException("Unsafe archive entry path: " + rawEntryName);
                }
            }
            return string.Join("/", segments);
        }

        public static IList<string> Extract(string targetDir, bool verifyHashes)
        {
            return Extract(targetDir, verifyHashes, null);
        }

        // Extracts every CAB entry into targetDir (creating directories as needed).
        // When verifyHashes is true, each file is checked against the embedded manifest
        // and every manifest entry must be present with no extra files.
        public static IList<string> Extract(string targetDir, bool verifyHashes, Action<string, int, int> onFileProgress)
        {
            if (string.IsNullOrEmpty(targetDir))
            {
                throw new ArgumentException("targetDir is required.", "targetDir");
            }
            string rootFull = Path.GetFullPath(targetDir).TrimEnd(Path.DirectorySeparatorChar, Path.AltDirectorySeparatorChar);
            Directory.CreateDirectory(rootFull);

            if (CabinetPath(rootFull) != null)
                return ExtractCabinet(rootFull, verifyHashes, onFileProgress);

            // Some volumes disable 8.3 names. Extract in a separate workspace,
            // then use Unicode file APIs to populate the same-volume staging dir.
            string scratch = Path.Combine(Path.GetTempPath(), "fjord-" + Guid.NewGuid().ToString("N"));
            Directory.CreateDirectory(scratch);
            try
            {
                IList<string> files = ExtractCabinet(scratch, verifyHashes, onFileProgress);
                foreach (string rel in files)
                {
                    string dest = Path.Combine(rootFull, rel);
                    Directory.CreateDirectory(Path.GetDirectoryName(dest));
                    File.Copy(Path.Combine(scratch, rel), dest, true);
                }
                return files;
            }
            finally
            {
                try { Directory.Delete(scratch, true); } catch (IOException) { } catch (UnauthorizedAccessException) { }
            }
        }

        private static IList<string> ExtractCabinet(string rootFull, bool verifyHashes, Action<string, int, int> onFileProgress)
        {
            IDictionary<string, string> manifest = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
            IList<PayloadFile> manifestFiles = EmbeddedPayload.ReadManifest();
            for (int i = 0; i < manifestFiles.Count; i++)
            {
                manifest[manifestFiles[i].RelativePath] = manifestFiles[i].Sha256;
            }
            int totalExpected = manifestFiles.Count;

            string cabinetRoot = CabinetPath(rootFull);
            if (cabinetRoot == null)
                throw new IOException(L.T("Укажите папку TEMP с путём на латинице.", "Use an ASCII path for TEMP."));
            string tempCab = Path.Combine(cabinetRoot, ".fjord-cab-" + Guid.NewGuid().ToString("N").Substring(0, 8) + ".tmp");
            try
            {
                using (Stream cabRes = EmbeddedPayload.OpenCabStream())
                using (FileStream cabOut = new FileStream(tempCab, FileMode.CreateNew, FileAccess.Write, FileShare.None))
                {
                    cabRes.CopyTo(cabOut);
                }

                List<string> extractedRel = new List<string>();
                List<string> extractedAbs = new List<string>();
                Exception callbackError = null;
                int index = 0;

                PspFileCallback cb = delegate(IntPtr ctx, uint notif, IntPtr p1, IntPtr p2)
                {
                    if (notif == SPFILENOTIFY_FILEINCABINET)
                    {
                        try
                        {
                            // x64 FILE_IN_CABINET_INFO_W layout:
                            //   0: PCWSTR NameInCabinet (8 bytes)
                            //   8: DWORD  FileSize      (4 bytes)
                            //  12: DWORD  Win32Error    (4 bytes)
                            //  16: WORD   DosDate       (2 bytes)
                            //  18: WORD   DosTime       (2 bytes)
                            //  20: WORD   DosAttribs    (2 bytes)
                            //  22: WCHAR  FullTargetName[MAX_PATH] (520 bytes)
                            IntPtr namePtr = Marshal.ReadIntPtr(p1, 0);
                            string rawName = Marshal.PtrToStringUni(namePtr);
                            string normRel = NormalizeAndValidateRelativePath(rawName);

                            if (verifyHashes && !manifest.ContainsKey(normRel))
                            {
                                throw new InvalidDataException("Archive entry is not covered by the manifest: " + normRel);
                            }

                            string winRel = normRel.Replace('/', Path.DirectorySeparatorChar);
                            string dest = Path.GetFullPath(Path.Combine(rootFull, winRel));
                            string prefix = rootFull + Path.DirectorySeparatorChar;
                            if (!dest.StartsWith(prefix, StringComparison.OrdinalIgnoreCase))
                            {
                                throw new InvalidDataException("Archive entry escapes target directory: " + rawName);
                            }
                            if (dest.Length >= MAX_WIN32_PATH - 1)
                            {
                                throw new PathTooLongException("Destination path exceeds Win32 MAX_PATH: " + dest);
                            }

                            string parentDir = Path.GetDirectoryName(dest);
                            if (!string.IsNullOrEmpty(parentDir))
                            {
                                Directory.CreateDirectory(parentDir);
                            }

                            string cabinetDest = Path.Combine(cabinetRoot, winRel);
                            if (cabinetDest.Length >= MAX_WIN32_PATH - 1)
                                throw new PathTooLongException("Cabinet target exceeds Win32 MAX_PATH: " + cabinetDest);
                            char[] chars = (cabinetDest + "\0").ToCharArray();
                            Marshal.Copy(chars, 0, IntPtr.Add(p1, 22), chars.Length);

                            index++;
                            if (onFileProgress != null)
                            {
                                onFileProgress(normRel, index, totalExpected);
                            }

                            extractedRel.Add(normRel);
                            extractedAbs.Add(dest);
                            return FILEOP_DOIT;
                        }
                        catch (Exception ex)
                        {
                            callbackError = ex;
                            return FILEOP_ABORT;
                        }
                    }
                    if (notif == SPFILENOTIFY_FILEEXTRACTED)
                    {
                        // x64 FILEPATHS_W: PCWSTR Target (0), PCWSTR Source (8), UINT Win32Error (16)
                        int winErr = Marshal.ReadInt32(p1, 16);
                        if (winErr != 0)
                        {
                            callbackError = new Win32Exception(winErr, "Cabinet file extraction failed (Win32 error " + winErr + ").");
                            return winErr == 0 ? NO_ERROR : (uint)winErr;
                        }
                        return NO_ERROR;
                    }
                    if (notif == SPFILENOTIFY_NEEDNEWCABINET)
                    {
                        callbackError = new InvalidDataException("Unexpected multi-volume cabinet continuation.");
                        return 1;
                    }
                    return NO_ERROR;
                };

                bool ok = SetupIterateCabinetW(tempCab, 0, cb, IntPtr.Zero);
                int lastErr = Marshal.GetLastWin32Error();
                if (callbackError != null)
                {
                    throw callbackError;
                }
                if (!ok)
                {
                    throw new Win32Exception(lastErr, "SetupIterateCabinetW failed (Win32 error " + lastErr + ").");
                }

                // Remove temp CAB immediately before hashing so targetDir is clean.
                TryDeleteFile(tempCab);

                if (verifyHashes)
                {
                    HashSet<string> seen = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
                    for (int i = 0; i < extractedRel.Count; i++)
                    {
                        string rel = extractedRel[i];
                        string abs = extractedAbs[i];
                        if (!seen.Add(rel))
                        {
                            throw new InvalidDataException("Duplicate entry in embedded archive: " + rel);
                        }
                        string expected = manifest[rel];
                        string actual = Sha256OfFile(abs);
                        if (!string.Equals(actual, expected, StringComparison.OrdinalIgnoreCase))
                        {
                            throw new InvalidDataException("SHA-256 mismatch for " + rel
                                + ": expected " + expected + ", got " + actual);
                        }
                    }
                    for (int i = 0; i < manifestFiles.Count; i++)
                    {
                        if (!seen.Contains(manifestFiles[i].RelativePath))
                        {
                            throw new InvalidDataException("Manifest file missing from embedded archive: "
                                + manifestFiles[i].RelativePath);
                        }
                    }
                }

                return extractedRel;
            }
            finally
            {
                TryDeleteFile(tempCab);
            }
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
    }
}
