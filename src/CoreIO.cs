// Jusur — atomic file writes, DPAPI (LocalMachine) protection, rotating logs.
using System;
using System.IO;
using System.Security.Cryptography;
using System.Text;

namespace Jusur
{
    public static class AtomicFile
    {
        private static readonly Encoding Utf8NoBom = new UTF8Encoding(false);

        public static void WriteAllText(string path, string content)
        {
            string dir = Path.GetDirectoryName(path);
            if (!string.IsNullOrEmpty(dir)) Directory.CreateDirectory(dir);
            string tmp = path + ".tmp-" + Guid.NewGuid().ToString("N");
            using (FileStream fs = new FileStream(tmp, FileMode.Create, FileAccess.Write, FileShare.None))
            {
                byte[] bytes = Utf8NoBom.GetBytes(content ?? "");
                fs.Write(bytes, 0, bytes.Length);
                fs.Flush(true);
            }
            Replace(tmp, path);
        }

        public static void WriteAllBytes(string path, byte[] bytes)
        {
            string dir = Path.GetDirectoryName(path);
            if (!string.IsNullOrEmpty(dir)) Directory.CreateDirectory(dir);
            string tmp = path + ".tmp-" + Guid.NewGuid().ToString("N");
            using (FileStream fs = new FileStream(tmp, FileMode.Create, FileAccess.Write, FileShare.None))
            {
                fs.Write(bytes, 0, bytes.Length);
                fs.Flush(true);
            }
            Replace(tmp, path);
        }

        private static void Replace(string tmp, string path)
        {
            if (File.Exists(path))
            {
                try { File.Replace(tmp, path, null); return; }
                catch (PlatformNotSupportedException) { }
                catch (IOException) { }
                // Fallback for filesystems/runtimes where Replace is limited:
                // copy over then remove the temp (still crash-safer than a
                // direct truncate because the temp held the full content).
                File.Copy(tmp, path, true);
                File.Delete(tmp);
            }
            else
            {
                File.Move(tmp, path);
            }
        }

        public static string ReadAllTextShared(string path)
        {
            using (FileStream fs = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.ReadWrite))
            using (StreamReader sr = new StreamReader(fs, Utf8NoBom))
                return sr.ReadToEnd();
        }
    }

    public static class Dpapi
    {
        public static bool IsSupported
        {
            get { return Environment.OSVersion.Platform == PlatformID.Win32NT; }
        }

        public static string ProtectBase64(string plain)
        {
            if (plain == null) plain = "";
            byte[] data = Encoding.UTF8.GetBytes(plain);
            byte[] enc = ProtectedData.Protect(data, null, DataProtectionScope.LocalMachine);
            return Convert.ToBase64String(enc);
        }

        public static string UnprotectBase64(string base64)
        {
            if (string.IsNullOrEmpty(base64)) return "";
            byte[] enc = Convert.FromBase64String(base64);
            byte[] data = ProtectedData.Unprotect(enc, null, DataProtectionScope.LocalMachine);
            return Encoding.UTF8.GetString(data);
        }
    }

    // Append-only JSONL log with size rotation (maxBytes, keep N backups).
    public sealed class RotatingLog
    {
        private readonly object _lock = new object();
        private readonly string _path;
        private readonly long _maxBytes;
        private readonly int _backups;

        public RotatingLog(string path, long maxBytes, int backups)
        {
            _path = path; _maxBytes = maxBytes; _backups = backups;
        }

        public string Path { get { return _path; } }

        public void AppendLine(string line)
        {
            lock (_lock)
            {
                try
                {
                    string dir = System.IO.Path.GetDirectoryName(_path);
                    if (!string.IsNullOrEmpty(dir)) Directory.CreateDirectory(dir);
                    RotateIfNeeded();
                    using (FileStream fs = new FileStream(_path, FileMode.Append, FileAccess.Write, FileShare.Read))
                    using (StreamWriter sw = new StreamWriter(fs, new UTF8Encoding(false)))
                    {
                        sw.Write(line);
                        sw.Write("\r\n");
                    }
                }
                catch { /* logging must never crash the product */ }
            }
        }

        private void RotateIfNeeded()
        {
            try
            {
                FileInfo fi = new FileInfo(_path);
                if (!fi.Exists || fi.Length < _maxBytes) return;
                for (int i = _backups; i >= 1; i--)
                {
                    string src = i == 1 ? _path : _path + "." + (i - 1);
                    string dst = _path + "." + i;
                    if (File.Exists(dst)) File.Delete(dst);
                    if (File.Exists(src)) File.Move(src, dst);
                }
            }
            catch { }
        }
    }
}
