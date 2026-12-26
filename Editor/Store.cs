using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using UnityEditor;
using UnityEditor.Compilation;
using UnityEngine;

namespace ImportGuard
{
    [Serializable]
    internal class QuarantinedFile
    {
        public FileReport report;
        public string storedAt;
        public string time;
        public bool seen;
    }

    /// <summary>
    /// Per-project data in UserSettings/ImportGuard. Unity never imports from there,
    /// and unlike Library it survives a cache wipe.
    /// </summary>
    internal static class Store
    {
        public const string Folder = "UserSettings/ImportGuard";
        const string TrustedFile = Folder + "/trusted.txt", ListFile = Folder + "/quarantine.json";

        [Serializable] class FileList { public List<QuarantinedFile> files = new List<QuarantinedFile>(); }

        static HashSet<string> s_trusted;
        static FileList s_list;

        /// <summary>False until the first project scan. Files that were already here must not be swept into quarantine.</summary>
        public static bool Ready => File.Exists(TrustedFile);

        static HashSet<string> Trusted => s_trusted ??= new HashSet<string>(Ready ? File.ReadAllLines(TrustedFile) : new string[0]);
        public static List<QuarantinedFile> Quarantined => (s_list ??= LoadList()).files;

        public static bool IsTrusted(FileReport r) => !string.IsNullOrEmpty(r.sha256) && Trusted.Contains(r.sha256);

        public static void Trust(IEnumerable<FileReport> reports)
        {
            foreach (var r in reports) if (!string.IsNullOrEmpty(r.sha256)) Trusted.Add(r.sha256);
            SaveTrusted();
        }

        public static void Distrust(FileReport r)
        {
            if (!string.IsNullOrEmpty(r.sha256) && Trusted.Remove(r.sha256)) SaveTrusted();
        }

        static void SaveTrusted()
        {
            Directory.CreateDirectory(Folder);
            File.WriteAllLines(TrustedFile, Trusted);
        }

        public static void SaveList()
        {
            Directory.CreateDirectory(Folder);
            File.WriteAllText(ListFile, JsonUtility.ToJson(s_list ?? new FileList(), true));
        }

        static FileList LoadList()
        {
            try { if (File.Exists(ListFile)) return JsonUtility.FromJson<FileList>(File.ReadAllText(ListFile)) ?? new FileList(); }
            catch (Exception e) { Debug.LogWarning("[Import Guard] Could not read the quarantine list: " + e.Message); }
            return new FileList();
        }

        static string s_ownFolder;

        public static bool IsOwnFile(string path)
        {
            if (s_ownFolder == null)
            {
                string asmdef = CompilationPipeline.GetAssemblyDefinitionFilePathFromAssemblyName("ImportGuard.Editor");
                s_ownFolder = string.IsNullOrEmpty(asmdef) ? "" : Path.GetDirectoryName(Path.GetDirectoryName(asmdef)).Replace('\\', '/') + "/";
            }
            return s_ownFolder.Length > 0 && !string.IsNullOrEmpty(path) && path.Replace('\\', '/').StartsWith(s_ownFolder, StringComparison.OrdinalIgnoreCase);
        }

        /// <summary>
        /// Loose files in Assets. Packages/ is left out: VCC and the Package Manager put those there on purpose,
        /// and pulling one file out of the VRChat SDK during an update would break it.
        /// </summary>
        public static bool IsWatched(string path) => path.StartsWith("Assets/", StringComparison.OrdinalIgnoreCase) && !IsHidden(path) && !IsOwnFile(path);

        /// <summary>Checks what is already in Assets, most serious first. Changes nothing.</summary>
        public static List<FileReport> ScanProject()
        {
            try
            {
                var jobs = Directory.EnumerateFiles("Assets", "*", SearchOption.AllDirectories)
                    .Select(f => f.Replace('\\', '/'))
                    .Where(f => !f.EndsWith(".meta") && IsWatched(f))
                    .Select(f => new Scanner.Job { AssetPath = f, File = f, Meta = f + ".meta" })
                    .ToList();
                return Scanner.ScanAll(jobs, p => Progress("the files already in this project", p)).Where(r => r != null).OrderByDescending(r => r.Level).ThenBy(r => r.path).ToList();
            }
            finally { ClearProgress(); }
        }

        public static void Progress(string what, float amount)
        {
            if (!Application.isBatchMode) EditorUtility.DisplayProgressBar("Import Guard", "Checking " + what, amount);
        }

        public static void ClearProgress()
        {
            if (!Application.isBatchMode) EditorUtility.ClearProgressBar();
        }

        // Unity ignores these too.
        static bool IsHidden(string path) => path.Split('/').Any(part => part.StartsWith(".") || part.EndsWith("~"));
    }
}
