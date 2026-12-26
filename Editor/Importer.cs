using System;
using System.Collections.Generic;
using System.IO;
using System.IO.Compression;
using System.Linq;
using System.Text;
using UnityEditor;
using UnityEngine;
using CompressionLevel = System.IO.Compression.CompressionLevel;

namespace ImportGuard
{
    /// <summary>
    /// Imports the opened packages one after another, because Unity throws away the unpacked files of all others when one is done.
    /// For new IDs it writes a changed package into Temp and lets Unity import that, so Unity's own importer does all the work.
    /// </summary>
    internal static class Importer
    {
        const string Changed = "Temp/ImportGuard";

        class Ticks { public bool Ticked, Blocked; public PackageFile Planned; }

        static List<Package> s_all;
        static Queue<Package> s_waiting;
        static Dictionary<Package, Dictionary<string, string>> s_maps;
        static List<string> s_problems;
        static List<KeyValuePair<PackageFile, Dictionary<string, string>>> s_check;
        static int s_done;
        static bool s_unityBusy;
        static double s_startedAt;

        public static bool Running => s_all != null;
        internal static Action<string> ShowProblems = text => EditorUtility.DisplayDialog("Import Guard", text, "OK");

        static Importer()
        {
            AssetDatabase.importPackageCompleted += _ => s_unityBusy = false;
            AssetDatabase.importPackageCancelled += _ => s_unityBusy = false;
            AssetDatabase.importPackageFailed += (name, error) => { if (s_unityBusy) s_problems?.Add($"{name}: {error}"); s_unityBusy = false; };
        }

        public static void Start(List<Package> packages)
        {
            Plan.Make(packages);
            s_all = packages;
            s_maps = packages.ToDictionary(p => p, p => Plan.Mode == Duplicates.Normal ? null : Plan.MapFor(p, packages));
            s_waiting = new Queue<Package>(packages.Where(p => p.Files.Any(Wanted)));
            s_problems = new List<string>();
            s_check = new List<KeyValuePair<PackageFile, Dictionary<string, string>>>();
            s_done = 0;
            s_unityBusy = false;
            EditorApplication.update += Next;
        }

        /// <summary>Ticked, and not something your project already provides.</summary>
        public static bool Wanted(PackageFile f) => f.Ticked && f.Outcome != Outcome.KeepYours && !(f.Outcome == Outcome.Shared && f.Unchanged);

        static void Next()
        {
            if (s_unityBusy)
            {
                if (EditorApplication.timeSinceStartup - s_startedAt < 1800) return;
                s_problems.Add("Unity never finished importing a package.");
                s_unityBusy = false;
            }
            if (EditorApplication.isUpdating) return;
            if (s_waiting.Count == 0) { Finish(); return; }

            var package = s_waiting.Dequeue();
            try
            {
                Hand(package);
                s_unityBusy = true;
                s_startedAt = EditorApplication.timeSinceStartup;
                s_done++;
            }
            catch (Exception e)
            {
                Debug.LogException(e);
                s_problems.Add($"{package.Name} was not imported: {e.Message}");
            }
            finally { Store.ClearProgress(); }
        }

        static void Hand(Package package)
        {
            Store.Progress(package.Name, 0.1f);
            var wanted = package.Files.ToDictionary(f => f.Guid + f.Path, f => f);

            if (!Directory.Exists(Path.GetDirectoryName(package.All[0].Source)))
            {
                // An earlier import removed the unpacked files.
                if (package.ChangedOnDisk) throw new InvalidOperationException("the file changed after it was checked. Open it again.");
                Reload(package, PackageGate.Unpack(package.FilePath), wanted);
            }

            if (s_maps[package] != null)
            {
                string changed = Rewrite(package, s_maps[package]);
                var items = PackageGate.Unpack(changed);
                if (items == null || items.Length == 0) throw new InvalidOperationException("the copy with new IDs could not be read.");
                package.Items = items;
                package.SetItems(items);
                foreach (var f in package.Files)
                {
                    f.Ticked = true;
                    // Unity's own verdict, right before importing: nothing of yours may be in the way.
                    if (f.Type != PackageFile.Settings && !f.IsFolder && !f.Unchanged && (f.Exists || f.Conflict || f.SameId))
                        throw new InvalidOperationException($"{f.Path} would overwrite something, so it was stopped.");
                }
            }
            PackageFile.WriteTicks(package.Files, package.Folders);
            PackageGate.Import(package);
        }

        static void Reload(Package package, Array items, Dictionary<string, PackageFile> before)
        {
            if (items == null) throw new InvalidOperationException("the file could not be read again.");
            package.SetItems(items);
            foreach (var f in package.Files)
                if (before.TryGetValue(f.Guid + f.Path, out var old))
                {
                    f.Ticked = old.Ticked && f.CanTick;
                    f.Blocked = old.Blocked;
                    f.Outcome = old.Outcome;
                    f.NewGuid = old.NewGuid;
                    f.NewPath = old.NewPath;
                }
        }

        // ---- A package with new IDs ----

        static string Rewrite(Package package, Dictionary<string, string> map)
        {
            Directory.CreateDirectory(Changed);
            string file = $"{Changed}/{s_done}.unitypackage";
            var files = package.Files.Where(Wanted).ToList();
            var trusted = new List<FileReport>();

            // Folders come along when something in them does, so their IDs and labels survive.
            var finalFolders = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
            foreach (var f in files) for (int i = f.FinalPath.LastIndexOf('/'); i > 0; i = f.FinalPath.LastIndexOf('/', i - 1)) finalFolders.Add(f.FinalPath.Substring(0, i));

            using (var stream = File.Create(file))
            using (var gzip = new GZipStream(stream, CompressionLevel.Fastest))
            {
                foreach (var folder in package.Folders)
                {
                    string path = FolderPath(folder, files);
                    if (path == null || !finalFolders.Contains(path) || Directory.Exists(path)) continue;
                    WriteEntry(gzip, NewId(folder, map), path, null, 0, Meta(folder, map), null);
                }
                for (int n = 0; n < files.Count; n++)
                {
                    if (n % 50 == 0) Store.Progress(package.Name + " (new IDs)", (float)n / files.Count);
                    var f = files[n];
                    var ids = map;
                    // Two shaders can't share a name, and a locked shader's name holds the ID of its material.
                    if (f.LockId != null && f.Outcome == Outcome.NewId && !map.ContainsKey(f.LockId)) ids = new Dictionary<string, string>(map) { [f.LockId] = f.NewLockId };

                    byte[] content = null;
                    if (File.Exists(f.Source) && Ids.CanHoldIds(f.Type) && f.Type != PackageFile.Settings && f.Size < 1 << 30)
                    {
                        content = File.ReadAllBytes(f.Source);
                        if (Ids.Swap(content, ids) == 0) content = null;
                        else if (f.Blocked) trusted.Add(new FileReport { path = f.FinalPath, sha256 = Sha(content) }); // You allowed this file; only its IDs changed.
                    }
                    WriteEntry(gzip, NewId(f, map), f.FinalPath, content, f.Size, Meta(f, map), f.IsFolder ? null : f.Source, f.PreviewPath);
                    if (f.Outcome != Outcome.Normal && !f.IsFolder) s_check.Add(new KeyValuePair<PackageFile, Dictionary<string, string>>(f, map));
                }
                gzip.Write(new byte[1024], 0, 1024);
            }
            if (trusted.Count > 0) Store.Trust(trusted);
            return file;
        }

        static string NewId(PackageFile f, Dictionary<string, string> map) => map.TryGetValue(f.Guid, out var id) ? id : f.Guid;

        static byte[] Meta(PackageFile f, Dictionary<string, string> map)
        {
            if (!File.Exists(f.Source + ".meta")) return null;
            var meta = File.ReadAllBytes(f.Source + ".meta");
            Ids.Swap(meta, map);
            return meta;
        }

        /// <summary>Where a folder ends up, going by a file inside it.</summary>
        static string FolderPath(PackageFile folder, List<PackageFile> files)
        {
            var inside = files.FirstOrDefault(f => f.Outcome == Outcome.NewId && f.Path.StartsWith(folder.Path + "/", StringComparison.OrdinalIgnoreCase));
            if (Plan.Mode != Duplicates.Copy || inside == null) return folder.Path;
            string rest = inside.Path.Substring(folder.Path.Length);
            return inside.FinalPath.EndsWith(rest, StringComparison.Ordinal) ? inside.FinalPath.Substring(0, inside.FinalPath.Length - rest.Length) : null;
        }

        static void WriteEntry(Stream tar, string id, string path, byte[] content, long size, byte[] meta, string source, string preview = null)
        {
            Header(tar, id + "/", 0, true);
            if (content != null) { Header(tar, id + "/asset", content.Length, false); tar.Write(content, 0, content.Length); Pad(tar, content.Length); }
            else if (source != null && File.Exists(source)) Copy(tar, id + "/asset", source);
            if (meta != null) { Header(tar, id + "/asset.meta", meta.Length, false); tar.Write(meta, 0, meta.Length); Pad(tar, meta.Length); }
            var name = Encoding.UTF8.GetBytes(path + "\n00");
            Header(tar, id + "/pathname", name.Length, false);
            tar.Write(name, 0, name.Length);
            Pad(tar, name.Length);
        }

        static void Copy(Stream tar, string name, string file)
        {
            using (var stream = File.OpenRead(file))
            {
                Header(tar, name, stream.Length, false);
                stream.CopyTo(tar);
                Pad(tar, stream.Length);
            }
        }

        static void Pad(Stream tar, long size) { int rest = (int)(size % 512); if (rest > 0) tar.Write(new byte[512 - rest], 0, 512 - rest); }

        static void Header(Stream tar, string name, long size, bool folder)
        {
            var block = new byte[512];
            void Put(int at, string text) => Encoding.ASCII.GetBytes(text, 0, text.Length, block, at);
            Put(0, name);
            Put(100, "0000777"); Put(108, "0000000"); Put(116, "0000000");
            Put(124, Convert.ToString(size, 8).PadLeft(11, '0'));
            Put(136, "14550137052");
            Put(148, "        ");
            block[156] = (byte)(folder ? '5' : '0');
            Put(257, "ustar  ");
            Put(148, Convert.ToString(block.Sum(b => (int)b), 8).PadLeft(6, '0'));
            block[154] = 0;
            tar.Write(block, 0, 512);
        }

        static string Sha(byte[] content)
        {
            using (var sha = System.Security.Cryptography.SHA256.Create()) return BitConverter.ToString(sha.ComputeHash(content)).Replace("-", "").ToLowerInvariant();
        }

        // ---- Afterwards ----

        static void Finish()
        {
            EditorApplication.update -= Next;
            var mode = Plan.Mode;
            try
            {
                if (s_check.Count > 0) Verify();
                if (Directory.Exists(Changed)) Directory.Delete(Changed, true);
            }
            catch (Exception e) { Debug.LogException(e); s_problems.Add("The result could not be checked: " + e.Message); }

            var problems = s_problems;
            s_all = null; s_waiting = null; s_maps = null; s_problems = null; s_check = null;
            Plan.Mode = Duplicates.Normal;
            if (problems.Count > 0)
            {
                Debug.LogError("[Import Guard] " + string.Join("\n", problems));
                ShowProblems(string.Join("\n\n", problems.Take(8)));
            }
        }

        /// <summary>Reads the imported files back: every one has its new ID, and none still points at an old one.</summary>
        static void Verify()
        {
            int moved = 0, links = 0;
            foreach (var pair in s_check)
            {
                var f = pair.Key;
                var map = pair.Value;
                string id = NewId(f, map);
                if (AssetDatabase.GUIDToAssetPath(id) != f.FinalPath) { s_problems.Add($"{f.FinalPath} did not get its new ID."); continue; }
                if (f.Outcome == Outcome.NewId) moved++;
                if (!Ids.CanHoldIds(f.Type)) continue;

                var old = new HashSet<string>(map.Keys);
                var back = new HashSet<string>(map.Values);
                foreach (string file in new[] { f.FinalPath, f.FinalPath + ".meta" })
                {
                    var found = Ids.FindKnown(File.ReadAllBytes(file), old);
                    if (found.Count > 0) s_problems.Add($"{file} still points at {found.Count} old file(s).");
                }
                foreach (string link in Ids.Find(f.FinalPath, f.Type).Where(back.Contains))
                {
                    links++;
                    if (string.IsNullOrEmpty(AssetDatabase.GUIDToAssetPath(link))) s_problems.Add($"{f.FinalPath} points at a file that isn't there.");
                }
            }
            Debug.Log($"[Import Guard] {moved} file(s) got a new ID. Checked {links} link(s) between them, {(s_problems.Count == 0 ? "all fine" : s_problems.Count + " problem(s)")}.");
        }
    }
}
