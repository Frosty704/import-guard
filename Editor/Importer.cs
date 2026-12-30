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
    /// For new IDs and other folders it writes a changed package into Temp and lets Unity import that, so Unity's own importer does all the work.
    /// </summary>
    internal static class Importer
    {
        const string Changed = "Temp/ImportGuard";

        static List<Package> s_all;
        static Queue<Package> s_waiting;
        static Dictionary<Package, Dictionary<string, string>> s_maps;
        static List<string> s_problems;
        static HashSet<string> s_brought; // Places the packages before this one have filled.
        static List<KeyValuePair<PackageFile, Dictionary<string, string>>> s_check;
        static List<KeyValuePair<string, string>> s_parents; // Imported prefabs and the IDs they are built on.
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
            s_maps = packages.ToDictionary(p => p, p => Plan.Mode != Duplicates.Normal ? Plan.MapFor(p, packages) : p.Files.Any(f => Wanted(f) && f.FinalPath != f.UnityPath) ? new Dictionary<string, string>() : null);
            s_waiting = new Queue<Package>(packages.Where(p => p.Files.Any(Wanted)));
            s_problems = new List<string>();
            s_brought = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
            s_check = new List<KeyValuePair<PackageFile, Dictionary<string, string>>>();
            s_parents = packages.SelectMany(p => p.Files).Where(Wanted).SelectMany(f => f.Parents.Select(p => new KeyValuePair<string, string>(f.FinalPath, s_maps[f.Package] != null && s_maps[f.Package].TryGetValue(p.Id, out var id) ? id : p.Id))).ToList();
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
            var before = package.All;
            var planned = package.Files.Where(Wanted).ToList();

            if (!Directory.Exists(Path.GetDirectoryName(package.All[0].Source)))
            {
                // An earlier import removed the unpacked files.
                if (package.ChangedOnDisk) throw new InvalidOperationException("the file changed after it was checked. Open it again.");
                Reload(package, PackageGate.Unpack(package.FilePath), before);
            }

            if (s_maps[package] != null)
            {
                string changed = Rewrite(package, s_maps[package]);
                var items = PackageGate.Unpack(changed);
                if (items == null || items.Length == 0) throw new InvalidOperationException("the prepared copy could not be read.");
                package.SetItems(items);
                var plan = planned.ToDictionary(f => NewId(f, s_maps[package]), f => f);
                foreach (var f in package.Files)
                {
                    f.Ticked = true;
                    // Unity's own verdict, right before importing: nothing of yours may be in the way that the window didn't mention.
                    if (f.Type == PackageFile.Settings || f.IsFolder || f.Unchanged) continue;
                    bool mentioned = Plan.Mode == Duplicates.Normal && (s_brought.Contains(f.Path) || plan.TryGetValue(f.Guid, out var p) && f.Path == p.Path
                        && (!f.Exists || p.Exists) && (!f.Conflict || p.Conflict) && (!f.SameId || p.SameId));
                    if (!mentioned && (f.Exists || f.Conflict || f.SameId))
                        throw new InvalidOperationException($"{f.Path} would overwrite something, so it was stopped.");
                }
            }
            PackageFile.WriteTicks(package.Files, package.Folders);
            PackageGate.Import(package);
            s_brought.UnionWith(planned.Select(f => f.FinalPath));
        }

        static void Reload(Package package, Array items, List<PackageFile> before)
        {
            if (items == null) throw new InvalidOperationException("the file could not be read again.");
            package.SetItems(items);
            var old = before.ToDictionary(f => f.Guid + f.Original, f => f);
            foreach (var f in package.All) if (old.TryGetValue(f.Guid + f.Original, out var o)) f.TakeOver(o);
        }

        // ---- A package with new IDs or places ----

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
                    if (n % 50 == 0) Store.Progress(package.Name + " (preparing)", (float)n / files.Count);
                    var f = files[n];
                    var ids = map;
                    // Two shaders can't share a name, and a locked shader's name holds the ID of its material.
                    if (f.LockId != null && f.Outcome == Outcome.NewId && !map.ContainsKey(f.LockId)) ids = new Dictionary<string, string>(map) { [f.LockId] = f.NewLockId };

                    byte[] content = null;
                    if (ids.Count > 0 && File.Exists(f.Source) && Ids.CanHoldIds(f.Type) && f.Type != PackageFile.Settings && f.Size < 1 << 30)
                    {
                        content = File.ReadAllBytes(f.Source);
                        if (Ids.Swap(content, ids) == 0) content = null;
                        else if (f.Blocked) trusted.Add(new FileReport { path = f.FinalPath, sha256 = Sha(content) }); // You allowed this file; only its IDs changed.
                    }
                    WriteEntry(gzip, NewId(f, map), f.FinalPath, content, f.Size, Meta(f, map), f.IsFolder ? null : f.Source, f.PreviewPath);
                    if ((f.Outcome != Outcome.Normal || f.FinalPath != f.UnityPath) && !f.IsFolder) s_check.Add(new KeyValuePair<PackageFile, Dictionary<string, string>>(f, map));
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
            if (map.Count > 0) Ids.Swap(meta, map);
            return meta;
        }

        /// <summary>Where a folder ends up, going by a file inside it.</summary>
        static string FolderPath(PackageFile folder, List<PackageFile> files)
        {
            if (folder.Placed == null) return null; // Left out.
            var inside = files.FirstOrDefault(f => f.Outcome == Outcome.NewId && f.Placed.StartsWith(folder.Placed + "/", StringComparison.OrdinalIgnoreCase));
            if (Plan.Mode != Duplicates.Copy || inside == null) return folder.Placed;
            string rest = inside.Placed.Substring(folder.Placed.Length);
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
            try
            {
                if (s_check.Count > 0) Verify();
                if (Directory.Exists(Changed)) Directory.Delete(Changed, true);
                var broken = s_parents.Where(p => File.Exists(p.Key) && !Missing.InProject(p.Value)).Select(p => p.Key).Distinct().ToList();
                if (broken.Count > 0) Debug.LogWarning($"[Import Guard] {broken.Count} imported file(s) use a prefab or model your project doesn't have, so they are broken or incomplete. The package didn't bring it. If it has a patcher, run that. Otherwise import the original avatar or asset first.\n" + string.Join("\n", broken));
            }
            catch (Exception e) { Debug.LogException(e); s_problems.Add("The result could not be checked: " + e.Message); }

            var problems = s_problems;
            s_all = null; s_waiting = null; s_maps = null; s_problems = null; s_check = null; s_brought = null; s_parents = null;
            Plan.Mode = Duplicates.Normal;
            Place.Reset();
            if (problems.Count > 0)
            {
                Debug.LogError("[Import Guard] " + string.Join("\n", problems));
                ShowProblems(string.Join("\n\n", problems.Take(8)));
            }
        }

        /// <summary>Reads the imported files back: every one has its new ID and place, and none still points at an old one.</summary>
        static void Verify()
        {
            int renewed = 0, moved = 0, links = 0;
            foreach (var pair in s_check)
            {
                var f = pair.Key;
                var map = pair.Value;
                string id = NewId(f, map);
                // When something is overwritten, Unity decides which ID stays.
                bool overwrites = f.Outcome == Outcome.Normal && (f.SameId || f.Conflict || f.TwiceIn != null);
                if (overwrites ? !File.Exists(f.FinalPath) : AssetDatabase.GUIDToAssetPath(id) != f.FinalPath) { s_problems.Add($"{f.FinalPath} did not arrive as planned."); continue; }
                if (f.Outcome == Outcome.NewId) renewed++; else moved++;
                if (map.Count == 0 || !Ids.CanHoldIds(f.Type)) continue;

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
            string result = s_problems.Count == 0 ? "all fine" : s_problems.Count + " problem(s)";
            if (renewed > 0) Debug.Log($"[Import Guard] {renewed} file(s) got a new ID. Checked {links} link(s) between them, {result}.");
            if (moved > 0) Debug.Log($"[Import Guard] {moved} file(s) went to another place than the package says, {result}.");
        }
    }
}
