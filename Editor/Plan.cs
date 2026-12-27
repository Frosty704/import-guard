using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Text;
using System.Text.RegularExpressions;
using UnityEditor;

namespace ImportGuard
{
    /// <summary>What to do with files that clash with ones you already have.</summary>
    internal enum Duplicates
    {
        Normal,   // Like Unity: the same place gets overwritten.
        KeepBoth, // Clashing files get a new ID or place. Nothing of yours is overwritten.
        Copy      // Everything gets new IDs, in a folder of its own.
    }

    internal enum Outcome { Normal, NewId, Moved, KeepYours, Shared }

    /// <summary>
    /// Decides which files get a new ID (GUID) and where they go. Nothing is written here.
    /// Code can't exist twice (two classes or shaders with one name is an error), so code is always shared,
    /// together with every file that code looks up by ID.
    /// </summary>
    internal static class Plan
    {
        public static Duplicates Mode;

        static readonly HashSet<string> Code = new HashSet<string>((".cs .dll .so .dylib .bundle .asmdef .asmref .rsp .shader .cginc .hlsl .glsl .compute .raytrace .shadergraph .shadersubgraph .orlshader .orlsource .lilblock .lilinternal .lilcontainer .lcp .uxml .uss .tss").Split(' '));
        static readonly Regex LockedShader = new Regex(@"Shader\s+""Hidden/Locked/[^""]*?([0-9a-f]{32})", RegexOptions.CultureInvariant);

        /// <summary>Old ID to new ID, for one package. Its own files come first, then the other packages opened with it.</summary>
        public static Dictionary<string, string> MapFor(Package package, List<Package> all)
        {
            var map = new Dictionary<string, string>();
            foreach (var p in all.OrderBy(p => p == package))
                foreach (var f in p.All)
                {
                    if (p != package && !f.Ticked && !p.Folders.Contains(f)) continue;
                    if (f.NewGuid != null) map[f.Guid] = f.NewGuid;
                    else if (p == package && f.Ticked) map.Remove(f.Guid);
                }
            return map;
        }

        public static void Make(List<Package> packages)
        {
            foreach (var f in packages.SelectMany(p => p.All)) { f.Outcome = Outcome.Normal; f.NewGuid = f.NewPath = f.Note = null; }
            if (Mode == Duplicates.Normal) return;

            var files = packages.SelectMany(p => p.Files).Where(f => f.Ticked && f.Type != PackageFile.Settings).ToList();
            var shared = Mode == Duplicates.Copy ? SharedFiles(packages) : null;
            var copies = shared == null ? new List<PackageFile>() : files.Where(f => !shared.Contains(f)).ToList();

            var newIds = new Dictionary<string, string>();   // The same file in two packages has to stay one file.
            var taken = new Dictionary<string, PackageFile>(StringComparer.OrdinalIgnoreCase);
            var byId = new Dictionary<string, PackageFile>();
            var moveTo = CopyFolders(copies);

            foreach (var f in copies)
            {
                if (byId.TryGetValue(f.Guid, out var twin) && SameContent(twin.Source, f.Source))
                {
                    Set(f, Outcome.NewId, twin.NewGuid, twin.NewPath, twin.Note);
                    continue;
                }
                string path = moveTo(f);
                while (taken.ContainsKey(path) || File.Exists(path)) path = InSubfolder(path, f.Package.Name, taken);
                Set(f, Outcome.NewId, NewId(), path, "This is a separate copy with its own ID.");
                taken[path] = f;
                if (!byId.ContainsKey(f.Guid)) byId[f.Guid] = f;
            }

            foreach (var f in files.Except(copies))
            {
                bool code = IsCode(f);
                if (byId.TryGetValue(f.Guid, out var twin) || taken.TryGetValue(f.Path, out twin))
                {
                    // Two of the opened packages have it.
                    if (twin.Guid == f.Guid && SameContent(twin.Source, f.Source)) { Set(f, twin.Outcome, twin.NewGuid, twin.NewPath, twin.Note); continue; }
                    if (code || SameContent(twin.Source, f.Source))
                    {
                        Set(f, Outcome.KeepYours, twin.NewGuid ?? twin.Guid, null, $"{twin.Package.Name} already brings this file, and there can only be one.");
                        continue;
                    }
                    Set(f, Outcome.NewId, NewId(), Free(f, taken), $"{twin.Package.Name} has a different file with this ID or in this place, so this one gets its own.");
                }
                else if (f.Unchanged) Set(f, Outcome.Shared, null, null, "Already in your project, and there can only be one of it. The copy uses it.");
                else if (f.SameId)
                {
                    if (SameFile(f, f.ExistingPath) || code && System.IO.Path.GetFileName(f.ExistingPath) == System.IO.Path.GetFileName(f.Path))
                        Set(f, Outcome.KeepYours, null, null, $"You already have this at {f.ExistingPath}, so that one is used.");
                    else Set(f, Outcome.NewId, NewId(), Free(f, taken), $"Your project uses this ID for {f.ExistingPath}, so this gets its own.");
                }
                else if (f.Conflict)
                {
                    if (code || SameFile(f, f.Path)) Set(f, Outcome.KeepYours, AssetDatabase.AssetPathToGUID(f.Path), null, "You already have this file, so yours is used.");
                    else Set(f, Outcome.Moved, null, Free(f, taken), "Your project has a different file in this place, so this one goes next to it.");
                }
                else if (f.Exists)
                {
                    if (code) Set(f, Outcome.KeepYours, null, null, "You already have a version of this code, and there can only be one, so yours is kept.");
                    else Set(f, Outcome.NewId, NewId(), Free(f, taken), "You already have a version of this file, so this one gets its own ID.");
                }
                else if (shared != null) Set(f, Outcome.Shared, null, null, "There can only be one of this, so it is imported normally and the copy uses it.");

                if (f.Outcome == Outcome.KeepYours) continue;
                taken[f.FinalPath] = f;
                if (!byId.ContainsKey(f.Guid)) byId[f.Guid] = f;
            }

            foreach (var f in packages.SelectMany(p => p.Folders))
                if (Mode == Duplicates.Copy) f.NewGuid = newIds.TryGetValue(f.Guid, out var id) ? id : newIds[f.Guid] = NewId();
                else if (AssetDatabase.IsValidFolder(f.Path)) f.NewGuid = AssetDatabase.AssetPathToGUID(f.Path);
                else if (f.SameId) f.NewGuid = NewId();

            foreach (var f in packages.SelectMany(p => p.Folders)) if (f.NewGuid == f.Guid) f.NewGuid = null;
        }

        static void Set(PackageFile f, Outcome outcome, string guid, string path, string note)
        {
            f.Outcome = outcome;
            f.NewGuid = guid == f.Guid ? null : guid;
            f.NewPath = path;
            f.Note = note;
        }

        static string NewId() => System.Guid.NewGuid().ToString("N");

        /// <summary>Marks files that differ between the opened packages but share an ID or a place.</summary>
        public static void FindTwins(List<Package> packages)
        {
            var seen = new Dictionary<string, PackageFile>(StringComparer.OrdinalIgnoreCase);
            foreach (var f in packages.SelectMany(p => p.Files).Where(f => !f.IsFolder && f.Type != PackageFile.Settings))
            {
                f.TwiceIn = null;
                foreach (string key in new[] { f.Guid, f.Path })
                    if (!seen.TryGetValue(key, out var other)) seen[key] = f;
                    else if (other.Package != f.Package && !SameContent(other.Source, f.Source)) { f.TwiceIn = other.Package.Name; other.TwiceIn ??= f.Package.Name; }
            }
        }

        // ---- Shared files ----

        public static bool IsCode(PackageFile f)
        {
            if (f.Path.StartsWith("Packages/", StringComparison.OrdinalIgnoreCase)) return true;
            // Locked Poiyomi shaders belong to one material each. The ones in the shared cache are found by their name.
            if (f.LockId != null) return false;
            if (Code.Contains(f.Type)) return true;
            return f.Type == ".asset" && f.IsUdonProgram;
        }

        /// <summary>Tools load what is in these folders by its place, so moving a copy there would do nothing or break them.</summary>
        static bool InSpecialFolder(string path) => ("/" + path).IndexOf("/Editor/", StringComparison.OrdinalIgnoreCase) >= 0 || ("/" + path).IndexOf("/Resources/", StringComparison.OrdinalIgnoreCase) >= 0
            || ("/" + path).IndexOf("/Gizmos/", StringComparison.OrdinalIgnoreCase) >= 0 || path.StartsWith("Assets/StreamingAssets/", StringComparison.OrdinalIgnoreCase) || path.StartsWith("Assets/SerializedUdonPrograms/", StringComparison.OrdinalIgnoreCase);

        static HashSet<PackageFile> SharedFiles(List<Package> packages)
        {
            var shared = new HashSet<PackageFile>();
            var byId = packages.SelectMany(p => p.Files).ToLookup(f => f.Guid);
            var queue = new Queue<PackageFile>(packages.SelectMany(p => p.Files).Where(f => IsCode(f) || InSpecialFolder(f.Original)));
            while (queue.Count > 0)
            {
                var f = queue.Dequeue();
                if (!shared.Add(f)) continue;
                foreach (string id in f.References) foreach (var used in byId[id]) queue.Enqueue(used);
            }
            return shared;
        }

        /// <summary>Checks a shader's name for the material ID that locking puts in it.</summary>
        public static string LockIdOf(string file, string path)
        {
            if (!path.EndsWith(".shader", StringComparison.OrdinalIgnoreCase) || path.IndexOf("LockedShaderCache", StringComparison.OrdinalIgnoreCase) >= 0) return null;
            using (var reader = new StreamReader(file))
            {
                var head = new char[65536];
                int length = reader.ReadBlock(head, 0, head.Length);
                var m = LockedShader.Match(new string(head, 0, length));
                return m.Success ? m.Groups[1].Value : null;
            }
        }

        // ---- Places ----

        /// <summary>"Assets/Creator/Outfit/..." becomes "Assets/Creator/Outfit 2/...". In a place you chose yourself, only when "Outfit" is there already.</summary>
        static Func<PackageFile, string> CopyFolders(List<PackageFile> copies)
        {
            var bases = new Dictionary<string, KeyValuePair<string, string>>(StringComparer.OrdinalIgnoreCase);
            string root = Place.Target ?? "Assets";
            // The first folder below the place everything goes into.
            string Top(string path)
            {
                int start = path.StartsWith(root + "/", StringComparison.OrdinalIgnoreCase) ? root.Length + 1 : path.IndexOf('/') + 1, slash = path.IndexOf('/', start);
                return slash < 0 ? "" : path.Substring(0, slash);
            }

            foreach (var group in copies.GroupBy(f => Top(f.Placed), StringComparer.OrdinalIgnoreCase))
            {
                if (group.Key.Length == 0) continue;
                string common = null;
                foreach (var f in group)
                {
                    string folder = Place.Parent(f.Placed);
                    common ??= folder;
                    while (!(folder + "/").StartsWith(common + "/", StringComparison.OrdinalIgnoreCase)) common = common.Substring(0, common.LastIndexOf('/'));
                }
                bases[group.Key] = new KeyValuePair<string, string>(common, Place.Changed && !Directory.Exists(common) ? common : FreeFolder(common));
            }
            return f =>
            {
                string top = Top(f.Placed);
                if (top.Length > 0) return bases[top].Value + f.Placed.Substring(bases[top].Key.Length);
                if (Place.Changed) return f.Placed; // You chose to have it directly in this folder.
                return FreeFolder("Assets/" + f.Package.Name) + "/" + Place.Name(f.Placed);
            };
        }

        static string FreeFolder(string folder)
        {
            var numbered = Regex.Match(folder, @"^(.*) (\d{1,3})$");
            string name = numbered.Success ? numbered.Groups[1].Value : folder;
            int n = numbered.Success ? int.Parse(numbered.Groups[2].Value) + 1 : 2;
            while (Directory.Exists($"{name} {n}") || File.Exists($"{name} {n}")) n++;
            return $"{name} {n}";
        }

        /// <summary>The file keeps its name, because Unity complains when an asset's name and file name differ.</summary>
        static string Free(PackageFile f, Dictionary<string, PackageFile> taken) => IsFree(f.Placed, taken) ? f.Placed : InSubfolder(f.Placed, f.Package.Name, taken);

        static bool IsFree(string path, Dictionary<string, PackageFile> taken) => !taken.ContainsKey(path) && !File.Exists(path) && !Directory.Exists(path);

        static string InSubfolder(string path, string package, Dictionary<string, PackageFile> taken)
        {
            int slash = path.LastIndexOf('/');
            string folder = path.Substring(0, slash) + "/From " + Regex.Replace(package, @"[^\w\-. ()]", "_").Trim(' ', '.');
            string result = folder + path.Substring(slash);
            for (int n = 2; !IsFree(result, taken); n++) result = $"{folder} {n}{path.Substring(slash)}";
            return result;
        }

        // ---- Comparing ----

        static bool SameContent(string a, string b)
        {
            var x = new FileInfo(a); var y = new FileInfo(b);
            if (!x.Exists || !y.Exists) return !x.Exists && !y.Exists;
            return x.Length == y.Length && Ids.Hash(a) == Ids.Hash(b);
        }

        static readonly Regex MetaNoise = new Regex(@"^(?:guid|timeCreated|licenseType):.*$|\s+", RegexOptions.Multiline | RegexOptions.CultureInvariant);

        /// <summary>The content and the import settings are the same, so yours can stand in for it.</summary>
        static bool SameFile(PackageFile f, string yours) => SameContent(f.Source, yours) && File.Exists(yours + ".meta") && File.Exists(f.Source + ".meta")
            && MetaNoise.Replace(File.ReadAllText(f.Source + ".meta"), "") == MetaNoise.Replace(File.ReadAllText(yours + ".meta"), "");
    }
}
