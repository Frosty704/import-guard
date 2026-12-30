using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Text;
using System.Text.RegularExpressions;
using UnityEditor;

namespace ImportGuard
{
    /// <summary>
    /// Finds prefabs that are built on a file nobody has: it isn't in the package and isn't in the project.
    /// Usual reasons are an add-on without its base, and packages with a patcher that makes the model after the import.
    /// </summary>
    internal class Missing
    {
        internal struct Parent
        {
            public string Id;
            public bool Whole; // The prefab is a variant of it, so without it nothing loads. Otherwise only a part is gone.
        }

        public readonly List<PackageFile> Broken = new List<PackageFile>(), Partly = new List<PackageFile>();
        /// <summary>Needed files that are in the package but not ticked.</summary>
        public readonly List<PackageFile> LeftOut = new List<PackageFile>();
        public bool HasPatcher;
        /// <summary>The patcher's menu item, if it could be found.</summary>
        public string Menu;
        /// <summary>Models the patcher looks for in a fixed place where there is nothing, and where the project has one with that name.</summary>
        public readonly List<KeyValuePair<string, string>> Wanted = new List<KeyValuePair<string, string>>();

        static readonly Regex Id = new Regex(@"guid:\s*([0-9a-f]{32})", RegexOptions.CultureInvariant);
        static readonly Regex MenuPath = new Regex(@"\bMenuItem\s*\(\s*@?""([^""%#&]+)", RegexOptions.CultureInvariant);
        static readonly HashSet<string> Patches = new HashSet<string> { ".hdiff", ".bsdiff", ".xdelta", ".xdelta3", ".vcdiff" };

        /// <summary>The prefabs this prefab or scene is built on.</summary>
        public static List<Parent> ParentsOf(string file, string type)
        {
            var result = new Dictionary<string, Parent>();
            if (type != ".prefab" && type != ".unity" || !File.Exists(file)) return new List<Parent>();
            string text = File.ReadAllText(file, Encoding.GetEncoding(28591));
            const string source = "m_SourcePrefab:", parent = "m_TransformParent:";
            for (int at = text.IndexOf(source, StringComparison.Ordinal); at >= 0; at = text.IndexOf(source, at + 1, StringComparison.Ordinal))
            {
                var id = Id.Match(text.Substring(at, Math.Min(160, text.Length - at))); // Unity can break the line.
                if (!id.Success) continue;
                int start = text.LastIndexOf("--- !u!", at, StringComparison.Ordinal);
                int above = text.IndexOf(parent, Math.Max(0, start), at - Math.Max(0, start), StringComparison.Ordinal);
                bool whole = type == ".prefab" && above >= 0 && text.IndexOf("{fileID: 0}", above, Math.Min(40, text.Length - above), StringComparison.Ordinal) >= 0;
                string key = id.Groups[1].Value;
                if (!result.TryGetValue(key, out var known) || whole && !known.Whole) result[key] = new Parent { Id = key, Whole = whole };
            }
            return result.Values.ToList();
        }

        public static bool InProject(string id)
        {
            string path = AssetDatabase.GUIDToAssetPath(id); // Unity remembers deleted files too.
            return !string.IsNullOrEmpty(path) && AssetDatabase.GetMainAssetTypeAtPath(path) != null;
        }

        public static Missing Find(List<PackageFile> files)
        {
            var result = new Missing();
            var coming = new HashSet<string>(files.Where(f => f.Ticked).Select(f => f.Guid));
            var there = new Dictionary<string, bool>();
            bool Gone(string id)
            {
                if (coming.Contains(id)) return false;
                if (!there.TryGetValue(id, out bool found)) there[id] = found = InProject(id);
                return !found;
            }

            var needed = new HashSet<string>();
            var packages = new HashSet<Package>();
            foreach (var f in files.Where(f => f.Ticked))
            {
                var gone = f.Parents.Where(p => Gone(p.Id)).ToList();
                if (gone.Count == 0) continue;
                (gone.Any(p => p.Whole) ? result.Broken : result.Partly).Add(f);
                needed.UnionWith(gone.Select(p => p.Id));
                packages.Add(f.Package);
            }
            if (needed.Count == 0) return result;
            result.LeftOut.AddRange(files.Where(f => !f.Ticked && needed.Contains(f.Guid)));

            // A patcher only explains it when the package itself doesn't have the file.
            if (needed.All(id => result.LeftOut.Any(f => f.Guid == id))) return result;
            foreach (var package in packages.Where(p => p.Files.Any(IsPatch))) result.LookAtPatcher(package);
            return result;
        }

        static bool IsPatch(PackageFile f) => Patches.Contains(f.Type) || Path.GetFileNameWithoutExtension(f.Original).Equals("hpatchz", StringComparison.OrdinalIgnoreCase);

        void LookAtPatcher(Package package)
        {
            HasPatcher = true;
            var own = new HashSet<string>(package.Files.Select(f => f.Original).Concat(package.Files.SelectMany(f => Place.FoldersAbove(f.Original))), StringComparer.OrdinalIgnoreCase);
            foreach (var f in package.Files.Where(f => f.Type == ".cs" && f.Size < 1 << 20 && File.Exists(f.Source)))
            {
                string text = File.ReadAllText(f.Source);
                if (text.IndexOf("patch", StringComparison.OrdinalIgnoreCase) < 0 && text.IndexOf("hdiff", StringComparison.OrdinalIgnoreCase) < 0) continue;
                Menu ??= MenuPath.Match(text) is var m && m.Success ? m.Groups[1].Value.Trim().Replace("/", " > ") : null;
                foreach (string path in f.Mentions.Concat(f.Relative).Where(p => p.EndsWith(".fbx", StringComparison.OrdinalIgnoreCase)))
                {
                    // In the package's own folders is where it puts the result.
                    if (File.Exists(path) || Place.Names(path, own) || Wanted.Any(w => w.Key == path)) continue;
                    string name = Path.GetFileNameWithoutExtension(path);
                    string yours = AssetDatabase.FindAssets("\"" + name + "\" t:Model").Select(AssetDatabase.GUIDToAssetPath).FirstOrDefault(p => Path.GetFileName(p).Equals(Path.GetFileName(path), StringComparison.OrdinalIgnoreCase));
                    Wanted.Add(new KeyValuePair<string, string>(path, yours));
                }
            }
        }

        static string Names(List<PackageFile> files) => string.Join(", ", files.Take(3).Select(f => Place.Name(f.Path))) + (files.Count > 3 ? $" and {files.Count - 3} more" : "");

        /// <returns>null when nothing is missing.</returns>
        public string Text(bool moved)
        {
            if (Broken.Count + Partly.Count == 0) return null;
            var text = new StringBuilder();
            if (Broken.Count > 0) text.Append($"{Names(Broken)} won't work yet: {(Broken.Count == 1 ? "it is" : "they are")} built on a file that isn't in this import or your project. ");
            if (Partly.Count > 0) text.Append($"{Names(Partly)} will miss a part, because {(Partly.Count == 1 ? "it uses" : "they use")} a prefab that isn't in this import or your project. ");
            if (LeftOut.Count > 0) text.Append($"Tick {Names(LeftOut)} to fix {(HasPatcher ? "some of " : "")}it. ");
            if (HasPatcher)
            {
                text.Append("This package has a patcher that makes the missing file. After importing, run it" + (Menu != null ? $": {Menu}." : ", usually from the Tools menu."));
                foreach (var w in Wanted.Take(2))
                    text.Append($"\nIt looks for the original model at {w.Key}, and there is nothing there. " + (w.Value != null ? $"Yours is at {w.Value}. Move it there in Unity, run the patcher, then move it back." : "Import the original avatar first."));
                if (moved) text.Append("\nIt may also only work from the package's own place, so pick that under Import into.");
            }
            else if (LeftOut.Count == 0) text.Append("Import what this package was made for first, such as the original avatar. If you imported that as a Separate copy, it has new IDs and this can't find it.");
            return text.ToString().TrimEnd();
        }
    }
}
