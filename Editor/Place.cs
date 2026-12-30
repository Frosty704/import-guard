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
    /// Works out where files go when you pick your own folder or leave out some of the package's folders.
    /// Files you already have keep their place: Unity finds them by ID and updates them where they are.
    /// </summary>
    internal static class Place
    {
        /// <summary>The folder everything goes into, or null for the package's own place.</summary>
        public static string Target;
        /// <summary>Package folders to skip, like "Assets/Creator". What is in them moves one level up.</summary>
        public static readonly HashSet<string> LeftOut = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        static readonly HashSet<string> s_automatic = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        static HashSet<string> s_definitions = new HashSet<string>();

        // Unity or a tool only looks for these directly in Assets.
        static readonly HashSet<string> Fixed = new HashSet<string>(StringComparer.OrdinalIgnoreCase)
            { "Gizmos", "StreamingAssets", "Editor Default Resources", "Plugins", "Standard Assets", "Pro Standard Assets", "WebGLTemplates", "SerializedUdonPrograms", "_LockedShaderCache" };

        public static bool Changed => Target != null || LeftOut.Count > 0;
        static string Root => Target ?? "Assets";

        public static void Reset()
        {
            Target = null;
            LeftOut.Clear();
            s_automatic.Clear();
        }

        public static bool IsFixed(string path)
        {
            var parts = path.Split('/');
            return !parts[0].Equals("Assets", StringComparison.OrdinalIgnoreCase) || parts.Length > 1 && Fixed.Contains(parts[1]);
        }

        public static string Name(string path) => path.Substring(path.LastIndexOf('/') + 1);
        public static string Parent(string path) { int slash = path.LastIndexOf('/'); return slash > 0 ? path.Substring(0, slash) : ""; }

        /// <summary>The folders above a path, outermost first, without "Assets" itself.</summary>
        public static IEnumerable<string> FoldersAbove(string path)
        {
            for (int i = path.IndexOf('/', path.IndexOf('/') + 1); i > 0; i = path.IndexOf('/', i + 1)) yield return path.Substring(0, i);
        }

        // ---- Choosing ----

        /// <summary>Also skips folders the target already ends with, so dropping "Assets/Creator/..." on Creator doesn't give Creator/Creator.</summary>
        public static void SetTarget(string folder, List<Package> packages)
        {
            Target = folder;
            LeftOut.ExceptWith(s_automatic);
            s_automatic.Clear();
            if (folder == null) return;
            var end = folder.Split('/').Skip(1).ToList();
            foreach (var chain in packages.Select(Chain))
                for (int n = Math.Min(end.Count, chain.Count); n > 0; n--)
                {
                    if (!end.Skip(end.Count - n).SequenceEqual(chain.Take(n).Select(Name), StringComparer.OrdinalIgnoreCase)) continue;
                    foreach (string f in chain.Take(n).Where(f => WhyNeeded(f) == null)) if (LeftOut.Add(f)) s_automatic.Add(f);
                    break;
                }
        }

        public static void Keep(string folder, bool keep)
        {
            s_automatic.Remove(folder);
            if (keep) LeftOut.Remove(folder);
            else if (WhyNeeded(folder) == null) LeftOut.Add(folder);
        }

        /// <summary>The parent folders that everything in the package shares, outermost first.</summary>
        public static List<string> Chain(Package package)
        {
            List<string> shared = null;
            foreach (var f in package.Files.Where(f => !IsFixed(f.Original)))
            {
                var above = FoldersAbove(f.Original).ToList();
                if (shared == null) { shared = above; continue; }
                int same = 0;
                while (same < shared.Count && same < above.Count && shared[same].Equals(above[same], StringComparison.OrdinalIgnoreCase)) same++;
                shared.RemoveRange(same, shared.Count - same);
            }
            return shared ?? new List<string>();
        }

        /// <returns>null when the folder can be left out.</returns>
        public static string WhyNeeded(string folder)
        {
            string name = Name(folder);
            if (name.Equals("Editor", StringComparison.OrdinalIgnoreCase)) return "Scripts only stay out of uploads and builds while they are in a folder called Editor.";
            if (name.Equals("Resources", StringComparison.OrdinalIgnoreCase)) return "Files in here are only found while the folder is called Resources.";
            return s_definitions.Contains(folder) ? "This folder says which scripts belong together. Without it, that would also apply to the scripts next to it." : null;
        }

        // ---- Applying ----

        /// <param name="keep">How many of the left out folders to keep after all, starting with the innermost.</param>
        static string Map(string original, int keep = 0)
        {
            if (IsFixed(original)) return original;
            var result = new StringBuilder(Root);
            var above = FoldersAbove(original).ToList();
            var skip = new HashSet<string>(above.Where(LeftOut.Contains).Reverse().Skip(keep));
            foreach (string folder in above)
                if (!skip.Contains(folder)) result.Append('/').Append(Name(folder));
            return result.Append('/').Append(Name(original)).ToString();
        }

        public static string Folder(string original) => LeftOut.Contains(original) ? null : Map(original);

        public static void Apply(List<Package> packages)
        {
            s_definitions = new HashSet<string>(packages.SelectMany(p => p.Files).Where(f => f.Type == ".asmdef" || f.Type == ".asmref" || f.Type == ".rsp").Select(f => Parent(f.Original)), StringComparer.OrdinalIgnoreCase);
            LeftOut.RemoveWhere(f => WhyNeeded(f) != null);

            foreach (var package in packages)
            {
                foreach (var f in package.Folders) f.SetPlace(Changed ? Folder(f.Original) : f.UnityPath);
                if (!Changed) { foreach (var f in package.Files) f.SetPlace(f.UnityPath); continue; }

                var taken = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
                // The fewer folders a file loses, the better its claim to the place.
                foreach (var f in package.Files.OrderBy(f => FoldersAbove(f.Original).Count(LeftOut.Contains)))
                {
                    string path = Map(f.Original);
                    // When two files would end up in one place, the second keeps as many folders as it needs.
                    int leftOut = FoldersAbove(f.Original).Count(LeftOut.Contains), keep = 0;
                    while (!taken.Add(path) && keep < leftOut) path = Map(f.Original, ++keep);
                    f.KeptFolders = keep > 0;
                    f.SetPlace(path);
                }
            }
        }

        // ---- Files that depend on their place ----

        static readonly HashSet<string> ShaderCode = new HashSet<string> { ".shader", ".cginc", ".hlsl", ".glsl", ".compute", ".raytrace" };
        static readonly Regex Mention = new Regex(@"Assets[/\\]{1,2}[^""'<>|*?:;\x00-\x1f]{2,200}", RegexOptions.CultureInvariant);
        static readonly Regex Include = new Regex(@"#include(?:_with_pragmas)?\s+""([^""]+)""", RegexOptions.CultureInvariant);

        // "Creator" + Path.DirectorySeparatorChar + "Model.fbx", and Path.Combine("Creator", "Model.fbx").
        static readonly Regex Separator = new Regex(@"""\s*\+\s*(?:System\.IO\.)?Path\.(?:Alt)?DirectorySeparatorChar\s*\+\s*@?""", RegexOptions.CultureInvariant);
        static readonly Regex Combine = new Regex(@"\bPath\.Combine\s*\([^()]*\)", RegexOptions.CultureInvariant);
        static readonly Regex Comma = new Regex(@"""\s*,\s*@?""", RegexOptions.CultureInvariant);
        static readonly Regex Quoted = new Regex(@"""([^""\r\n<>|*?:;]*[/\\][^""\r\n<>|*?:;]*)""", RegexOptions.CultureInvariant);

        /// <summary>Whether a path is one of these places or inside one. Folders directly in Assets don't count, as their names are too common.</summary>
        public static bool Names(string path, HashSet<string> places) => path.Count(c => c == '/') > 1 && (places.Contains(path) || FoldersAbove(path).Skip(1).Any(places.Contains));

        /// <summary>Reads the places a code file names.</summary>
        /// <param name="includes">Shader includes that are relative to the file.</param>
        public static List<string> Mentions(PackageFile f, out List<string> includes, out List<string> relative)
        {
            includes = new List<string>();
            relative = new List<string>();
            var found = new List<string>();
            if (f.Type != ".cs" && f.Type != ".dll" && !ShaderCode.Contains(f.Type) || !File.Exists(f.Source)) return found;
            var bytes = File.ReadAllBytes(f.Source);
            var texts = new List<string> { Encoding.UTF8.GetString(bytes) };
            if (f.Type == ".dll") // Texts in DLLs are UTF-16 and can start at an odd byte.
            {
                texts.Add(Encoding.Unicode.GetString(bytes));
                texts.Add(Encoding.Unicode.GetString(bytes, 1, Math.Max(0, bytes.Length - 1)));
            }
            foreach (string text in texts) foreach (Match m in Mention.Matches(text)) found.Add(Regex.Replace(m.Value, @"[/\\]+", "/").Trim().TrimEnd('/'));
            if (f.Type == ".cs")
            {
                string joined = Combine.Replace(Separator.Replace(texts[0], "/"), m => Comma.Replace(m.Value, "/"));
                foreach (Match m in Quoted.Matches(joined))
                {
                    string path = Regex.Replace(m.Groups[1].Value, @"[/\\]+", "/").Trim().Trim('/');
                    if (path.StartsWith("Assets/", StringComparison.OrdinalIgnoreCase)) found.Add(path);
                    else if (path.Contains("/")) relative.Add("Assets/" + path);
                }
                relative = relative.Distinct().ToList();
            }
            if (ShaderCode.Contains(f.Type))
                foreach (Match m in Include.Matches(texts[0]))
                    if (!m.Groups[1].Value.StartsWith("Assets/") && !m.Groups[1].Value.StartsWith("Packages/")) includes.Add(m.Groups[1].Value);
            return found.Distinct().ToList();
        }

        /// <summary>Ticked code that names a place this import moves, so it may not find what it looks for.</summary>
        public static List<PackageFile> Lost(List<PackageFile> files)
        {
            var result = new List<PackageFile>();
            var moved = files.Where(f => f.FinalPath != f.Original).ToList();
            if (!Changed || moved.Count == 0) return result;

            var oldPlaces = new HashSet<string>(moved.Select(f => f.Original).Concat(moved.SelectMany(f => FoldersAbove(f.Original))), StringComparer.OrdinalIgnoreCase);
            var newPlaces = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
            foreach (var f in files) newPlaces[f.Original] = f.FinalPath;

            foreach (var f in files.Where(f => f.Ticked && !f.IsFolder))
                if (f.Mentions.Any(m => oldPlaces.Contains(m) || FoldersAbove(m).Any(oldPlaces.Contains))
                    || f.Relative.Any(r => Names(r, oldPlaces))
                    || f.Includes.Any(i => newPlaces.TryGetValue(Resolve(f.Original, i), out var now) && !now.Equals(Resolve(f.FinalPath, i), StringComparison.OrdinalIgnoreCase)))
                    result.Add(f);
            return result;
        }

        static string Resolve(string file, string relative)
        {
            var parts = Parent(file).Split('/').ToList();
            foreach (string part in relative.Replace('\\', '/').Split('/'))
                if (part == ".." && parts.Count > 0) parts.RemoveAt(parts.Count - 1);
                else if (part != "." && part != "..") parts.Add(part);
            return string.Join("/", parts);
        }

        /// <returns>null when nothing is wrong with the chosen folder.</returns>
        public static string TargetWarning(List<PackageFile> files)
        {
            if (Target == null) return null;
            foreach (string part in Target.Split('/'))
                if (part.Equals("Editor", StringComparison.OrdinalIgnoreCase)) return "The chosen folder is inside an Editor folder. Nothing in there is included when you upload an avatar or world.";
                else if (part.Equals("Resources", StringComparison.OrdinalIgnoreCase)) return "The chosen folder is inside a Resources folder. Everything in there is included in every world or game you build, used or not.";
            if (!files.Any(f => f.Ticked && f.Type == ".cs" && !IsFixed(f.Original) && !s_definitions.Overlaps(FoldersAbove(f.Original)))) return null;
            for (string folder = Target; folder.Contains("/"); folder = Parent(folder))
                if (Directory.Exists(folder) && Directory.EnumerateFiles(folder, "*.asm*").Any(p => p.EndsWith(".asmdef") || p.EndsWith(".asmref")))
                    return $"{folder} has its own script settings (.asmdef). The scripts in this package would become part of them, and may not compile there.";
            return null;
        }

        /// <summary>Turns a full path from a folder picker into "Assets/...".</summary>
        /// <returns>null when it isn't in this project's Assets.</returns>
        public static string InProject(string folder)
        {
            string project = Path.GetFullPath(".").Replace('\\', '/').TrimEnd('/') + "/", full = Path.GetFullPath(folder).Replace('\\', '/').TrimEnd('/');
            if (!full.StartsWith(project + "Assets", StringComparison.OrdinalIgnoreCase)) return null;
            string path = full.Substring(project.Length);
            return path.Length == 6 || path[6] == '/' ? "Assets" + path.Substring(6) : null;
        }
    }
}
