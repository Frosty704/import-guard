using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Reflection;
using UnityEditor;
using UnityEngine;

namespace ImportGuard
{
    /// <summary>One .unitypackage that Unity has unpacked into Temp.</summary>
    internal class Package
    {
        public string FilePath, Name;
        public Array Items; // Unity's own list, handed back when importing.
        public object Origin; // Asset Store info, Unity 6 only.
        public string DroppedOn; // The folder it was dropped on in the Project window, if any.
        public List<PackageFile> All, Files, Folders;
        long _size;
        DateTime _written;

        public void Stamp() { var info = new FileInfo(FilePath); if (info.Exists) { _size = info.Length; _written = info.LastWriteTimeUtc; } }
        public bool ChangedOnDisk { get { var info = new FileInfo(FilePath); return !info.Exists || info.Length != _size || info.LastWriteTimeUtc != _written; } }

        public void SetItems(Array items)
        {
            Items = items;
            All = items.Cast<object>().Select(i => new PackageFile(i, this)).Where(f => !f.NotInPackage).ToList();
            // A folder only gets its own row when the package has nothing inside it.
            var parents = new HashSet<string>();
            foreach (var f in All) for (int i = f.Original.LastIndexOf('/'); i > 0 && parents.Add(f.Original.Substring(0, i)); i = f.Original.LastIndexOf('/', i - 1)) { }
            Folders = All.Where(f => f.IsFolder && parents.Contains(f.Original)).ToList();
            Files = All.Where(f => !f.IsFolder || !parents.Contains(f.Original)).ToList();
        }
    }

    /// <summary>
    /// Layer 1. When Unity opens its import window, the package is unpacked in Temp but nothing is in the project yet.
    /// This closes that window, checks the unpacked files and shows ImportWindow instead. Unity still does the importing itself.
    /// </summary>
    [InitializeOnLoad]
    internal static class PackageGate
    {
        const BindingFlags Any = BindingFlags.Instance | BindingFlags.Static | BindingFlags.Public | BindingFlags.NonPublic | BindingFlags.FlattenHierarchy;

        static readonly PropertyInfo s_instance;
        static readonly FieldInfo s_window, s_items, s_packagePath, s_origin;
        static readonly MethodInfo s_clear, s_unpack, s_import, s_importWithOrigin, s_cancel;
        static readonly List<Package> s_arrived = new List<Package>();
        static readonly Dictionary<string, string> s_droppedOn = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);

        /// <summary>A package is open or being imported, so scripts must not reload yet.</summary>
        public static bool Busy => ImportWindow.IsOpen || Importer.Running || s_arrived.Count > 0;

        static PackageGate()
        {
            var editor = typeof(EditorWindow).Assembly;
            var wizard = editor.GetType("UnityEditor.PackageImportWizard");
            var utility = editor.GetType("UnityEditor.PackageUtility");
            s_instance = wizard?.GetProperty("instance", Any);
            s_window = wizard?.GetField("m_ImportWindow", Any);
            s_items = wizard?.GetField("m_InitialImportItems", Any);
            s_packagePath = wizard?.GetField("m_PackagePath", Any);
            s_origin = wizard?.GetField("m_AssetOrigin", Any);
            s_clear = wizard?.GetMethod("ClearImportData", Any);
            s_unpack = utility?.GetMethod("ExtractAndPrepareAssetList", Any);
            s_import = utility?.GetMethod("ImportPackageAssets", Any);
            s_importWithOrigin = utility?.GetMethod("ImportPackageAssetsWithOrigin", Any);
            s_cancel = utility?.GetMethod("ImportPackageAssetsCancelledFromGUI", Any);

            if (s_instance == null || s_window == null || s_items == null || s_packagePath == null || s_clear == null || s_unpack == null || s_cancel == null || (s_import == null && s_importWithOrigin == null))
            {
                Debug.LogWarning("[Import Guard] This Unity version changed its import window, so it can't be replaced and packages can't be checked before import. Dangerous files are still quarantined after import.");
                return;
            }
            EditorApplication.update += Watch;
            // Opening several packages at once makes Unity forget all but the last. This runs just before each one is replaced.
            AssetDatabase.importPackageStarted += _ => Collect();
#if UNITY_6000_3_OR_NEWER
            DragAndDrop.AddDropHandlerV2((EntityId _, string path, bool perform) => Dropped(path, perform));
#else
            DragAndDrop.AddDropHandler((int _, string path, bool perform) => Dropped(path, perform));
#endif
        }

        /// <summary>Remembers the folder, because Unity forgets it. Unity still handles the drop itself.</summary>
        static DragAndDropVisualMode Dropped(string path, bool perform)
        {
            if (perform && !string.IsNullOrEmpty(path))
            {
                string folder = AssetDatabase.IsValidFolder(path) ? path : Place.Parent(path);
                foreach (string file in DragAndDrop.paths.Where(p => p.EndsWith(".unitypackage", StringComparison.OrdinalIgnoreCase)))
                    s_droppedOn[Path.GetFullPath(file)] = folder;
            }
            return DragAndDropVisualMode.None;
        }

        /// <summary>Takes the pending package out of Unity's window.</summary>
        static EditorWindow Collect()
        {
            object wizard = s_instance.GetValue(null);
            var window = s_window.GetValue(wizard) as EditorWindow;
            if (window == null || !(s_items.GetValue(wizard) is Array items) || s_arrived.Any(p => ReferenceEquals(p.Items, items))) return window;
            s_arrived.Add(New((string)s_packagePath.GetValue(wizard), items, s_origin?.GetValue(wizard)));
            return window;
        }

        static Package New(string path, Array items, object origin)
        {
            var package = new Package { FilePath = Path.GetFullPath(path), Name = Path.GetFileNameWithoutExtension(path), Items = items, Origin = origin };
            package.Stamp();
            // Dropping on Assets itself, or outside it, means the usual place.
            if (s_droppedOn.TryGetValue(package.FilePath, out string folder) && folder.StartsWith("Assets/")) package.DroppedOn = folder;
            s_droppedOn.Remove(package.FilePath);
            return package;
        }

        static void Watch()
        {
            var window = Collect();
            if (s_arrived.Count == 0 || Importer.Running) return;
            Quarantine.BeginImport();
            if (window != null)
            {
                window.Close(); // Only closes it. The import stays pending.
                s_clear.Invoke(s_instance.GetValue(null), null);
            }
            var arrived = s_arrived.ToList();
            s_arrived.Clear();
            Show(arrived);
        }

        /// <summary>Opens packages by path, without Unity's window.</summary>
        public static void Open(IEnumerable<string> paths)
        {
            Quarantine.BeginImport();
            var packages = new List<Package>();
            foreach (string path in paths)
            {
                var items = Unpack(path);
                if (items == null || items.Length == 0) EditorUtility.DisplayDialog("Import Guard", "This package could not be read:\n" + path, "OK");
                else packages.Add(New(path, items, null));
            }
            if (packages.Count > 0) Show(packages);
        }

        static void Show(List<Package> packages)
        {
            try
            {
                foreach (var p in packages)
                {
                    p.SetItems(p.Items);
                    if (p.All.Count > 0 && !Directory.Exists(Path.GetDirectoryName(p.All[0].Source))) p.SetItems(Unpack(p.FilePath)); // Another import finished in between and removed it.
                    Check(p);
                }
                ImportWindow.Open(packages);
            }
            catch (Exception e)
            {
                Debug.LogException(e);
                Debug.LogError("[Import Guard] The package could not be checked, so the import was cancelled.");
                foreach (var p in packages) Cancel(p);
            }
        }

        static void Check(Package package)
        {
            var files = package.All;
            var jobs = files.Select(f => new Scanner.Job { AssetPath = f.Path, File = f.Source, Meta = f.Source + ".meta" }).ToList();

            FileReport[] reports;
            try { reports = Scanner.ScanAll(jobs, p => Store.Progress(package.Name, p)); }
            finally { Store.ClearProgress(); }

            for (int i = 0; i < files.Count; i++)
            {
                var report = reports[i];
                if (Store.IsOwnFile(files[i].Path) || Store.IsOwnFile(files[i].ExistingPath))
                {
                    report ??= new FileReport { path = files[i].Path, file = files[i].Source };
                    report.Add(Severity.Danger, "Replaces Import Guard's own files");
                }
                files[i].Report = report;
                files[i].Blocked = report != null && report.Dangerous && !Store.IsTrusted(report);
            }

            var flagged = files.Where(f => f.Level >= Severity.Check).Select(f => f.Report).ToList();
            string summary = $"[Import Guard] {package.Name}: {files.Count(f => f.Blocked)} dangerous file(s), {flagged.Count(r => r.Level == Severity.Check)} worth a look." + Summarize(flagged);
            if (files.Any(f => f.Blocked)) Debug.LogWarning(summary); else Debug.Log(summary);
        }

        public static Array Unpack(string path) => (Array)s_unpack.Invoke(null, new object[] { path, null, null });

        /// <summary>Hands the files, with their ticks filled in, to Unity's importer. It starts on a later editor tick.</summary>
        public static void Import(Package package)
        {
            var items = Array.CreateInstance(package.Items.GetType().GetElementType(), package.All.Count);
            for (int i = 0; i < items.Length; i++) items.SetValue(package.All[i].Item, i);
            if (s_importWithOrigin != null && package.Origin != null) s_importWithOrigin.Invoke(null, new[] { package.Origin, items });
            else s_import.Invoke(null, new object[] { package.Name, items });
        }

        public static void Cancel(Package package) => s_cancel.Invoke(null, new object[] { package.Name, package.Items });

        static string Summarize(List<FileReport> reports) => reports.Count == 0 ? "" : "\n" + string.Join("\n",
            reports.OrderByDescending(r => r.Level).Take(40).Select(r => $"[{Gui.Word(r.Level)}] {r.path}: " + string.Join(", ", r.findings.Select(f => f.reason)))) + (reports.Count > 40 ? "\n..." : "");
    }
}
