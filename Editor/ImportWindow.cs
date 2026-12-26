using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using UnityEditor;
using UnityEditor.IMGUI.Controls;
using UnityEditorInternal;
using UnityEngine;

namespace ImportGuard
{
    /// <summary>Replaces Unity's import window. Closing it cancels the import.</summary>
    internal class ImportWindow : EditorWindow
    {
        const float TypesWidth = 290, RowHeight = 20;

        internal List<Package> _packages;
        internal List<PackageFile> _files;
        internal readonly HashSet<string> _onlyTypes = new HashSet<string>();
        readonly HashSet<Severity> _onlyLevels = new HashSet<Severity>();
        HashSet<PackageFile> _new;
        int _emptyLinks; // Ticked files that use a file you left out and don't have.
        List<TypeRow> _types;
        FileTree _tree;
        SearchField _searchField;
        string _search = "";
        Vector2 _typeScroll, _detailScroll;
        Texture2D _preview;
        string _previewOf;
        bool _finished;

        internal static Func<int, bool> ConfirmDanger = count => EditorUtility.DisplayDialog($"Import {count} dangerous file{S(count)}?",
            "Unity will run this code with full access to your PC and accounts. These exact files won't be flagged again in this project.", "Import anyway", "Go back");

        internal class TypeRow { public string Name; public List<PackageFile> Files; public int Ticked, Total; }

        public static bool IsOpen => HasOpenInstances<ImportWindow>();

        /// <summary>Adds to the window if it is already open, so several packages can be imported together.</summary>
        public static void Open(List<Package> packages)
        {
            bool open = IsOpen;
            var window = GetWindow<ImportWindow>(true, "Import Unity Package");
            window.minSize = new Vector2(820, 560);
            window.Load(open && window._packages != null ? window._packages.Where(p => packages.All(n => n.FilePath != p.FilePath)).Concat(packages).ToList() : packages, packages);
        }

        void Load(List<Package> packages, List<Package> added)
        {
            _packages = packages;
            _files = packages.SelectMany(p => p.Files).ToList();
            _finished = false;
            _onlyTypes.Clear();
            _onlyLevels.Clear();
            _search = "";
            if (packages.Count == added.Count) Plan.Mode = Duplicates.Normal;
            foreach (var f in added.SelectMany(p => p.Files)) f.Ticked = f.CanTick && f.Status > 0 && !f.Blocked && f.Type != PackageFile.Settings;
            Plan.FindTwins(packages);
            _new = FindNew();

            _types = _files.GroupBy(f => f.Type).Select(g => new TypeRow { Name = g.Key, Files = g.ToList() }).OrderByDescending(t => t.Files.Count).ThenBy(t => t.Name).ToList();
            _tree = new FileTree(this);
            _searchField = new SearchField();
            Refilter();
            _tree.ExpandAll();
            TicksChanged();
        }

        internal void SetMode(Duplicates mode)
        {
            Plan.Mode = mode;
            // Files you already have can only be ticked when making a copy.
            foreach (var f in _files.Where(f => f.Unchanged)) f.Ticked = mode == Duplicates.Copy && !f.Blocked && !f.IsFolder && f.Type != PackageFile.Settings;
            TicksChanged();
        }

        HashSet<PackageFile> FindNew()
        {
            var result = new HashSet<PackageFile>();
            var taken = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
            foreach (var f in _files.Where(f => f.IsNew && !f.Blocked))
            {
                // Two opened packages have a different version of it. Only the first counts, or it would be overwritten right away.
                if (f.TwiceIn != null && (taken.Contains(f.Guid) || taken.Contains(f.Path))) continue;
                taken.Add(f.Guid);
                taken.Add(f.Path);
                result.Add(f);
            }
            return result;
        }

        /// <summary>Ticks what your project doesn't have yet and unticks the rest, also what the filters hide.</summary>
        internal void TickOnlyNew()
        {
            if (Plan.Mode == Duplicates.Copy) Plan.Mode = Duplicates.Normal; // A copy of everything is the opposite.
            foreach (var f in _files) f.Ticked = _new.Contains(f);
            TicksChanged();
        }

        /// <summary>
        /// A file in the same place as yours but with another ID: when it is left out, whatever uses it finds nothing.
        /// With the same ID there is no problem, because yours is used.
        /// </summary>
        int CountEmptyLinks()
        {
            var missing = new HashSet<string>(_files.Where(f => !f.Ticked && f.Conflict && string.IsNullOrEmpty(AssetDatabase.GUIDToAssetPath(f.Guid))).Select(f => f.Guid));
            missing.ExceptWith(_files.Where(f => f.Ticked).Select(f => f.Guid));
            return missing.Count == 0 ? 0 : _files.Count(f => f.Ticked && !f.IsFolder && f.References.Any(missing.Contains));
        }

        internal bool Shown(PackageFile f) => (_onlyTypes.Count == 0 || _onlyTypes.Contains(f.Type)) && (_onlyLevels.Count == 0 || _onlyLevels.Contains(f.Level))
            && (_search.Length == 0 || f.Path.IndexOf(_search, StringComparison.OrdinalIgnoreCase) >= 0);

        internal void Refilter()
        {
            _tree.Reload();
            // New rows start closed, and a filtered list with closed folders looks empty.
            if (_onlyTypes.Count + _onlyLevels.Count + _search.Length > 0) _tree.ExpandAll();
            Repaint();
        }

        internal void Tick(IEnumerable<PackageFile> files, bool on)
        {
            foreach (var f in files) f.Ticked = on && f.CanTick;
            TicksChanged();
        }

        /// <summary>
        /// Flips a tick box that stands for several files. Red files among them stay unticked:
        /// those have to be ticked on their own row, so they never slip in with the rest.
        /// </summary>
        internal void Flip(List<PackageFile> files)
        {
            var normal = files.Where(f => f.CanTick && !f.Blocked).ToList();
            if (normal.Count == 0) normal = files;
            bool on = normal.Any(f => f.CanTick && !f.Ticked);
            Tick(on ? normal : files, on);
        }

        void TicksChanged()
        {
            foreach (var t in _types)
            {
                t.Total = t.Files.Count(f => f.CanTick);
                t.Ticked = t.Files.Count(f => f.Ticked);
            }
            try
            {
                if (Plan.Mode == Duplicates.Copy) Store.Progress("what can be copied", 0.5f);
                Plan.Make(_packages);
                _emptyLinks = CountEmptyLinks();
            }
            finally { Store.ClearProgress(); }
            _tree.Count();
            Repaint();
        }

        internal bool Import()
        {
            var red = _files.Where(f => f.Ticked && f.Blocked).Select(f => f.Report).ToList();
            if (red.Count > 0)
            {
                if (!ConfirmDanger(red.Count)) return false;
                Store.Trust(red);
                Debug.LogWarning($"[Import Guard] You chose to import {red.Count} dangerous file(s):\n" + string.Join("\n", red.Select(r => r.path)));
            }
            _finished = true;
            Importer.Start(_packages);
            Close();
            return true;
        }

        void OnDestroy()
        {
            if (!_finished && _packages != null) foreach (var p in _packages) PackageGate.Cancel(p);
            if (_preview != null) DestroyImmediate(_preview);
        }

        // Shows VirusTotal answers as they arrive.
        void CreateGUI() => rootVisualElement.schedule.Execute(Repaint).Every(500);

        static string S(int count) => count == 1 ? "" : "s";

        void OnGUI()
        {
            if (_files == null) { Close(); return; } // Unity reloaded scripts while this was open.

            int red = _files.Count(f => f.Blocked), yellow = _files.Count(f => f.Level == Severity.Check);
            Gui.Title(red > 0 ? $"{Names}: {red} dangerous file{S(red)}" : Names, red > 0);
            if (red > 0) Gui.Text("The red files are unticked. Nothing has been imported and none of this code has run. If you don't fully trust the seller, press Cancel.");

            DrawDuplicates();
            HandleDrop();
            DrawToolbar(red, yellow);
            using (new EditorGUILayout.HorizontalScope(GUILayout.ExpandHeight(true)))
            {
                DrawTypes();
                _tree.OnGUI(GUILayoutUtility.GetRect(100, 9999, 100, 9999));
            }
            DrawDetails();
            DrawBottom();
        }

        string Names => _packages.Count == 1 ? _packages[0].Name : $"{_packages.Count} packages";

        static readonly GUIContent[] Modes =
        {
            new GUIContent("Overwrite", "Unity's normal way. Files in the same place are replaced."),
            new GUIContent("Keep both", "Files that clash with yours get a new ID (GUID) or their own folder. Nothing of yours is replaced."),
            new GUIContent("Separate copy", "Gives everything a new ID (GUID) and its own folder, so you can have the same asset twice.")
        };

        void DrawDuplicates()
        {
            int clashes = _files.Count(f => f.Ticked && f.Clashes), leftOut = _files.Count(f => !f.Ticked && f.Clashes);
            using (new EditorGUILayout.HorizontalScope())
            {
                GUILayout.Label("Files you already have:", GUILayout.Width(145));
                int mode = GUILayout.Toolbar((int)Plan.Mode, Modes, GUILayout.Width(330));
                if (mode != (int)Plan.Mode) SetMode((Duplicates)mode);
                GUILayout.Space(10);
                using (new EditorGUI.DisabledScope(_new.Count == 0))
                    if (GUILayout.Button(new GUIContent($"Tick only new files ({_new.Count})", "Ticks the files your project doesn't have yet and unticks everything else, so nothing of yours is replaced. Red files stay unticked."), GUILayout.Width(170))) TickOnlyNew();
                GUILayout.FlexibleSpace();
            }

            string text = null;
            bool warn = false;
            if (Plan.Mode == Duplicates.Copy)
            {
                var copies = _files.Where(f => f.Ticked && f.Outcome == Outcome.NewId).ToList();
                int shared = _files.Count(f => f.Ticked && (f.Outcome == Outcome.Shared || f.Outcome == Outcome.KeepYours));
                text = copies.Count == 0 ? "Nothing here can be copied. Code and shaders can only exist once in a project."
                    : $"{copies.Count} file{S(copies.Count)} get a new ID" + (shared > 0 ? $". {shared} can only exist once (code, shaders and what they load), so the copy shares {(shared == 1 ? "it" : "them")}." : ".");
            }
            else if (Plan.Mode == Duplicates.KeepBoth)
            {
                int kept = _files.Count(f => f.Ticked && f.Outcome == Outcome.KeepYours), renewed = _files.Count(f => f.Ticked && (f.Outcome == Outcome.NewId || f.Outcome == Outcome.Moved));
                text = renewed + kept == 0 ? "Nothing clashes, so this imports normally." : $"{renewed} clashing file{S(renewed)} imported next to yours. " + (kept > 0 ? $"Yours is used for {kept} (code, or the same file)." : "") + " Nothing is overwritten.";
            }
            else if (clashes > 0)
            {
                int ids = _files.Count(f => f.Ticked && f.SameId);
                warn = true;
                text = $"{clashes} file{S(clashes)} clash with ones you have" + (_packages.Count > 1 ? ", or with each other" : "") + (ids > 0 ? $". {ids} reuse{(ids == 1 ? "s" : "")} the ID of a different file, which mixes up materials and references" : "") + (_new.Count > 0 ? ". To leave them out, press Tick only new files." : ". To leave them out, untick them.") + " To have both, pick Keep both.";
            }
            else if (leftOut > 0 && _files.Any(f => f.Ticked)) text = $"Nothing of yours is replaced. {leftOut} file{S(leftOut)} you already have {(leftOut == 1 ? "is" : "are")} left out.";
            else if (_files.All(f => f.IsFolder || !f.CanTick)) text = "Everything in here is already in your project. Pick Separate copy if you want it twice.";
            if (_emptyLinks > 0)
                EditorGUILayout.HelpBox($"{_emptyLinks} ticked file{S(_emptyLinks)} would have empty links. {(_emptyLinks == 1 ? "It uses" : "They use")} files you left out, and yours have a different ID. Pick Keep both and tick those files too: the links then work and nothing of yours is replaced.", MessageType.Warning);
            if (text != null) EditorGUILayout.HelpBox(text, warn ? MessageType.Warning : MessageType.Info);
        }

        /// <summary>Drop more packages on the window to add them.</summary>
        void HandleDrop()
        {
            var type = Event.current.type;
            if (type != EventType.DragUpdated && type != EventType.DragPerform) return;
            var paths = DragAndDrop.paths.Where(p => p.EndsWith(".unitypackage", StringComparison.OrdinalIgnoreCase)).ToList();
            if (paths.Count == 0) return;
            DragAndDrop.visualMode = DragAndDropVisualMode.Copy;
            if (type == EventType.DragPerform)
            {
                DragAndDrop.AcceptDrag();
                EditorApplication.delayCall += () => PackageGate.Open(paths);
            }
            Event.current.Use();
        }

        void DrawToolbar(int red, int yellow)
        {
            using (new EditorGUILayout.HorizontalScope(EditorStyles.toolbar))
            {
                bool all = _onlyTypes.Count + _onlyLevels.Count + _search.Length == 0;
                using (new EditorGUI.DisabledScope(all))
                    if (GUILayout.Button("Show all files", EditorStyles.toolbarButton, GUILayout.Width(90)))
                    {
                        _onlyTypes.Clear();
                        _onlyLevels.Clear();
                        _search = "";
                        GUI.FocusControl(null);
                        Refilter();
                    }
                LevelFilter(Severity.Danger, _files.Count(f => f.Level == Severity.Danger));
                LevelFilter(Severity.Check, yellow);
                GUILayout.Space(6);

                string search = _searchField.OnToolbarGUI(_search, GUILayout.MinWidth(80));
                if (search != _search) { _search = search; Refilter(); }

                GUILayout.Space(6);
                if (GUILayout.Button(all ? "Tick all" : "Tick shown", EditorStyles.toolbarButton, GUILayout.Width(84))) TickShown(true);
                if (GUILayout.Button(all ? "Untick all" : "Untick shown", EditorStyles.toolbarButton, GUILayout.Width(84))) TickShown(false);
            }
        }

        /// <summary>"Tick all" leaves out red files, and project settings unless you are looking at them.</summary>
        internal void TickShown(bool on) => Tick(_files.Where(f => Shown(f) && (!on || !f.Blocked && (f.Type != PackageFile.Settings || _onlyTypes.Contains(f.Type)))).ToList(), on);

        void LevelFilter(Severity level, int count)
        {
            if (count == 0) return;
            var old = GUI.backgroundColor;
            bool on = _onlyLevels.Contains(level);
            if (on) GUI.backgroundColor = Gui.Colour(level);
            var content = new GUIContent($"{count} {Gui.Word(level).ToLowerInvariant()}", "Show only these files.");
            if (GUILayout.Toggle(on, content, EditorStyles.toolbarButton, GUILayout.Width(110)) != on)
            {
                if (!_onlyLevels.Remove(level)) _onlyLevels.Add(level);
                Refilter();
            }
            GUI.backgroundColor = old;
        }

        void DrawTypes()
        {
            using (new EditorGUILayout.VerticalScope(GUILayout.Width(TypesWidth)))
            {
                GUILayout.Label("File types", EditorStyles.boldLabel);
                GUILayout.Label("Tick or untick every file of a type, or press Show to list only that type. You can show several.", EditorStyles.wordWrappedMiniLabel);
                _typeScroll = EditorGUILayout.BeginScrollView(_typeScroll);
                foreach (var t in _types) DrawType(t, GUILayoutUtility.GetRect(100, RowHeight, GUILayout.ExpandWidth(true)));
                EditorGUILayout.EndScrollView();
            }
        }

        void DrawType(TypeRow t, Rect row)
        {
            bool only = _onlyTypes.Contains(t.Name);
            if (only) EditorGUI.DrawRect(row, new Color(0.24f, 0.48f, 0.75f, 0.35f));

            using (new EditorGUI.DisabledScope(t.Total == 0))
                if (Tickbox(new Rect(row.x + 4, row.y + 2, 16, 16), t.Ticked, t.Total)) Flip(t.Files);

            var worst = t.Files.Max(f => f.Level);
            if (worst >= Severity.Check) EditorGUI.DrawRect(new Rect(row.x + 24, row.y + 6, 8, 8), Gui.Colour(worst));

            string kind = PackageFile.Kind(t.Name);
            GUI.Label(new Rect(row.x + 36, row.y + 1, row.width - 136, 18), new GUIContent(kind.Length > 0 ? $"{t.Name}  {kind}" : t.Name, $"{t.Files.Count} file{S(t.Files.Count)}, {PackageFile.Bytes(t.Files.Sum(f => f.Size))}"));
            GUI.Label(new Rect(row.xMax - 100, row.y + 1, 50, 18), t.Total == 0 ? "-" : $"{t.Ticked}/{t.Total}", Right);

            if (GUI.Toggle(new Rect(row.xMax - 46, row.y + 1, 44, 17), only, "Show", EditorStyles.miniButton) != only)
            {
                if (!_onlyTypes.Remove(t.Name)) _onlyTypes.Add(t.Name);
                Refilter();
            }
        }

        static GUIStyle s_right;
        static GUIStyle Right => s_right ??= new GUIStyle(EditorStyles.miniLabel) { alignment = TextAnchor.MiddleRight };

        static bool Tickbox(Rect rect, int ticked, int total)
        {
            EditorGUI.BeginChangeCheck();
            EditorGUI.showMixedValue = ticked > 0 && ticked < total;
            EditorGUI.Toggle(rect, total > 0 && ticked == total);
            EditorGUI.showMixedValue = false;
            return EditorGUI.EndChangeCheck();
        }

        void DrawDetails()
        {
            var f = _tree.Selected;
            if (f == null) return;
            _detailScroll = EditorGUILayout.BeginScrollView(_detailScroll, GUILayout.Height(f.Level >= Severity.Low ? 190 : 100));
            using (new EditorGUILayout.HorizontalScope())
            {
                var preview = Preview(f);
                if (preview != null) GUI.DrawTexture(GUILayoutUtility.GetRect(84, 84, GUILayout.ExpandWidth(false)), preview, ScaleMode.ScaleToFit);
                using (new EditorGUILayout.VerticalScope())
                {
                    GUILayout.Label(f.Path + (_packages.Count > 1 ? $"  ({f.Package.Name})" : ""), EditorStyles.wordWrappedLabel);
                    GUILayout.Label($"{PackageFile.Bytes(f.Size)}. {f.StateHelp}" + (f.Report == null ? " Nothing suspicious found." : ""), EditorStyles.wordWrappedMiniLabel);
                }
            }
            if (f.Report != null) Gui.Report(f.Report);
            EditorGUILayout.EndScrollView();
        }

        Texture2D Preview(PackageFile f)
        {
            if (_previewOf == f.PreviewPath) return _preview;
            _previewOf = f.PreviewPath;
            if (_preview != null) DestroyImmediate(_preview);
            _preview = null;
            if (string.IsNullOrEmpty(f.PreviewPath) || !File.Exists(f.PreviewPath)) return null;
            var texture = new Texture2D(2, 2) { hideFlags = HideFlags.HideAndDontSave };
            if (texture.LoadImage(File.ReadAllBytes(f.PreviewPath))) _preview = texture; else DestroyImmediate(texture);
            return _preview;
        }

        void DrawBottom()
        {
            var ticked = _files.Where(f => f.Ticked).ToList();
            GUILayout.Space(4);
            using (new EditorGUILayout.HorizontalScope())
            {
                GUILayout.Label($"{ticked.Count} of {_files.Count(f => f.CanTick)} ticked, {PackageFile.Bytes(ticked.Sum(f => f.Size))}", GUILayout.Height(28));
                int hidden = ticked.Count(f => !Shown(f));
                if (hidden > 0) GUILayout.Label($"({hidden} not shown right now)", EditorStyles.miniLabel, GUILayout.Height(28));
                GUILayout.FlexibleSpace();
                if (GUILayout.Button("Cancel", GUILayout.Width(100), GUILayout.Height(28))) { Close(); GUIUtility.ExitGUI(); }
                int count = ticked.Count(Importer.Wanted);
                using (new EditorGUI.DisabledScope(count == 0))
                    if (GUILayout.Button($"Import {count} file{S(count)}", GUILayout.Width(150), GUILayout.Height(28))) { Import(); GUIUtility.ExitGUI(); }
            }
            GUILayout.Space(6);
        }

        /// <summary>The folder tree. Only holds files that pass the filters, so ticking a folder only changes what you can see.</summary>
        internal class FileTree : TreeView
        {
            class Node : TreeViewItem { public PackageFile File; public int Ticked, Total; }

            static Texture2D s_folder, s_package;
            readonly ImportWindow _window;
            readonly Dictionary<string, int> _ids = new Dictionary<string, int>(); // Keeps folders open or closed while filtering.

            public FileTree(ImportWindow window) : base(new TreeViewState())
            {
                _window = window;
                rowHeight = 18;
                showAlternatingRowBackgrounds = true;
                extraSpaceBeforeIconAndLabel = 20;
                s_folder ??= EditorGUIUtility.FindTexture("Folder Icon");
                s_package ??= EditorGUIUtility.FindTexture("Package Manager");
            }

            public PackageFile Selected => GetSelection().Count == 1 && rootItem != null ? (FindItem(GetSelection()[0], rootItem) as Node)?.File : null;

            int Id(string path) => _ids.TryGetValue(path, out int id) ? id : _ids[path] = _ids.Count + 1;

            protected override TreeViewItem BuildRoot()
            {
                var root = new Node { id = 0, depth = -1, children = new List<TreeViewItem>() };
                var folders = new Dictionary<string, Node> { { "", root } };

                Node Folder(string path)
                {
                    if (folders.TryGetValue(path, out var node)) return node;
                    int slash = path.LastIndexOf('/');
                    node = new Node { id = Id(path + "/"), displayName = path.Substring(slash + 1), icon = s_folder };
                    folders[path] = node;
                    Folder(slash > 0 ? path.Substring(0, slash) : "").AddChild(node);
                    return node;
                }

                bool several = _window._packages.Count > 1;
                for (int i = 0; several && i < _window._packages.Count; i++)
                    if (_window._packages[i].Files.Any(_window.Shown))
                    {
                        var top = new Node { id = Id("package " + i), displayName = _window._packages[i].Name, icon = s_package };
                        folders[i + ":"] = top;
                        root.AddChild(top);
                    }

                foreach (var f in _window._files.Where(_window.Shown))
                {
                    string prefix = several ? _window._packages.IndexOf(f.Package) + ":" : "";
                    int slash = f.Path.LastIndexOf('/');
                    Folder(slash > 0 ? prefix + (several ? "/" : "") + f.Path.Substring(0, slash) : prefix).AddChild(new Node
                    {
                        id = Id(prefix + f.Path), displayName = f.Path.Substring(slash + 1), File = f, icon = f.IsFolder ? s_folder : InternalEditorUtility.GetIconForFile(f.Path)
                    });
                }
                Sort(root);
                SetupDepthsFromParentsAndChildren(root);
                Count(root);
                return root;
            }

            static void Sort(TreeViewItem item)
            {
                if (!item.hasChildren) return;
                item.children = item.children.OrderBy(c => ((Node)c).File != null).ThenBy(c => c.displayName, StringComparer.OrdinalIgnoreCase).ToList();
                foreach (var c in item.children) Sort(c);
            }

            public void Count() { if (rootItem != null) Count((Node)rootItem); }

            static void Count(Node n)
            {
                n.Ticked = n.File != null && n.File.Ticked ? 1 : 0;
                n.Total = n.File != null && n.File.CanTick ? 1 : 0;
                if (!n.hasChildren) return;
                foreach (Node c in n.children) { Count(c); n.Ticked += c.Ticked; n.Total += c.Total; }
            }

            static IEnumerable<PackageFile> FilesIn(Node n) =>
                (n.File != null ? new[] { n.File } : Enumerable.Empty<PackageFile>()).Concat(n.hasChildren ? n.children.Cast<Node>().SelectMany(FilesIn) : Enumerable.Empty<PackageFile>());

            void Flip(IEnumerable<int> ids) => _window.Flip(FindRows(ids.ToList()).Cast<Node>().SelectMany(FilesIn).Distinct().ToList());

            protected override void RowGUI(RowGUIArgs args)
            {
                var node = (Node)args.item;
                var row = args.rowRect;

                using (new EditorGUI.DisabledScope(node.Total == 0))
                {
                    // Ticking one of several selected rows ticks them all.
                    if (Tickbox(new Rect(row.x + GetContentIndent(node), row.y + 1, 16, 16), node.Ticked, node.Total))
                        Flip(IsSelected(node.id) ? GetSelection() : new[] { node.id });

                    args.rowRect.width -= 180;
                    base.RowGUI(args);
                    if (node.File == null) return;
                    GUI.Label(new Rect(row.xMax - 96, row.y, 90, row.height), new GUIContent(node.File.State, node.File.StateHelp), Right);
                    GUI.Label(new Rect(row.xMax - 162, row.y, 62, row.height), node.File.IsFolder ? "" : PackageFile.Bytes(node.File.Size), Right);
                }
                if (node.File.Level >= Severity.Check) EditorGUI.DrawRect(new Rect(row.xMax - 176, row.y + 5, 8, 8), Gui.Colour(node.File.Level));
            }

            protected override void KeyEvent()
            {
                if (Event.current.type != EventType.KeyDown || Event.current.keyCode != KeyCode.Space || !HasSelection()) return;
                Flip(GetSelection());
                Event.current.Use();
            }

            internal IEnumerable<string> Dump() => GetRows().Cast<Node>().Select(n => $"{new string(' ', n.depth * 2)}{n.displayName} {n.Ticked}/{n.Total}");
        }
    }
}
