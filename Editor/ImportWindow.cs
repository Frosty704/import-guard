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
        List<PackageFile> _lost = new List<PackageFile>(); // Ticked code that looks for files in their old place.
        string _droppedOn, _goesTo, _goesNote, _targetWarning, _missing;
        List<List<string>> _chains = new List<List<string>>();
        Action _later; // Changes to the layout wait for the next one, or Unity's GUI gets confused halfway.
        Vector2 _chainScroll;
        List<TypeRow> _types;
        FileTree _tree;
        SearchField _searchField;
        string _search = "";
        Vector2 _typeScroll, _detailScroll;
        Texture2D _preview;
        string _previewOf;
        bool _finished;

        // Paranoid mode.
        const string ParanoidKey = "ImportGuard.Paranoid";
        internal bool _paranoid;
        internal PackageFile _hover;
        PackageFile _hoverNow;
        Rect _hoverRow;
        Vector2 _mouse = new Vector2(-1, -1), _origin;
        Rect _treeArea;
        double _hoverSince;
        const double HoverDelay = 0.3;

        internal static Func<int, bool> ConfirmDanger = count => EditorUtility.DisplayDialog($"Import {count} dangerous file{S(count)}?",
            "Unity will run this code with full access to your PC and accounts. These exact files won't be flagged again in this project.", "Import anyway", "Go back");

        internal class TypeRow { public string Name; public List<PackageFile> Files; public int Ticked, Total; }

        public static bool IsOpen => HasOpenInstances<ImportWindow>();

        /// <summary>Adds to the window if it is already open, so several packages can be imported together.</summary>
        public static void Open(List<Package> packages)
        {
            bool open = IsOpen;
            var window = GetWindow<ImportWindow>(true, "Import Unity Package");
            window.minSize = new Vector2(820, 620);
            window.Load(open && window._packages != null ? window._packages.Where(p => packages.All(n => n.FilePath != p.FilePath)).Concat(packages).ToList() : packages, packages);
        }

        void Load(List<Package> packages, List<Package> added)
        {
            _paranoid = EditorPrefs.GetBool(ParanoidKey);
            wantsMouseMove = wantsMouseEnterLeaveWindow = true;
            _packages = packages;
            _files = packages.SelectMany(p => p.Files).ToList();
            _finished = false;
            _onlyTypes.Clear();
            _onlyLevels.Clear();
            _search = "";
            bool fresh = packages.Count == added.Count;
            if (fresh)
            {
                Plan.Mode = Duplicates.Normal;
                Place.Reset();
            }
            _droppedOn = added.Select(p => p.DroppedOn).LastOrDefault(d => d != null) ?? (fresh ? null : _droppedOn);
            foreach (var f in added.SelectMany(p => p.Files)) f.Ticked = f.CanTick && f.Status > 0 && !f.Blocked && f.Type != PackageFile.Settings;
            _chains = packages.Select(Place.Chain).Where(c => c.Count > 0).GroupBy(c => c[c.Count - 1], StringComparer.OrdinalIgnoreCase).Select(g => g.First()).ToList();
            Place.Apply(packages); // Also finds the folders that can't be left out.
            if (fresh && _droppedOn != null && EditorPrefs.GetBool(UseDropped)) Place.SetTarget(_droppedOn, packages);

            _types = _files.GroupBy(f => f.Type).Select(g => new TypeRow { Name = g.Key, Files = g.ToList() }).OrderByDescending(t => t.Files.Count).ThenBy(t => t.Name).ToList();
            _tree = new FileTree(this);
            _searchField = new SearchField();
            PlacesChanged();
        }

        const string UseDropped = "ImportGuard.UseDroppedFolder";

        /// <param name="folder">Null for the package's own place.</param>
        internal void SetTarget(string folder)
        {
            if (folder == null || folder == _droppedOn) EditorPrefs.SetBool(UseDropped, folder != null);
            Place.SetTarget(folder, _packages);
            PlacesChanged();
        }

        internal void KeepFolder(string folder, bool keep)
        {
            Place.Keep(folder, keep);
            PlacesChanged();
        }

        void PlacesChanged()
        {
            Place.Apply(_packages);
            Plan.FindTwins(_packages);
            _new = FindNew();
            Refilter();
            _tree.ExpandAll();
            TicksChanged();
        }

        static string Where(List<PackageFile> stay)
        {
            string places = string.Join(", ", stay.Select(f => string.Join("/", f.Original.Split('/').Take(2))).Distinct().Take(3));
            bool one = stay.Count == 1;
            return Place.Changed ? $"{stay.Count} file{S(stay.Count)} only work{(one ? "s" : "")} in {places}, so {(one ? "it goes" : "they go")} there." : $"{stay.Count} file{S(stay.Count)} go{(one ? "es" : "")} into {places}.";
        }

        /// <summary>Sums up in one line where the ticked files end up.</summary>
        void SumUp()
        {
            _lost = Place.Lost(_files);
            _targetWarning = Place.TargetWarning(_files);
            _missing = Missing.Find(_files).Text(Place.Changed);
            var wanted = _files.Where(f => Importer.Wanted(f) && f.Type != PackageFile.Settings).ToList();
            var yours = wanted.Where(f => f.Exists && f.Outcome == Outcome.Normal).ToList();
            var stay = wanted.Except(yours).Where(f => Place.IsFixed(f.Original)).ToList();
            string shared = null;
            foreach (var f in wanted.Except(yours).Except(stay))
            {
                string folder = Place.Parent(f.FinalPath);
                shared ??= folder;
                while (!(folder + "/").StartsWith(shared + "/", StringComparison.OrdinalIgnoreCase)) shared = Place.Parent(shared);
            }
            _goesTo = shared != null ? shared + "/" : yours.Count + stay.Count > 0 ? "" : "Nothing is ticked.";
            var notes = new List<string>();
            if (yours.Count > 0) notes.Add($"{yours.Count} file{S(yours.Count)} you already have {(yours.Count == 1 ? "is" : "are")} overwritten where yours {(yours.Count == 1 ? "is" : "are")} now." + (Place.Changed ? " Pick Separate copy for a second one here." : ""));
            if (stay.Count > 0) notes.Add(Where(stay));
            _goesNote = string.Join(" ", notes);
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
            && (_search.Length == 0 || f.Path.IndexOf(_search, StringComparison.OrdinalIgnoreCase) >= 0 || f.Original.IndexOf(_search, StringComparison.OrdinalIgnoreCase) >= 0);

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
                SumUp();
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
            if (!_finished && _packages != null)
            {
                foreach (var p in _packages) PackageGate.Cancel(p);
                Place.Reset();
            }
            if (_preview != null) DestroyImmediate(_preview);
        }

        // Shows VirusTotal answers as they arrive.
        void CreateGUI() => rootVisualElement.schedule.Execute(Repaint).Every(500);

        static string S(int count) => count == 1 ? "" : "s";

        internal void SetParanoid(bool on)
        {
            _paranoid = on;
            EditorPrefs.SetBool(ParanoidKey, on);
            Repaint();
        }

        void TrackMouse()
        {
            var type = Event.current.type;
            _origin = GUIUtility.GUIToScreenPoint(Vector2.zero);
            if (type == EventType.MouseLeaveWindow) _mouse = new Vector2(-1, -1);
            else if (type == EventType.MouseMove || type == EventType.MouseDrag || type == EventType.MouseUp || type == EventType.ScrollWheel) _mouse = Event.current.mousePosition;
            else
            {
                if (type == EventType.Repaint) _hoverNow = null;
                return;
            }
            if (_paranoid) Repaint();
        }

        void OnGUI()
        {
            if (_files == null) { Close(); return; } // Unity reloaded scripts while this was open.
            TrackMouse();
            if (_later != null && Event.current.type == EventType.Layout)
            {
                var change = _later;
                _later = null;
                change();
            }

            int red = _files.Count(f => f.Blocked), yellow = _files.Count(f => f.Level == Severity.Check);
            Gui.Title(red > 0 ? $"{Names}: {red} dangerous file{S(red)}" : Names, red > 0);
            if (red > 0) Gui.Text("The red files are unticked. Nothing has been imported and none of this code has run. If you don't fully trust the seller, press Cancel.");

            DrawPlace();
            DrawDuplicates();
            HandleDrop();
            DrawToolbar(red, yellow);
            using (new EditorGUILayout.HorizontalScope(GUILayout.ExpandHeight(true)))
            {
                DrawTypes();
                var area = GUILayoutUtility.GetRect(100, 9999, 100, 9999);
                if (Event.current.type == EventType.Repaint) _treeArea = area;
                _tree.OnGUI(area);
            }
            DrawDetails();
            DrawBottom();
            DrawHover();
        }

        void DrawPlace()
        {
            using (new EditorGUILayout.HorizontalScope())
            {
                GUILayout.Label("Import into:", GUILayout.Width(145));
                bool other = Place.Target != null && Place.Target != _droppedOn;
                Choice(Place.Target == null, new GUIContent("Package's own place", "Where the maker put it, straight in Assets."), () => SetTarget(null));
                using (new EditorGUI.DisabledScope(_droppedOn == null))
                    Choice(Place.Target != null && !other, _droppedOn == null ? new GUIContent("Folder you dropped it on", "Drop a package on a folder in the Project window to use this.")
                        : new GUIContent("Dropped on: " + Short(_droppedOn), _droppedOn), () => SetTarget(_droppedOn));
                Choice(other, other ? new GUIContent("Other: " + Short(Place.Target), Place.Target) : new GUIContent("Other folder...", "Pick any folder in Assets."), PickFolder);
                GUILayout.FlexibleSpace();
            }

            var extra = Place.LeftOut.Where(f => !_chains.Any(c => c.Contains(f, StringComparer.OrdinalIgnoreCase))).OrderBy(f => f).ToList();
            int lines = _chains.Count + (extra.Count > 0 ? 1 : 0);
            if (lines > 0)
                using (new EditorGUILayout.HorizontalScope())
                {
                    GUILayout.Label(new GUIContent("Folders to keep:", "Untick a folder to leave it out. What is in it moves one level up."), GUILayout.Width(145));
                    if (lines > 3) _chainScroll = EditorGUILayout.BeginScrollView(_chainScroll, GUILayout.Height(66));
                    using (new EditorGUILayout.VerticalScope())
                    {
                        foreach (var chain in _chains) DrawFolders(chain, "/", Place.Name);
                        if (extra.Count > 0) DrawFolders(extra, "", f => f.Substring(7));
                    }
                    if (lines > 3) EditorGUILayout.EndScrollView();
                }

            using (new EditorGUILayout.HorizontalScope())
            {
                GUILayout.Label("Goes to:", GUILayout.Width(145));
                using (new EditorGUILayout.VerticalScope())
                {
                    if (_goesTo.Length > 0) GUILayout.Label(_goesTo, Bold);
                    if (_goesNote.Length > 0) GUILayout.Label(_goesNote, EditorStyles.wordWrappedMiniLabel);
                }
            }
            if (_missing != null) EditorGUILayout.HelpBox(_missing, MessageType.Warning);
            if (_targetWarning != null) EditorGUILayout.HelpBox(_targetWarning, MessageType.Warning);
            if (_lost.Count > 0)
                EditorGUILayout.HelpBox($"{_lost.Count} code file{S(_lost.Count)} look{(_lost.Count == 1 ? "s" : "")} for other files by their folder, and may not find them in the new place: {string.Join(", ", _lost.Take(3).Select(f => Place.Name(f.Path)))}{(_lost.Count > 3 ? "..." : "")}. The package's own place is safer for this one.", MessageType.Warning);
            GUILayout.Space(4);
        }

        static GUIStyle s_bold;
        static GUIStyle Bold => s_bold ??= new GUIStyle(EditorStyles.boldLabel) { wordWrap = true };

        static string Short(string folder)
        {
            string name = folder.Substring(folder.IndexOf('/') + 1);
            return name.Length <= 34 ? name : "..." + name.Substring(name.Length - 32);
        }

        void Choice(bool on, GUIContent label, Action choose)
        {
            // Picking "Other" again opens the folder picker again.
            if (GUILayout.Toggle(on, label, "Button") != on && (!on || choose == PickFolder)) _later = choose;
        }

        void PickFolder()
        {
            string picked = EditorUtility.OpenFolderPanel("Import into", Place.Target ?? _droppedOn ?? "Assets", "");
            if (string.IsNullOrEmpty(picked)) return;
            string folder = Place.InProject(picked);
            if (folder == null) EditorUtility.DisplayDialog("Import Guard", "Pick a folder inside this project's Assets folder.", "OK");
            else SetTarget(folder == "Assets" ? null : folder);
        }

        /// <summary>One tick box for each folder, on as many lines as needed.</summary>
        void DrawFolders(List<string> folders, string between, Func<string, string> name)
        {
            float room = position.width - 175, used = 0;
            EditorGUILayout.BeginHorizontal();
            for (int i = 0; i < folders.Count; i++)
            {
                string folder = folders[i], needed = Place.WhyNeeded(folder);
                bool keep = !Place.LeftOut.Contains(folder);
                var label = new GUIContent(name(folder), needed ?? (keep ? "Untick to leave this folder out. What is in it moves one level up." : "Left out. Tick to keep this folder."));
                float width = EditorStyles.toggle.CalcSize(label).x + 6;
                if (used > 0 && used + width + 12 > room)
                {
                    GUILayout.FlexibleSpace();
                    EditorGUILayout.EndHorizontal();
                    EditorGUILayout.BeginHorizontal();
                    used = 0;
                }
                using (new EditorGUI.DisabledScope(needed != null))
                    if (GUILayout.Toggle(keep, label, GUILayout.Width(Mathf.Min(width, room))) != keep) _later = () => KeepFolder(folder, !keep);
                used += width;
                if (between.Length == 0 || i == folders.Count - 1) continue;
                GUILayout.Label(between, GUILayout.Width(10));
                used += 14;
            }
            GUILayout.FlexibleSpace();
            EditorGUILayout.EndHorizontal();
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
                var old = GUI.backgroundColor;
                if (_paranoid) GUI.backgroundColor = Gui.Colour(Severity.Check);
                if (GUILayout.Toggle(_paranoid, new GUIContent("Paranoid", "For reading along yourself. Point at a .cs file to see its imports and every line that could possibly be misused, or click it for the whole list. It doesn't change any colours or ticks."), EditorStyles.toolbarButton, GUILayout.Width(70)) != _paranoid) SetParanoid(!_paranoid);
                GUI.backgroundColor = old;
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
            bool audit = _paranoid && f.Type == ".cs";
            float height = audit ? Mathf.Clamp(position.height * 0.36f, 180, 420) : f.Level >= Severity.Low ? 180 : 100;
            _detailScroll = EditorGUILayout.BeginScrollView(_detailScroll, GUILayout.Height(height));
            using (new EditorGUILayout.HorizontalScope())
            {
                var preview = Preview(f);
                if (preview != null) GUI.DrawTexture(GUILayoutUtility.GetRect(84, 84, GUILayout.ExpandWidth(false)), preview, ScaleMode.ScaleToFit);
                using (new EditorGUILayout.VerticalScope())
                {
                    GUILayout.Label(f.FinalPath + (_packages.Count > 1 ? $"  ({f.Package.Name})" : ""), EditorStyles.wordWrappedLabel);
                    if (f.FinalPath != f.Original) GUILayout.Label("In the package: " + f.Original, EditorStyles.wordWrappedMiniLabel);
                    GUILayout.Label($"{PackageFile.Bytes(f.Size)}. {f.StateHelp}" + (f.Report == null ? " Nothing suspicious found." : ""), EditorStyles.wordWrappedMiniLabel);
                }
            }
            if (audit) AuditView.Full(f, _detailScroll.y, height);
            if (f.Report != null) Gui.Report(f.Report);
            EditorGUILayout.EndScrollView();
        }

        /// <summary>Called for every row of the list that is drawn.</summary>
        void RowDrawn(PackageFile f, Rect row)
        {
            if (!_paranoid || f.Type != ".cs" || Event.current.type != EventType.Repaint || !_treeArea.Contains(_mouse)) return;
            var place = new Rect(GUIUtility.GUIToScreenPoint(row.position) - _origin, row.size);
            if (!place.Contains(_mouse)) return;
            _hoverNow = f;
            _hoverRow = place;
        }

        void DrawHover()
        {
            if (Event.current.type != EventType.Repaint) return;
            if (_hoverNow != _hover)
            {
                _hover = _hoverNow;
                _hoverSince = EditorApplication.timeSinceStartup;
                if (_hover == null) return;
                _ = _hover.Audit; // Starts reading, so it is usually ready in time.
                rootVisualElement.schedule.Execute(Repaint).StartingIn((long)(HoverDelay * 1000) + 30);
            }
            // The selected file already has its whole list below.
            if (_hover == null || _hover == _tree.Selected || EditorApplication.timeSinceStartup - _hoverSince < HoverDelay) return;
            AuditView.Popup(_hover, _hoverRow, position.size);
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
            class Node : TreeViewItem { public PackageFile File; public int Ticked, Total; public readonly HashSet<string> CanLeaveOut = new HashSet<string>(); }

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
                    if (f.Exists || Place.IsFixed(f.Original)) continue;
                    foreach (string original in Place.FoldersAbove(f.Original))
                        if (Place.WhyNeeded(original) == null && Place.Folder(original) is string now && folders.TryGetValue(prefix + (several ? "/" : "") + now, out var node)) node.CanLeaveOut.Add(original);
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
                if (node.File != null) _window.RowDrawn(node.File, row);
                if (node.CanLeaveOut.Count > 0 && GUI.Button(new Rect(row.xMax - 82, row.y + 1, 78, row.height - 2), new GUIContent("Leave out", "Leaves out this folder. What is in it moves one level up. You can undo it under Folders to keep."), EditorStyles.miniButton))
                    _window._later = () => { foreach (string folder in node.CanLeaveOut) Place.Keep(folder, false); _window.PlacesChanged(); };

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
