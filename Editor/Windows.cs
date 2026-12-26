using System.Collections.Generic;
using System.IO;
using System.Linq;
using UnityEditor;
using UnityEngine;

namespace ImportGuard
{
    internal static class Gui
    {
        static GUIStyle s_wrap, s_code, s_chip;
        static readonly HashSet<string> s_open = new HashSet<string>();

        static GUIStyle Wrap => s_wrap ??= new GUIStyle(EditorStyles.label) { wordWrap = true };
        static GUIStyle Code => s_code ??= new GUIStyle(EditorStyles.wordWrappedMiniLabel) { padding = new RectOffset(16, 4, 0, 3) };
        static GUIStyle Chip => s_chip ??= new GUIStyle(EditorStyles.miniBoldLabel) { alignment = TextAnchor.MiddleCenter, normal = { textColor = Color.black }, hover = { textColor = Color.black } };

        public static Color Colour(Severity s) => s == Severity.Danger ? new Color(0.95f, 0.42f, 0.38f) : s == Severity.Check ? new Color(0.95f, 0.78f, 0.30f) : new Color(0.45f, 0.78f, 0.50f);
        public static string Word(Severity s) => s == Severity.Danger ? "DANGER" : s == Severity.Check ? "WORTH A LOOK" : "LOW RISK";

        public static void Text(string text) => GUILayout.Label(text, Wrap);

        public static void Title(string text, bool alarm)
        {
            var bar = GUILayoutUtility.GetRect(0, 34, GUILayout.ExpandWidth(true));
            EditorGUI.DrawRect(bar, alarm ? new Color(0.62f, 0.18f, 0.16f) : new Color(0.22f, 0.36f, 0.30f));
            var style = new GUIStyle(EditorStyles.boldLabel) { fontSize = 14, alignment = TextAnchor.MiddleLeft, normal = { textColor = Color.white } };
            GUI.Label(new Rect(bar.x + 10, bar.y, bar.width - 20, bar.height), text, style);
            GUILayout.Space(6);
        }

        public static void Report(FileReport r, System.Action buttons = null)
        {
            using (new EditorGUILayout.VerticalScope(EditorStyles.helpBox))
            {
                using (new EditorGUILayout.HorizontalScope())
                {
                    var chip = GUILayoutUtility.GetRect(92, 18, GUILayout.ExpandWidth(false));
                    EditorGUI.DrawRect(chip, Colour(r.Level));
                    GUI.Label(chip, Word(r.Level), Chip);
                    GUILayout.Label(new GUIContent(Path.GetFileName(r.path), r.path), EditorStyles.boldLabel, GUILayout.MinWidth(60));
                    GUILayout.FlexibleSpace();
                    buttons?.Invoke();
                }
                GUILayout.Label(r.path, EditorStyles.wordWrappedMiniLabel);
                foreach (var f in r.findings.OrderByDescending(f => f.severity)) Finding(r, f);
                VirusTotalRow(r);
            }
        }

        static void Finding(FileReport r, Finding f)
        {
            using (new EditorGUILayout.HorizontalScope())
            {
                var dot = GUILayoutUtility.GetRect(10, 18, GUILayout.ExpandWidth(false));
                EditorGUI.DrawRect(new Rect(dot.x + 1, dot.y + 5, 9, 9), Colour(f.severity));
                GUILayout.Label(f.reason, Wrap);
            }
            if (!string.IsNullOrEmpty(f.hint)) GUILayout.Label(f.hint, Code);

            if (f.details == null || f.details.Count == 0)
            {
                if (!string.IsNullOrEmpty(f.snippet)) Copyable(f.snippet.StartsWith("Decoded: ") ? f.snippet : "Found: " + f.snippet);
                return;
            }
            string key = r.path + f.reason;
            bool open = s_open.Contains(key) ^ f.severity == Severity.Danger; // Red ones start open.
            var fold = GUILayoutUtility.GetRect(0, 18, GUILayout.ExpandWidth(true));
            fold.xMin += 16;
            if (EditorGUI.Foldout(fold, open, $"Show what it uses ({f.details.Count})", true) != open)
                if (!s_open.Remove(key)) s_open.Add(key);
            if (!open) return;
            foreach (var d in f.details) Copyable(d);
        }

        static void Copyable(string text)
        {
            float width = EditorGUIUtility.currentViewWidth - 50;
            EditorGUILayout.SelectableLabel(text, Code, GUILayout.Height(Code.CalcHeight(new GUIContent(text), width)));
        }

        static void VirusTotalRow(FileReport r)
        {
            if (string.IsNullOrEmpty(r.sha256)) return;
            var status = VirusTotal.Get(r.sha256);
            bool hasKey = VirusTotal.Key.Length > 0;
            using (new EditorGUILayout.HorizontalScope())
            {
                GUILayout.Label("VirusTotal", EditorStyles.miniLabel, GUILayout.Width(58));
                using (new EditorGUI.DisabledScope(status?.State == VirusTotal.State.Working))
                {
                    if (GUILayout.Button(new GUIContent("Look up", "Only sends the file's fingerprint."), EditorStyles.miniButton, GUILayout.Width(60)))
                    {
                        if (hasKey) VirusTotal.LookUp(r.sha256);
                        else Application.OpenURL(VirusTotal.Page(r.sha256));
                    }
                    if (File.Exists(r.file) && GUILayout.Button(new GUIContent("Upload...", "Sends the whole file to be scanned."), EditorStyles.miniButton, GUILayout.Width(66))) Upload(r, hasKey);
                }
                if (status?.State == VirusTotal.State.Done && GUILayout.Button("Open report", EditorStyles.miniButton, GUILayout.Width(80))) Application.OpenURL(VirusTotal.Page(r.sha256));
                GUILayout.FlexibleSpace();
            }
            if (status == null) return;
            using (new EditorGUILayout.HorizontalScope())
            {
                if (status.State == VirusTotal.State.Done)
                {
                    var dot = GUILayoutUtility.GetRect(10, 18, GUILayout.ExpandWidth(false));
                    // One or two engines are often a false alarm.
                    EditorGUI.DrawRect(new Rect(dot.x + 1, dot.y + 5, 9, 9), Colour(status.Bad > 2 ? Severity.Danger : status.Bad > 0 ? Severity.Check : Severity.Low));
                }
                GUILayout.Label(status.Message, Wrap);
            }
        }

        static void Upload(FileReport r, bool hasKey)
        {
            string name = Path.GetFileName(r.path);
            if (!hasKey)
            {
                if (!EditorUtility.DisplayDialog("Upload by hand", "Without an API key, you drag the file onto VirusTotal's website yourself. This opens the website and the file's folder.\n\nTo upload with one click, add a free key under Tools > Import Guard.", "Open both", "Cancel")) return;
                Application.OpenURL("https://www.virustotal.com/gui/home/upload");
                EditorUtility.RevealInFinder(r.file);
            }
            else if (EditorUtility.DisplayDialog("Upload " + name + "?", "The whole file goes to VirusTotal, which shares files with antivirus companies and its paying customers. You can't take it back.\n\nDon't upload paid assets you aren't allowed to share, or anything private.", "Upload", "Cancel"))
                VirusTotal.Upload(r.sha256, r.file, name);
        }
    }

    /// <summary>Quarantine list and project scan.</summary>
    internal class GuardWindow : EditorWindow
    {
        [SerializeField] List<FileReport> _scan;
        [SerializeField] bool _scanned, _hideRed, _hideYellow, _showGreen;
        Vector2 _scroll;
        string _newKey;

        [MenuItem("Tools/Import Guard")]
        public static void Open()
        {
            if (Application.isBatchMode) return;
            var window = GetWindow<GuardWindow>("Import Guard");
            window.minSize = new Vector2(460, 360);
            window.Repaint();
        }

        void CreateGUI() => rootVisualElement.schedule.Execute(Repaint).Every(500);

        public static void ShowScan(List<FileReport> found)
        {
            if (Application.isBatchMode) return;
            Open();
            var window = GetWindow<GuardWindow>();
            window._scan = found;
            window._scanned = true;
        }

        void OnGUI()
        {
            var files = Store.Quarantined;
            int fresh = files.Count(q => !q.seen);
            Gui.Title(Quarantine.StuckCount > 0 ? "A dangerous file is still in the project" : fresh > 0 ? $"{fresh} dangerous file{(fresh == 1 ? "" : "s")} moved to quarantine" : "Import Guard is on", fresh > 0 || Quarantine.StuckCount > 0);

            if (Quarantine.StuckCount > 0)
            {
                EditorGUILayout.HelpBox($"{Quarantine.StuckCount} dangerous file(s) could not be moved. New scripts won't load until they are gone. Close anything that uses them, then retry.", MessageType.Error);
                if (GUILayout.Button("Retry")) { Quarantine.RetryStuck(); GUIUtility.ExitGUI(); }
            }

            _scroll = EditorGUILayout.BeginScrollView(_scroll);
            DrawQuarantine(files);
            DrawScan();
            DrawKey();
            EditorGUILayout.EndScrollView();

            using (new EditorGUILayout.HorizontalScope())
            {
                if (GUILayout.Button("Scan project", GUILayout.Height(26))) { _scan = Store.ScanProject(); _scanned = true; GUIUtility.ExitGUI(); }
                if (GUILayout.Button("Open quarantine folder", GUILayout.Height(26)))
                {
                    Directory.CreateDirectory(Store.Folder + "/quarantine");
                    EditorUtility.RevealInFinder(Store.Folder + "/quarantine");
                }
                if (fresh > 0 && GUILayout.Button("OK, keep quarantined", GUILayout.Height(26)))
                {
                    foreach (var q in files) q.seen = true;
                    Store.SaveList();
                }
            }
            GUILayout.Space(6);
        }

        void DrawQuarantine(List<QuarantinedFile> files)
        {
            GUILayout.Label("Quarantine", EditorStyles.boldLabel);
            Gui.Text(files.Count == 0 ? "Empty." : "These files are out of the project and can't run. Only restore one if you're sure it's safe.");
            foreach (var q in files.AsEnumerable().Reverse().ToList())
                Gui.Report(q.report, () =>
                {
                    GUILayout.Label(q.time, EditorStyles.miniLabel);
                    if (GUILayout.Button("Restore", EditorStyles.miniButton)) Restore(q);
                    if (GUILayout.Button("Delete", EditorStyles.miniButton) &&
                        EditorUtility.DisplayDialog("Delete this file?", q.report.path + "\n\nThis can't be undone.", "Delete", "Cancel"))
                    {
                        Quarantine.Delete(q);
                        GUIUtility.ExitGUI();
                    }
                });
        }

        void DrawScan()
        {
            if (!_scanned) return;
            GUILayout.Space(8);
            GUILayout.Label("Already in this project", EditorStyles.boldLabel);
            Gui.Text("Nothing here was moved. Red: malware does this and normal packages almost never do. Yellow: powerful, but normal tools do it too. Green: common and harmless on its own.");
            using (new EditorGUILayout.HorizontalScope())
            {
                _hideRed = !Filter(Severity.Danger, !_hideRed);
                _hideYellow = !Filter(Severity.Check, !_hideYellow);
                _showGreen = Filter(Severity.Low, _showGreen);
            }
            foreach (var r in _scan.Where(r => r.Level == Severity.Danger ? !_hideRed : r.Level == Severity.Check ? !_hideYellow : _showGreen).ToList())
                Gui.Report(r, () =>
                {
                    if (!GUILayout.Button("Quarantine", EditorStyles.miniButton)) return;
                    _scan.Remove(r);
                    Quarantine.MoveOut(new List<FileReport> { r });
                    GUIUtility.ExitGUI();
                });
        }

        bool Filter(Severity level, bool on)
        {
            var old = GUI.backgroundColor;
            if (on) GUI.backgroundColor = Gui.Colour(level);
            on = GUILayout.Toggle(on, $"{Gui.Word(level)} ({_scan.Count(r => r.Level == level)})", "Button");
            GUI.backgroundColor = old;
            return on;
        }

        void DrawKey()
        {
            GUILayout.Space(8);
            GUILayout.Label("VirusTotal key (optional)", EditorStyles.boldLabel);
            bool has = VirusTotal.Key.Length > 0;
            Gui.Text(has ? "A key is saved in this PC's Unity preferences, not in the project." : "With your own free key, results show up here and files can be uploaded with one click. Make an account on virustotal.com, then copy the key from your profile menu.");
            using (new EditorGUILayout.HorizontalScope())
            {
                if (has)
                {
                    if (GUILayout.Button("Remove key", GUILayout.Width(100))) VirusTotal.Key = "";
                    return;
                }
                _newKey = EditorGUILayout.PasswordField(_newKey);
                if (GUILayout.Button("Save", GUILayout.Width(60))) { VirusTotal.Key = _newKey; _newKey = ""; GUI.FocusControl(null); }
                if (GUILayout.Button("Get a key", GUILayout.Width(80))) Application.OpenURL("https://www.virustotal.com/gui/my-apikey");
            }
        }

        static void Restore(QuarantinedFile q)
        {
            if (!EditorUtility.DisplayDialog("Restore this file?", q.report.path + "\n\nUnity will run it if it is code. This exact file won't be flagged again in this project.", "Restore", "Cancel")) return;
            string error = Quarantine.Restore(q);
            if (error != null) EditorUtility.DisplayDialog("Import Guard", error, "OK");
            else AssetDatabase.Refresh();
            GUIUtility.ExitGUI();
        }
    }
}
