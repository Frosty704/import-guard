using System.Collections.Generic;
using System.Linq;
using UnityEditor;
using UnityEngine;

namespace ImportGuard
{
    /// <summary>Draws the paranoid list: a short one next to the mouse, and the whole one in the details.</summary>
    internal static class AuditView
    {
        const float RowHeight = 16, NumberWidth = 40, KindWidth = 150;

        static GUIStyle s_code, s_number, s_kind, s_small, s_head;
        static GUIStyle Code => s_code ??= new GUIStyle(EditorStyles.label) { font = EditorGUIUtility.Load("Fonts/RobotoMono/RobotoMono-Regular.ttf") as Font, fontSize = 11, richText = false, wordWrap = false, clipping = TextClipping.Clip, alignment = TextAnchor.MiddleLeft, padding = new RectOffset(2, 2, 0, 0) };
        static GUIStyle Number => s_number ??= new GUIStyle(Code) { alignment = TextAnchor.MiddleRight, normal = { textColor = Color.gray } };
        static GUIStyle Kind => s_kind ??= new GUIStyle(EditorStyles.miniLabel) { richText = false, clipping = TextClipping.Clip, alignment = TextAnchor.MiddleLeft };
        static GUIStyle Small => s_small ??= new GUIStyle(EditorStyles.miniLabel) { richText = false, wordWrap = true };
        static GUIStyle Head => s_head ??= new GUIStyle(EditorStyles.miniBoldLabel) { richText = false, clipping = TextClipping.Clip };

        static string S(int n) => n == 1 ? "" : "s";
        static string ImportsHead(Audit a) => a.Imports.Count == 0 ? "No imports" : "Imports";
        static string LinesHead(Audit a) => a.Lines.Count == 0 ? $"None of its {a.Total} line{S(a.Total)} are on the watch list. That doesn't prove it's safe." : $"Lines to check: {a.Lines.Count} of {a.Total}. It's a wide net, so being listed doesn't make a line bad.";

        static void Dot(float x, float y, Severity s)
        {
            if (s != Severity.None) EditorGUI.DrawRect(new Rect(x, y + 4, 7, 7), Gui.Colour(s));
        }

        static void Row(Rect r, Audit.Line line, bool tooltip, bool import = false)
        {
            string tip = tooltip ? (import ? ImportText(line) : line.Kind + ". " + line.Why + "\n\n" + line.Text) : null;
            GUI.Label(new Rect(r.x, r.y, NumberWidth, RowHeight), line.Number.ToString(), Number);
            Dot(r.x + NumberWidth + 6, r.y, line.Severity);
            GUI.Label(new Rect(r.x + NumberWidth + 17, r.y, KindWidth, RowHeight), new GUIContent(line.Kind, tip), Kind);
            float x = NumberWidth + 17 + KindWidth;
            GUI.Label(new Rect(r.x + x, r.y, r.width - x, RowHeight), new GUIContent(import ? ImportText(line) : line.Text, tip), Code);
        }

        static string ImportText(Audit.Line l) => l.Text + (l.Why.Length > 0 ? $" ({l.Why})" : "");

        /// <summary>Imports next to each other, on as many rows as needed.</summary>
        /// <returns>The height it takes.</returns>
        static float Flow(Rect area, List<Audit.Line> imports, bool draw)
        {
            float x = 0, y = 0;
            foreach (var l in imports)
            {
                var text = new GUIContent(ImportText(l));
                float width = Mathf.Min(Kind.CalcSize(text).x + 20, area.width);
                if (x > 0 && x + width > area.width) { x = 0; y += RowHeight; }
                if (draw)
                {
                    Dot(area.x + x, area.y + y, l.Severity);
                    GUI.Label(new Rect(area.x + x + 9, area.y + y, width - 9, RowHeight), text, Kind);
                }
                x += width;
            }
            return imports.Count == 0 ? 0 : y + RowHeight;
        }

        /// <summary>Only draws, so the mouse still reaches what is under it.</summary>
        public static void Popup(PackageFile f, Rect row, Vector2 window)
        {
            const float pad = 8;
            var a = f.Audit;
            float width = Mathf.Min(window.x - 12, 1000), inner = width - pad * 2;
            float below = window.y - row.yMax - 8, above = row.y - 8;

            // The most important first, in case there isn't room for everything.
            var imports = a == null ? new List<Audit.Line>() : a.Imports.OrderByDescending(l => l.Severity).ThenBy(l => l.Number).ToList();
            float most = Mathf.Max(below, above);
            int allImports = imports.Count;
            while (imports.Count > 6 && Flow(new Rect(0, 0, inner, 0), imports, false) > most * 0.4f) imports.RemoveAt(imports.Count - 1);
            float flow = Flow(new Rect(0, 0, inner, 0), imports, false);

            float needed = a == null ? 40 : pad * 2 + 18 + RowHeight * 2 + 4 + flow + a.Lines.Count * RowHeight + (a.Problem != null ? RowHeight : 0);
            bool up = needed > below && above > below;
            float height = Mathf.Min(needed + RowHeight, up ? above : below);
            var box = new Rect(Mathf.Clamp(row.x, 6, window.x - width - 6), up ? row.y - height - 2 : row.yMax + 2, width, height);

            bool dark = EditorGUIUtility.isProSkin;
            EditorGUI.DrawRect(new Rect(box.x - 1, box.y - 1, box.width + 2, box.height + 2), dark ? new Color(0.45f, 0.45f, 0.45f) : new Color(0.4f, 0.4f, 0.4f));
            EditorGUI.DrawRect(box, dark ? new Color(0.15f, 0.15f, 0.15f) : new Color(0.93f, 0.93f, 0.93f));

            float x = box.x + pad, y = box.y + pad;
            if (a == null) { GUI.Label(new Rect(x, y, inner, 18), "Reading " + Place.Name(f.Path) + "...", Kind); return; }

            GUI.Label(new Rect(x, y, inner, 16), Place.Name(f.Path), Head);
            y += 18;
            if (a.Problem != null) { GUI.Label(new Rect(x, y, inner, RowHeight), a.Problem, Kind); y += RowHeight; }
            GUI.Label(new Rect(x, y, inner, RowHeight), ImportsHead(a) + (allImports > imports.Count ? $" ({allImports - imports.Count} more when you click)" : ""), Head);
            y += RowHeight;
            Flow(new Rect(x, y, inner, flow), imports, true);
            y += flow + 4;
            GUI.Label(new Rect(x, y, inner, RowHeight), LinesHead(a), Head);
            y += RowHeight;

            int room = Mathf.Max(0, Mathf.FloorToInt((box.yMax - pad - y) / RowHeight));
            var lines = a.Lines;
            if (lines.Count > room)
            {
                room = Mathf.Max(0, room - 1);
                lines = lines.OrderByDescending(l => l.Severity).Take(room).OrderBy(l => l.Number).ToList();
            }
            foreach (var l in lines) { Row(new Rect(x, y, inner, RowHeight), l, false); y += RowHeight; }
            if (a.Lines.Count > lines.Count) GUI.Label(new Rect(x, y, inner, RowHeight), $"{a.Lines.Count - lines.Count} more. Click the file to see them all.", Head);
        }

        /// <summary>Everything, in the order of the file. Only draws the rows you can see, because there can be thousands.</summary>
        public static void Full(PackageFile f, float scroll, float height)
        {
            var a = f.Audit;
            using (new EditorGUILayout.VerticalScope(EditorStyles.helpBox))
            {
                if (a == null) { GUILayout.Label("Reading...", Small); return; }
                using (new EditorGUILayout.HorizontalScope())
                {
                    GUILayout.Label("Paranoid list", EditorStyles.boldLabel);
                    GUILayout.FlexibleSpace();
                    if (GUILayout.Button(new GUIContent("Copy list", "Copies the imports and lines as text."), EditorStyles.miniButton, GUILayout.Width(70))) EditorGUIUtility.systemCopyBuffer = a.AsText(f.Original);
                }
                if (a.Problem != null) GUILayout.Label(a.Problem, Small);
                GUILayout.Label(ImportsHead(a), Head);
                Rows(a.Imports, scroll, height, true);
                GUILayout.Label(LinesHead(a), Head);
                Rows(a.Lines, scroll, height);
            }
        }

        static void Rows(List<Audit.Line> lines, float scroll, float height, bool imports = false)
        {
            var area = GUILayoutUtility.GetRect(100, lines.Count * RowHeight, GUILayout.ExpandWidth(true));
            if (Event.current.type != EventType.Repaint || lines.Count == 0) return;
            int first = Mathf.Max(0, Mathf.FloorToInt((scroll - area.y) / RowHeight)), last = Mathf.Min(lines.Count - 1, Mathf.CeilToInt((scroll + height - area.y) / RowHeight));
            for (int i = first; i <= last; i++) Row(new Rect(area.x, area.y + i * RowHeight, area.width, RowHeight), lines[i], true, imports);
        }
    }
}
