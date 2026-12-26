using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using UnityEditor;
using UnityEngine;

namespace ImportGuard
{
    /// <summary>
    /// Layer 2, for files that skip the import dialog: scripted imports, copied files, dragged folders.
    /// New code first runs at the script reload after it compiles, so this locks compiling and reloading,
    /// moves the file out of the project, and only then unlocks.
    /// </summary>
    [InitializeOnLoad]
    internal class Quarantine : AssetPostprocessor
    {
        static readonly List<FileReport> s_stuck = new List<FileReport>();
        static bool s_locked, s_importing, s_moved;
        static double s_lastImportSign;

        /// <summary>Dangerous files that could not be moved. Script reloading stays blocked while there are any.</summary>
        public static int StuckCount => s_stuck.Count;

        static Quarantine()
        {
            EditorApplication.update += FirstTick;
            // A package import normally reloads scripts BEFORE OnPostprocessAllAssets, which is too late.
            // Locking at the start flips that order.
            AssetDatabase.importPackageStarted += _ => BeginImport();
            AssetDatabase.importPackageCompleted += _ => s_importing = false;
            AssetDatabase.importPackageCancelled += _ => s_importing = false;
            AssetDatabase.importPackageFailed += (_, __) => s_importing = false;
        }

        /// <summary>Holds script reloads until the import ends. With the import dialog, that includes the time it is open.</summary>
        public static void BeginImport()
        {
            s_importing = true;
            s_lastImportSign = EditorApplication.timeSinceStartup;
            Lock();
        }

        static void Lock()
        {
            if (!s_locked) { s_locked = true; EditorApplication.LockReloadAssemblies(); }
            // Not delayCall: that doesn't run while Unity is in the background.
            EditorApplication.update -= UnlockWhenClean;
            EditorApplication.update += UnlockWhenClean;
        }

        static void UnlockWhenClean()
        {
            // Every way out of the window is reported, but never stay locked for good if one is missed.
            if (PackageGate.Busy) s_lastImportSign = EditorApplication.timeSinceStartup;
            bool waiting = PackageGate.Busy || s_importing && EditorApplication.timeSinceStartup - s_lastImportSign < 15;
            if (waiting || EditorApplication.isUpdating) return;

            EditorApplication.update -= UnlockWhenClean;
            s_importing = false;
            if (s_moved || s_stuck.Count > 0)
            {
                s_moved = false;
                AssetDatabase.Refresh(); // Makes Unity notice that the files are gone.
                GuardWindow.Open();
            }
            if (s_stuck.Count > 0) return;

            // Unity doesn't compile while locked, so no build has a moved file in it.
            s_locked = false;
            EditorApplication.UnlockReloadAssemblies();
        }

        static void FirstTick()
        {
            if (EditorApplication.isCompiling || EditorApplication.isUpdating) return;
            EditorApplication.update -= FirstTick;

            if (!Store.Ready)
            {
                // First run: whatever is here has already been running, so report it instead of moving it.
                var existing = Store.ScanProject();
                var red = existing.Where(r => r.Dangerous).ToList();
                Store.Trust(red);
                Debug.Log($"[Import Guard] Ready. {red.Count} file(s) already in this project look dangerous.");
                if (red.Count > 0) GuardWindow.ShowScan(existing);
            }
            else if (Store.Quarantined.Any(q => !q.seen)) GuardWindow.Open();
        }

        static void OnPostprocessAllAssets(string[] imported, string[] deleted, string[] moved, string[] movedFrom)
        {
            if (!Store.Ready) return;
            var jobs = imported.Concat(moved).Distinct()
                .Where(p => Store.IsWatched(p) && File.Exists(p))
                .Select(p => new Scanner.Job { AssetPath = p, File = p, Meta = p + ".meta" })
                .ToList();
            var bad = Scanner.ScanAll(jobs, null).Where(r => r != null && r.Dangerous && !Store.IsTrusted(r)).ToList();
            if (bad.Count > 0) MoveOut(bad);
        }

        public static void RetryStuck()
        {
            var again = s_stuck.ToList();
            s_stuck.Clear();
            MoveOut(again);
        }

        public static void MoveOut(List<FileReport> reports)
        {
            Lock();
            s_moved = true;

            string stamp = DateTime.Now.ToString("yyyyMMdd-HHmmss-fff");
            foreach (var r in reports)
            {
                // The added extension means a double click can't run it.
                string stored = $"{Store.Folder}/quarantine/{stamp}/{r.path}.quarantined";
                try
                {
                    if (!File.Exists(r.path)) continue;
                    Directory.CreateDirectory(Path.GetDirectoryName(stored));
                    File.Move(r.path, stored);
                    r.file = stored;
                    Store.Quarantined.Add(new QuarantinedFile { report = r, storedAt = stored, time = DateTime.Now.ToString("yyyy-MM-dd HH:mm") });
                    Store.Distrust(r);
                    if (File.Exists(r.path + ".meta")) File.Move(r.path + ".meta", stored + ".meta");
                    Debug.LogWarning($"[Import Guard] Quarantined {r.path}\n" + string.Join("\n", r.findings.Select(f => $"{f.reason}: {f.snippet}")));
                }
                catch (Exception e)
                {
                    s_stuck.Add(r);
                    Debug.LogError($"[Import Guard] Could not move {r.path}. Script reloading is blocked until it is gone. {e.Message}");
                }
            }
            Store.SaveList();
        }

        /// <returns>null on success, otherwise what went wrong.</returns>
        public static string Restore(QuarantinedFile q)
        {
            string path = q.report.path;
            if (File.Exists(path)) return "There is already a file at " + path;
            if (!File.Exists(q.storedAt)) return "The quarantined copy is gone.";
            try
            {
                Store.Trust(new[] { q.report });
                Directory.CreateDirectory(Path.GetDirectoryName(path));
                File.Move(q.storedAt, path);
                if (File.Exists(q.storedAt + ".meta") && !File.Exists(path + ".meta")) File.Move(q.storedAt + ".meta", path + ".meta");
                q.report.file = path;
                Forget(q);
                return null;
            }
            catch (Exception e) { return e.Message; }
        }

        public static void Delete(QuarantinedFile q)
        {
            File.Delete(q.storedAt);
            File.Delete(q.storedAt + ".meta");
            Forget(q);
        }

        static void Forget(QuarantinedFile q)
        {
            Store.Quarantined.Remove(q);
            Store.SaveList();
        }
    }
}
