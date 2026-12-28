using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Text;
using System.Text.RegularExpressions;

namespace ImportGuard
{
    /// <summary>
    /// Paranoid mode: a script's imports, and every line that could be part of an attack, for a person to judge.
    /// A line in the list isn't bad by itself. This never changes a file's colour or whether it is ticked.
    /// </summary>
    internal class Audit
    {
        internal class Line
        {
            public int Number;
            public Severity Severity;
            public string Kind, Why, Text;
        }

        public readonly List<Line> Imports = new List<Line>();
        public readonly List<Line> Lines = new List<Line>();
        public int Total;
        public string Problem;
        readonly List<Sign> _renamed = new List<Sign>();

        const int MaxLines = 2000, LongLine = 300;
        const Severity Low = Severity.Low, Check = Severity.Check;

        class Sign
        {
            public readonly string Kind, Why;
            public readonly Severity Severity;
            public readonly Regex Regex;
            public Sign(string kind, Severity severity, string why, string pattern)
            {
                Kind = kind; Severity = severity; Why = why;
                Regex = new Regex(pattern, RegexOptions.CultureInvariant | RegexOptions.Compiled, Scanner.Timeout);
            }
        }

        static readonly Sign[] Signs =
        {
            new Sign("Programs", Check, "Can start other programs.",
                @"\bProcess\.\w|\bProcessStartInfo\b|\bnew (?:[\w.]+\.)?Process\b|\bDiagnostics\.Process\b|\bProcess \w+ ?[=;,)]|\bShellExecute\w*|\bWinExec\b|\bCreateProcess\w*|(?i:\.exe\b|\.(?:bat|cmd|ps1|vbs|msi|lnk|scr|sh)""|""(?:cmd|bash|sh|explorer|wscript|cscript|mshta)""|\bcmd /|\bpowershell|\bpwsh\b|\b(?:rundll32|regsvr32|certutil|bitsadmin|schtasks|vssadmin|wmic)\b)"),
            new Sign("Loads code", Check, "Can load or build code while running.",
                @"\bAssembly\.(?:\w*Load\w*)|\bAppDomain\b|\bAssemblyLoadContext\b|\bReflection\.Emit\b|\bDynamicMethod\b|\bILGenerator\b|\b(?:Assembly|Module|Type|Method)Builder\b|\bCSharpCodeProvider\b|\bCodeDom\b|\bMicrosoft\.CodeAnalysis\b|\bCSharpScript\b|\bExpression\.Lambda\b|\bAssetBundle\.Load\w*|(?i:\.dll\b)"),
            new Sign("Reflection", Check, "Can reach any code by name, which also hides what is used.",
                @"\bGetType ?\( ?[^)\s]|\bGetMethods? ?\(|\bGetFields? ?\(|\bGetPropert(?:y|ies) ?\(|\bGetConstructors? ?\(|\bGetMembers? ?\(|\bGetTypes ?\(|\bInvokeMember\b|\bBindingFlags\b|\b(?:Method|Constructor|Field|Property)Info\b|\bActivator\.\w+|\bCreateDelegate\b|\bDynamicInvoke\b|\bGetAssemblies\b|\bGetExecutingAssembly\b|\bdynamic \w+|\bTraverse\b|\bAccessTools\b"),
            new Sign("Patches code", Check, "Changes how other code works while it runs.", @"\bHarmony\w*|\bMonoMod\b|\bPrepareMethod\b|\bGetFunctionPointer\b"),
            new Sign("Native", Check, "Leaves C#'s safety and calls Windows or raw memory.",
                @"\bDllImport\b|\bextern (?!alias)\w+|\bMarshal\.\w+|\bunsafe\b|\bstackalloc\b|\bfixed ?\(|\bIntPtr\b|\bGCHandle\b|\bdelegate ?\*|\bLoadLibrary\w*|\bGetProcAddress\b|\bVirtual(?:Alloc|Protect)\w*|\bCreateRemoteThread\b|\bWriteProcessMemory\b|\bUnmanagedFunctionPointer\b|\bComImport\b|\bGetTypeFromProgID\b|\bGetTypeFromCLSID\b"),
            new Sign("Internet", Check, "Can send or receive data.",
                @"\bUnityWebRequest\w*|\bWWW(?:Form)?\b|\bWebClient\b|\bHttp\w*(?:Client|Request|Listener|Message|Content)\b|\bWebRequest\b|\b(?:Tcp|Udp)(?:Client|Listener)\b|\bnew (?:[\w.]+\.)?Socket\b|\bSocket \w+ ?[=;,)]|[(<]Socket[)>]|\bSockets\.\w+|\bSocket(?:Type|AsyncEventArgs|Flags)\b|\bAddressFamily\b|\bClientWebSocket\b|\bWebSocket\w*|\bDns\.|\bSmtpClient\b|\bFtpWebRequest\b|\bNetworkStream\b|\bDownload(?:File|Data|String)\w*|\bUpload(?:File|Data|String|Values)\w*|\bOpenURL\b|\bIPAddress\b|\bnew (?:[\w.]+\.)?Ping\b"),
            new Sign("Address", Low, "A web address, or something that looks like an IP address.",
                @"(?i:\b(?:https?|wss?|ftp|file)://[^\s""']*)|""\d{1,3}(?:\.\d{1,3}){3}[:""]"),
            new Sign("Writes files", Check, "Can change or delete files.",
                @"\bFile\.(?:Write|Append|Create|Delete|Move|Copy|Replace|Set|Open(?!Read|Text)|Encrypt)\w*|\bDirectory\.(?:Create|Delete|Move|Set)\w*|\bnew (?:[\w.]+\.)?(?:FileStream|StreamWriter|BinaryWriter)\b|\bFileUtil\.\w+|\bZipFile\b|\bZipArchive\w*|\bExtractToDirectory\b|\bFileSystemWatcher\b|\.(?:CopyTo|MoveTo) ?\(|\bAssetDatabase\.(?:Delete|Move|Create|Copy|Rename|Import)\w*|\bPrefabUtility\.Save\w*"),
            new Sign("Reads files", Low, "Reads files or looks for them.",
                @"\bFile\.(?:Read|OpenRead|OpenText|Exists|Get)\w*|\bDirectory\.(?:Get|Enumerate|Exists)\w*|\bnew (?:[\w.]+\.)?(?:StreamReader|BinaryReader|FileInfo|DirectoryInfo)\b|\bDriveInfo\b|\bPath\.GetTemp\w*|\bApplication\.(?:dataPath|persistentDataPath|temporaryCachePath|streamingAssetsPath)\b"),
            new Sign("Your PC", Check, "Looks at you or your computer: folders, names, screen, keyboard, clipboard, camera.",
                @"\bSpecialFolder\b|\bEnvironment\.(?!NewLine\b)\w+|\bRegistry(?:Key|Hive)?\b|\bsystemCopyBuffer\b|\bClipboard\.\w+|\bdeviceUniqueIdentifier\b|\bSystemInfo\.device\w+|\bMachineName\b|\bWindowsIdentity\b|\bManagementObject\w*|\bScreenCapture\b|\bCopyFromScreen\b|\bReadScreenPixel\b|\bWebCamTexture\b|\bMicrophone\.|\bSetWindowsHookEx\w*|\bGetAsyncKeyState\b|\bGetForegroundWindow\b|(?i:%(?:\w*appdata|userprofile|temp|programdata)%|\bappdata\b)"),
            new Sign("Logins", Check, "Mentions logins, tokens or saved accounts.",
                @"\bApiCredentials\b|\bAPIUser\b|\bProtectedData\b|\bCredentialCache\b|\bNetworkCredential\b|(?i:auth_?cookie|\bcookies?\b|password|passwd|(?:access|auth|bearer|api|refresh)_?(?:token|key)\b|webhook|\bdiscord(?:app)?\b|leveldb|login data|wallet)"),
            new Sign("Hidden data", Check, "Unpacks, decrypts or builds text and data, which can hide what it really is.",
                @"\bFromBase64\w*|\bFromHexString\b|\bGZipStream\b|\bDeflateStream\b|\bCryptoStream\b|\bCreateDecryptor\b|\b(?:Aes|Rijndael|TripleDES|RC2|RSA|DES)\w*\.?(?:Create|CryptoServiceProvider|Managed)\b|\bEncoding\.\w+\.GetString\b|\bGetString ?\( ?new byte\b|\bnew string ?\( ?new\b|\bArray\.Reverse\b|\.Reverse ?\( ?\)|\bstring\.Concat ?\( ?new\b|\(char\) ?\(?[\w(]|\^= ?|[A-Za-z0-9+/]{100,}|(?:0x[0-9a-fA-F]{1,2} ?, ?){12,}|(?:\b\d{1,3} ?, ?){24,}"),
            new Sign("Unsafe data", Check, "Reading data this way can run code hidden in it.",
                @"\bBinaryFormatter\b|\bSoapFormatter\b|\bNetDataContractSerializer\b|\bLosFormatter\b|\bObjectStateFormatter\b|\bTypeNameHandling\b|\bJavaScriptSerializer\b"),
            new Sign("Runs by itself", Check, "Unity runs this without you clicking anything.",
                @"\bInitializeOnLoad\w*|\bInitializeOnEnterPlayMode\w*|\bDidReloadScripts\b|\bRuntimeInitializeOnLoadMethod\w*|\bModuleInitializer\w*|\bAssetPostprocessor\b|\bAssetModificationProcessor\b|\bScriptedImporter\b|\bOnPostprocess\w+|\bOnPreprocess\w+|\bOnWillSaveAssets\b|\bExecuteAlways\b|\bExecuteInEditMode\b|\bOnValidate ?\(|\bISerializationCallbackReceiver\b|\bOnAfterDeserialize\b|\bEditorApplication\.\w+ ?\+?= ?|\bdelayCall\b|\bAssemblyReloadEvents\b|\bCompilationPipeline\b|\bSceneView\.\w+ ?\+=|\bEditorSceneManager\.\w+ ?\+=|\bSelection\.selectionChanged\b|\bI(?:Pre|Post)process\w+|\bIProcessScene\w*|\bIVRCSDK\w+|\bPostProcessBuild\w*|\bPostProcessScene\w*|\bOnOpenAsset\b|\bInitializeOnLoadMethod\b"),
            new Sign("Static start", Low, "Runs the first time anything uses this class, or when it is cleaned up.",
                @"(?<![\w.] ?)static (?!class\b|void\b|readonly\b|unsafe\b)\w+ ?\( ?\) ?(?:\{|=>)|~\w+ ?\( ?\) ?(?:\{|=>)"),
            new Sign("Menu", Low, "Runs when you click a menu item.", @"\bMenuItem ?\(|\bContextMenu ?\(|\bShortcut ?\("),
            new Sign("Controls Unity", Check, "Installs packages, changes settings, or presses Unity's buttons for you.",
                @"\bImportPackage\b|\bPackageManager\b|\bClient\.(?:Add|Remove|Embed)\w*|\bExecuteMenuItem\b|\bEditorApplication\.(?:Exit|OpenProject|EnterPlaymode|isPlaying ?=)|\bPlayerSettings\.\w+|\bSetScriptingDefineSymbols\w*|\bLockReloadAssemblies\b|\bStartAssetEditing\b|\bRequestScript\w+|\bBuildPipeline\.\w+|\bDisplayDialog\w*|\bSendMessage\w* ?\(|\bmanifest\.json\b|(?i:\.unitypackage\b)"),
            new Sign("Remembers", Low, "Saves values that stay after Unity closes.", @"\bEditorPrefs\.\w+|\bPlayerPrefs\.\w+|\bEditorUserSettings\.\w+|\bSessionState\.\w+"),
            new Sign("Background", Low, "Keeps working next to everything else.", @"\bnew (?:[\w.]+\.)?Thread\b|\bThreadPool\b|\bTask\.(?:Run|Factory|Delay)\b|\basync void\b|\bTimer ?\(|\bParallel\.\w+"),
            new Sign("Hides", Low, "Keeps errors, warnings or objects out of sight, or only exists in some builds.",
                @"\bcatch ?(?:\([^)]*\) ?)?\{ ?\}|#pragma warning disable\b|\bHideFlags\.\w+|\blogEnabled ?=|\bHideInInspector\b|\bEditorBrowsable\b|\bDebuggerHidden\b|\bDebuggerStepThrough\b|\bObfuscat\w+|#if (?:!|false\b|true\b)"),
            new Sign("Look-alike letters", Check, "Mixes Latin letters with Greek or Cyrillic ones that look the same.",
                @"\b(?=\w*[A-Za-z])(?=\w*[ΑΒΕΖΗΙΚΜΝΟΡΤΥΧανορυ\u0400-\u04FF])\w+"),
        };

        // On the text as it is written, comments included, because these tricks are about what you see.
        static readonly Sign[] RawSigns =
        {
            new Sign("Invisible text", Check, "Has characters you can't see, or that show text in another order than it runs.", @"[\u200B-\u200F\u202A-\u202E\u2060-\u2069\u00AD]|(?<!^)\uFEFF"),
            new Sign("Far to the right", Check, "Code pushed so far to the side that most editors don't show it.", @"(?m)[^\s/][ \t]{60,}[^\s/]|^[ \t]{120,}[^\s/]"),
        };

        static readonly Regex Using = new Regex(@"(?<![\w.@""])(?:global )?using (?<static>static )?(?:(?<alias>\w+) ?= ?)?(?<name>(?:\w+::)?[^\W\d][\w.<>,\[\]? ]*?) ?;|\bextern alias (?<name>\w+) ?;", RegexOptions.CultureInvariant, Scanner.Timeout);
        static readonly Regex FullName = new Regex(@"(?<![\w.])(?:global::)?(?<name>(?:System|Microsoft|Mono)(?:\.[A-Z]\w*)+)", RegexOptions.CultureInvariant, Scanner.Timeout);

        // The longest one that fits counts.
        static readonly Dictionary<string, string> Powerful = new Dictionary<string, string>
        {
            { "System.Diagnostics", "can start programs" }, { "System.Net", "internet" }, { "System.Web", "internet" }, { "UnityEngine.Networking", "internet" }, { "System.IO", "files" }, { "System.IO.Compression", "unpacks data" },
            { "System.IO.Pipes", "talks to other programs" }, { "System.Reflection", "can reach any code" }, { "System.Reflection.Emit", "builds code" }, { "System.Linq.Expressions", "builds code" }, { "System.Runtime.InteropServices", "native code" },
            { "System.Runtime.CompilerServices", "low-level tricks" }, { "System.Runtime.Loader", "loads code" }, { "System.Runtime.Serialization", "can run code hidden in data" }, { "System.Security", "encryption, permissions" }, { "System.CodeDom", "builds code" },
            { "System.Management", "reads or controls Windows" }, { "System.ServiceProcess", "Windows services" }, { "System.Windows.Forms", "clipboard, keyboard" }, { "System.Drawing", "can take screenshots" }, { "System.Threading", "background work" },
            { "Microsoft.Win32", "Windows registry" }, { "Microsoft.CSharp", "builds code" }, { "Microsoft.CodeAnalysis", "builds code" }, { "Mono.Cecil", "changes DLLs" }, { "MonoMod", "changes running code" }, { "HarmonyLib", "changes running code" },
            { "UnityEditor.PackageManager", "installs packages" }, { "UnityEditor.Compilation", "controls compiling" }, { "UnityEditor.Callbacks", "runs by itself" }, { "UnityEditor.AssetImporters", "runs on import" }, { "VRC.Core", "VRChat account" },
        };

        public static Audit Read(string file)
        {
            var audit = new Audit();
            try
            {
                if (new FileInfo(file).Length > Scanner.MaxSourceBytes) audit.Problem = "This script is too big to list.";
                else audit.Fill(Scanner.ReadSource(file));
            }
            catch (RegexMatchTimeoutException) { audit.Problem = "This script took too long to read, so the list is not complete."; }
            catch (Exception e) { audit.Problem = "This script could not be read: " + e.Message; }
            return audit;
        }

        void Fill(string text)
        {
            var written = text.Split('\n');
            Total = written.Length;
            var rawLines = new int[text.Length];
            for (int i = 0, line = 0; i < text.Length; i++) { rawLines[i] = line; if (text[i] == '\n') line++; }

            var lines = (int[])rawLines.Clone();
            string code = Scanner.Untangle(text, out bool unsure, ref lines);

            var found = new Dictionary<long, Line>();
            var spans = FindImports(code, lines, written);
            try
            {
                Search(code, lines, written, spans, found, false);
                // Comments can be faked with #if, so then the text as written counts too.
                if (unsure) Search(text, rawLines, written, new List<Match>(), found, false);
                Search(text, rawLines, written, new List<Match>(), found, true);
            }
            finally
            {
                foreach (var l in found.Values) if (l.Kind.Length == 0) l.Kind = "Scanner rule";
                Lines.AddRange(found.OrderBy(p => p.Key).Select(p => p.Value).Take(MaxLines));
                if (found.Count > MaxLines) Problem = $"Only the first {MaxLines} of {found.Count} lines are listed.";
            }
        }

        List<Match> FindImports(string code, int[] lines, string[] written)
        {
            var spans = Using.Matches(code).Cast<Match>().ToList();
            var seen = new HashSet<string>();
            foreach (var m in spans)
            {
                if (!seen.Add(m.Value)) continue;
                string name = m.Groups["name"].Value;
                bool renamed = m.Groups["alias"].Success;
                string why = WhyPowerful(name);
                bool staticType = m.Groups["static"].Success && why != null;
                if (renamed && why != null) _renamed.Add(new Sign("Renamed import", Check, $"{m.Groups["alias"].Value} is really {Visible(name)}.", $@"(?<![\w.]){Regex.Escape(m.Groups["alias"].Value)}\b(?! ?=[^=>])"));
                Imports.Add(new Line
                {
                    Number = lines[m.Index] + 1, Severity = why != null ? Check : Severity.None, Kind = renamed ? "Renamed" : m.Groups["static"].Success ? "Static" : "Import",
                    Why = string.Join(", ", new[] { why, renamed ? "used under another name" : null, staticType ? "used without its name" : null }.Where(s => s != null)),
                    Text = Visible(Regex.Replace(m.Value, @"^(?:global )?using |;$| ;$", ""))
                });
            }
            foreach (Match m in FullName.Matches(code))
            {
                if (Inside(spans, m) || Imports.Count >= 100 || !seen.Add(m.Groups["name"].Value)) continue;
                string why = WhyPowerful(m.Groups["name"].Value);
                Imports.Add(new Line { Number = lines[m.Index] + 1, Severity = why != null ? Check : Severity.None, Kind = "No import", Why = (why != null ? why + ", " : "") + "written out in full", Text = Visible(m.Groups["name"].Value) });
            }
            return spans;
        }

        static string WhyPowerful(string name)
        {
            name = name.Substring(name.IndexOf("::", StringComparison.Ordinal) is int i && i >= 0 ? i + 2 : 0);
            for (; name.Length > 0; name = name.Contains(".") ? name.Substring(0, name.LastIndexOf('.')) : "")
                if (Powerful.TryGetValue(name, out string why)) return why;
            return null;
        }

        // The spans are in order and don't overlap.
        static bool Inside(List<Match> spans, Match m)
        {
            int low = 0, high = spans.Count - 1;
            while (low <= high)
            {
                int middle = (low + high) / 2;
                if (spans[middle].Index + spans[middle].Length <= m.Index) low = middle + 1;
                else if (spans[middle].Index > m.Index) high = middle - 1;
                else return true;
            }
            return false;
        }

        void Search(string text, int[] lines, string[] written, List<Match> imports, Dictionary<long, Line> found, bool raw)
        {
            var signs = raw ? RawSigns : Signs.Concat(_renamed).ToArray();
            var hits = All(signs.Select(s => s.Regex), text);
            for (int i = 0; i < signs.Length; i++)
                foreach (var m in hits[i])
                    if (m.Length > 0 && !Inside(imports, m)) Add(found, lines, written, m, signs[i].Severity, signs[i].Kind, signs[i].Why);
            if (raw) return;
            // The scanner's own rules, so a line that gave the file its colour is always here, in that colour.
            var rules = Scanner.Rules.Where(r => r.InSource != Severity.None).ToArray();
            hits = All(rules.Select(r => r.Regex), text);
            for (int i = 0; i < rules.Length; i++)
                foreach (var m in hits[i]) Add(found, lines, written, m, rules[i].InSource, null, rules[i].Reason + ".");
        }

        /// <summary>Unity's regular expressions are slow on big scripts, so this uses every CPU core.</summary>
        static List<Match>[] All(IEnumerable<Regex> searches, string text)
        {
            try { return searches.AsParallel().AsOrdered().Select(r => r.Matches(text).Cast<Match>().ToList()).ToArray(); }
            catch (AggregateException e) { throw e.InnerException; }
        }

        static void Add(Dictionary<long, Line> found, int[] lines, string[] written, Match m, Severity severity, string kind, string why)
        {
            int number = lines[m.Index];
            string whole = written[number];
            // Everything can be on one endless line, which then gets an entry for each part.
            long key = (long)number << 32 | (uint)(whole.Length > LongLine ? m.Index / 150 + 1 : 0);
            if (!found.TryGetValue(key, out var line))
            {
                if (found.Count >= MaxLines * 5) return;
                found[key] = line = new Line { Number = number + 1, Text = Excerpt(written, number, m.Value), Kind = "", Why = "" };
            }
            if (severity > line.Severity) line.Severity = severity;
            if (kind != null && !line.Kind.Split(new[] { ", " }, StringSplitOptions.None).Contains(kind)) line.Kind += (line.Kind.Length > 0 ? ", " : "") + kind;
            if (!line.Why.Contains(why)) line.Why += (line.Why.Length > 0 ? " " : "") + why;
        }

        /// <summary>The line as written, plus what it really says when it was put together from pieces.</summary>
        static string Excerpt(string[] written, int number, string match)
        {
            string line = Regex.Replace(written[number], @"\s+", " ").Trim();
            match = match.Trim();
            // It simply goes on in the next lines: show those too.
            if (match.Length <= 200 && Tight(line).IndexOf(Tight(match), StringComparison.Ordinal) < 0)
            {
                string more = EndComment.Replace(line, "");
                for (int n = number + 1; n < written.Length && n <= number + 5; n++)
                {
                    more += " " + EndComment.Replace(written[n], "").Trim();
                    if (Tight(more).IndexOf(Tight(match), StringComparison.Ordinal) < 0) continue;
                    line = Regex.Replace(more, @"\s+", " ").Trim();
                    break;
                }
            }
            int at = line.IndexOf(match, StringComparison.Ordinal);
            string hidden = at < 0 && match.Length > 0 && match.Length <= 80 && Tight(line).IndexOf(Tight(match), StringComparison.Ordinal) < 0 ? "   [reads as: " + match + "]" : "";
            if (line.Length > LongLine)
            {
                int start = Math.Max(0, Math.Min(at, line.Length - 1) - 60);
                line = (start > 0 ? "..." : "") + line.Substring(start, Math.Min(220, line.Length - start)) + (start + 220 < line.Length ? "..." : "");
            }
            return Visible(line + hidden);
        }

        static readonly Regex EndComment = new Regex(@"(?:\s*(?:/\*.*?\*/|(?<!:)//.*))+\s*$", RegexOptions.CultureInvariant, Scanner.Timeout);
        static string Tight(string s) => Regex.Replace(s, @"\s+", "");

        /// <summary>Shows invisible characters as \u202E, so this list can't be tricked by them.</summary>
        static string Visible(string s) => Regex.Replace(s, @"[\p{Cc}\p{Cf}\p{Zl}\p{Zp}\p{Co}]", m => "\\u" + ((int)m.Value[0]).ToString("X4"));

        /// <summary>For the clipboard.</summary>
        public string AsText(string path)
        {
            var text = new StringBuilder(path).Append('\n');
            if (Problem != null) text.Append(Problem).Append('\n');
            text.Append($"\nImports ({Imports.Count})\n");
            foreach (var l in Imports) text.Append($"{l.Number,6}  {l.Text}{(l.Why.Length > 0 ? "  (" + l.Why + ")" : "")}\n");
            text.Append($"\nLines to check ({Lines.Count} of {Total})\n");
            foreach (var l in Lines) text.Append($"{l.Number,6}  [{l.Kind}]  {l.Text}\n");
            return text.ToString();
        }
    }
}
