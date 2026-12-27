using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Runtime.CompilerServices;
using System.Security.Cryptography;
using System.Text;
using System.Text.RegularExpressions;
using System.Threading.Tasks;

[assembly: InternalsVisibleTo("ImportGuard.Tests")]

namespace ImportGuard
{
    /// <summary>
    /// Low (green): common and harmless on its own. Check (yellow): powerful, but normal tools do it too.
    /// Danger (red): malware does this and normal packages almost never do. Only Danger stops an import.
    /// </summary>
    internal enum Severity { None, Low, Check, Danger }

    [Serializable]
    internal class Finding
    {
        public Severity severity;
        public string reason;
        public string snippet;
        public string hint;
        public List<string> details = new List<string>();
    }

    [Serializable]
    internal class FileReport
    {
        public string path;
        public string sha256;
        public string file; // Where the content is right now, which differs from path before import and in quarantine.
        public List<Finding> findings = new List<Finding>();

        public Severity Level => findings.Count == 0 ? Severity.None : findings.Max(f => f.severity);
        public bool Dangerous => Level == Severity.Danger;

        public void Add(Severity severity, string reason, string snippet = null, string hint = null, IEnumerable<string> details = null)
        {
            if (severity == Severity.None || findings.Exists(f => f.reason == reason)) return;
            findings.Add(new Finding { severity = severity, reason = reason, snippet = snippet, hint = hint, details = details?.Distinct().Take(12).ToList() ?? new List<string>() });
        }
    }

    /// <summary>
    /// Reads one file and reports dangerous patterns. Never runs or loads what it reads.
    /// Anything that cannot be checked counts as dangerous, not as safe.
    /// </summary>
    internal static class Scanner
    {
        internal const long MaxSourceBytes = 8 * 1024 * 1024;
        const int DllChunk = 8 * 1024 * 1024, DllOverlap = 4096;
        internal static readonly TimeSpan Timeout = TimeSpan.FromSeconds(5);

        [Flags] internal enum Trait { None = 0, Runs = 1, Network = 2, AutoRun = 4, UserFolders = 8 }

        internal class Rule
        {
            public readonly Severity InSource, InDll;
            public readonly Trait Trait;
            public readonly string Reason, Hint;
            public readonly Regex Regex;

            public Rule(Severity inSource, Severity inDll, Trait trait, string reason, string pattern, string hint = null)
            {
                InSource = inSource; InDll = inDll; Trait = trait; Reason = reason; Hint = hint;
                Regex = new Regex(pattern, RegexOptions.CultureInvariant | RegexOptions.IgnoreCase, Timeout);
            }
        }

        const Severity None = Severity.None, Low = Severity.Low, Check = Severity.Check, Danger = Severity.Danger;
        const string ShellNames = "(?:powershell|pwsh|mshta|rundll32|regsvr32|certutil|bitsadmin|wscript|cscript|schtasks|vssadmin|wmic)";
        const string HiddenData = @"(?:FromBase64String|DownloadData|GetByteArrayAsync|ReadAllBytes|GZipStream|CryptoStream)";

        const string UsesShell = "Uses Windows command-line tools", MentionsShell = "Mentions a Windows command-line tool";
        const string StartsPrograms = "Starts other programs", StartsAlone = "Starts programs by itself, without you clicking anything", UsesInternet = "Uses the internet";

        internal static readonly Rule[] Rules =
        {
            // Things an avatar, prop or world package has no reason to contain.
            // The name has to be used as a command: "powershell", powershell.exe, powershell -x, cmd /c.
            new Rule(Danger, Danger, Trait.Runs, UsesShell,
                @"[""\\/]" + ShellNames + @"""|\b" + ShellNames + @"\.exe\b|\b" + ShellNames + @"\s+[""']?[-/][a-z]|\bcmd\.exe\b|""cmd""|\bcmd\s+/[ck]\b|WScript\.Shell"),
            new Rule(Check, Check, Trait.None, MentionsShell,
                @"\b" + ShellNames + @"\b", "The name is in its text, but not written as a command. Often a log message or help text."),
            new Rule(Danger, Danger, Trait.None, "Has a webhook or bot address that can send your data out",
                @"discord(?:app)?\.com/api/(?:v\d+/)?webhooks|api\.telegram\.org/bot"),
            new Rule(Danger, Danger, Trait.None, "Looks for browser, Discord or crypto wallet logins",
                @"Local Storage[\\/]+leveldb|\bLogin Data\b|wallet\.dat|\bExodus[\\/]|MetaMask|Chrome[\\/]+User Data|BraveSoftware|Opera Software|cookies\.sqlite|logins\.json|discord(?:canary|ptb)\b"),
            new Rule(Danger, Danger, Trait.None, "Sets itself to start with Windows",
                @"SpecialFolder\.(?:Common)?Startup|Start Menu[\\/]+Programs[\\/]+Startup|CurrentVersion[\\/]+Run(?:Once)?\b"),
            new Rule(Danger, Danger, Trait.None, "Tries to change antivirus settings",
                @"(?:Add|Set)-MpPreference|DisableRealtimeMonitoring|\bExclusionPath\b"),
            new Rule(Danger, Check, Trait.None, "Injects code into memory or other programs",
                @"\b(?:VirtualAlloc(?:Ex)?|VirtualProtect(?:Ex)?|CreateRemoteThread|WriteProcessMemory|NtUnmapViewOfSection|QueueUserAPC)\b", "In DLLs this is normal for patching libraries such as Harmony."),
            new Rule(Danger, Danger, Trait.Network, "Talks to a bare IP address or a throwaway file host",
                @"https?://(?!127\.|0\.0\.0\.0|192\.168\.|10\.)\d{1,3}(?:\.\d{1,3}){3}\b|pastebin\.com/raw|cdn\.discordapp\.com/attachments|transfer\.sh/|anonfiles\.com|gofile\.io|\bngrok\.|trycloudflare\.com|rentry\.co/"),
            new Rule(Danger, None, Trait.None, "Loads hidden or downloaded data as code",
                HiddenData + @"[\s\S]{0,600}?\bAssembly\.(?:Unsafe)?Load|\bAssembly\.(?:Unsafe)?Load\w*\s*\([^;]{0,200}?" + HiddenData),
            new Rule(Danger, None, Trait.Runs, "Downloads or unpacks a file, then runs a program",
                @"(?:DownloadFile|DownloadData|GetByteArrayAsync|FromBase64String)[\s\S]{0,600}?\b(?:Process\.Start|ProcessStartInfo|new (?:System\.Diagnostics\.)?Process)\b"),
            new Rule(Danger, None, Trait.Runs, "Hides the fact that it runs programs or loads code",
                @"""System\.Diagnostics\.Process\b|GetType\s*\(\s*""System\.Reflection\.Assembly"""),

            // Normal tools do these too.
            new Rule(Check, Check, Trait.Runs, StartsPrograms,
                @"\bProcess\.Start\b|\bProcessStartInfo\b|\bnew (?:System\.Diagnostics\.)?Process\b|\bProcess \w+ ?= ?new\b|= ?(?:global::)?System\.Diagnostics\.Process ?;|using static (?:global::)?System\.Diagnostics\.Process\b|\bShellExecute(?:Ex)?[AW]?\b|\bWinExec\b",
                "Normal for converters, uploaders and tools that open Blender or a folder. Check that you recognise the program."),
            new Rule(Check, None, Trait.None, "Loads code from a file or from memory",
                @"\bAssembly\.(?:Load|LoadFrom|LoadFile|UnsafeLoadFrom)\s*\(", "Normal for plugins that look for other installed tools."),
            new Rule(Low, Low, Trait.Network, UsesInternet,
                @"\b(?:WebClient|HttpClient|HttpWebRequest|TcpClient|UdpClient|ClientWebSocket|UnityWebRequest)\b",
                "Normal for update checks and downloads."),
            new Rule(Check, Check, Trait.None, "Uses the Windows registry",
                @"\bRegistry(?:Key)?\.|\bMicrosoft\.Win32\.Registry", "Normal for finding where a program is installed."),
            new Rule(Low, None, Trait.UserFolders, "Looks in your Windows user folders",
                @"SpecialFolder\.(?:Local)?ApplicationData|SpecialFolder\.UserProfile|%(?:Local)?AppData%|%UserProfile%", "Normal for saving settings."),
            new Rule(Check, Check, Trait.None, "Touches your VRChat login",
                @"\bApiCredentials\b|\bauthcookie\b", "Only normal for avatar and world uploaders."),
            new Rule(Check, None, Trait.None, "Has a very long block of encoded text",
                @"[A-Za-z0-9+/]{400,}", "Usually an icon stored inside the script, but it can hide code."),
            new Rule(Low, None, Trait.None, "Calls Windows or a native plugin directly",
                @"\bDllImport\b"),
            new Rule(None, Check, Trait.None, "Is scrambled so nobody can read it",
                @"ConfusedByAttribute|SmartAssembly\.|DotfuscatorAttribute|ObfuscatedByGoliath|BabelObfuscator", "Some paid tools do this against piracy, but it also hides malware."),
            new Rule(None, None, Trait.AutoRun, "",
                @"\bInitializeOnLoad\w*|\bDidReloadScripts\b|\bInitializeOnEnterPlayMode\b|\bAssetPostprocessor\b|\bAssetModificationProcessor\b|\bExecuteAlways\b|\bExecuteInEditMode\b"),
        };

        static readonly HashSet<string> Programs = new HashSet<string>(StringComparer.OrdinalIgnoreCase)
            { ".exe", ".scr", ".com", ".pif", ".msi", ".bat", ".cmd", ".ps1", ".psm1", ".vbs", ".vbe", ".hta", ".lnk", ".jar", ".reg", ".wsf", ".jse", ".cpl" };
        static readonly HashSet<string> Scripts = new HashSet<string>(StringComparer.OrdinalIgnoreCase)
            { ".py", ".sh", ".js" };
        static readonly HashSet<string> NativePlugins = new HashSet<string>(StringComparer.OrdinalIgnoreCase)
            { ".so", ".dylib", ".bundle" };

        internal struct Job { public string AssetPath, File, Meta; }

        /// <summary>Scans on all CPU cores. Results line up with the jobs; null means clean.</summary>
        public static FileReport[] ScanAll(IReadOnlyList<Job> jobs, Action<float> progress)
        {
            const int batch = 256;
            var reports = new FileReport[jobs.Count];
            for (int start = 0; start < jobs.Count; start += batch)
            {
                progress?.Invoke((float)start / jobs.Count);
                Parallel.For(start, Math.Min(start + batch, jobs.Count), i => reports[i] = Scan(jobs[i].AssetPath, jobs[i].File, jobs[i].Meta));
            }
            return reports;
        }

        /// <param name="assetPath">Where the file is, or would be, in the project.</param>
        /// <param name="file">Where its content is on disk right now.</param>
        /// <returns>null when there is nothing to report.</returns>
        public static FileReport Scan(string assetPath, string file, string metaFile)
        {
            var report = new FileReport { path = assetPath, file = file };
            try
            {
                CheckPath(assetPath, report);
                if (File.Exists(file))
                {
                    CheckFile(assetPath, file, metaFile, report);
                    if (report.findings.Count > 0) report.sha256 = Hash(file);
                }
            }
            catch (Exception e)
            {
                report.Add(Danger, "Could not be fully checked", e.GetType().Name);
            }
            return report.findings.Count > 0 ? report : null;
        }

        static void CheckPath(string path, FileReport report)
        {
            string p = path.Replace('\\', '/');
            bool Under(string folder) => p.StartsWith(folder + "/", StringComparison.OrdinalIgnoreCase) || p.Equals(folder, StringComparison.OrdinalIgnoreCase);

            if (("/" + p + "/").Contains("/../") || !(Under("Assets") || Under("Packages") || Under("ProjectSettings")))
                report.Add(Danger, "Writes outside the normal project folders");
            else if (p.Equals("Packages/manifest.json", StringComparison.OrdinalIgnoreCase) || p.Equals("Packages/packages-lock.json", StringComparison.OrdinalIgnoreCase))
                report.Add(Danger, "Replaces your package list, which can download more code");
            else if (Under("ProjectSettings"))
                report.Add(Low, "Changes project settings");
        }

        static void CheckFile(string path, string file, string metaFile, FileReport report)
        {
            // Windows drops trailing dots and spaces, so "a.exe." really is "a.exe".
            string clean = path.TrimEnd('.', ' ');
            string ext = Path.GetExtension(clean).ToLowerInvariant();

            if (Programs.Contains(ext)) report.Add(Danger, "Is a program or shortcut Windows can run", ext);
            else if (Scripts.Contains(ext)) report.Add(Low, "Is a script file", ext);
            else if (NativePlugins.Contains(ext)) report.Add(Check, "Is a native plugin", ext, "Can't be read here. Normal for hardware and video tools.");
            else if (ext == ".rsp") CheckCompilerOptions(File.ReadAllText(file), report);
            else if (ext == ".cs") CheckSource(file, report);
            else if (ext == ".dll")
            {
                report.Add(Low, "Is compiled code (DLL)");
                if (File.Exists(metaFile) && File.ReadAllText(metaFile).Contains("RoslynAnalyzer"))
                    report.Add(Danger, "Runs inside the script compiler, before Unity can stop it");
                CheckDll(file, report);
            }
            else if (IsWindowsProgram(file)) report.Add(Danger, "Is a hidden program pretending to be another file type", ext);
        }

        static void CheckCompilerOptions(string text, FileReport report)
        {
            bool loadsCode = Regex.IsMatch(text, @"[-/](?:a|analyzer)\s*:", RegexOptions.IgnoreCase);
            report.Add(loadsCode ? Danger : Low, loadsCode ? "Makes the script compiler run extra code" : "Changes script compiler options");
        }

        internal static string ReadSource(string file)
        {
            // StreamReader follows the byte order mark, like the compiler does (UTF-16 scripts are valid C#).
            string text;
            using (var reader = new StreamReader(file, Encoding.UTF8, true)) text = reader.ReadToEnd();
            // C# also ends a line, and so a // comment, at these.
            return Regex.Replace(text, @"\r\n?|[\u0085\u2028\u2029]", "\n");
        }

        static void CheckSource(string file, FileReport report)
        {
            if (new FileInfo(file).Length > MaxSourceBytes)
            {
                report.Add(Danger, "Is a script far too big to be normal");
                return;
            }
            string text = ReadSource(file);
            string code = Untangle(text, out bool unsure);
            if (unsure) code += "\n" + text;
            var traits = Match(code, false, report);

            if (traits.HasFlag(Trait.AutoRun | Trait.Runs))
                report.Add(Danger, StartsAlone);
            if (traits.HasFlag(Trait.AutoRun | Trait.Network | Trait.UserFolders))
                report.Add(Danger, "Reads your user folders and uses the internet by itself");
            Explain(report, code, Starts.Matches(code).Cast<Match>().Select(m => m.Value.Trim()));
        }

        static void CheckDll(string file, FileReport report)
        {
            var dll = DllReader.Read(file);
            if (dll != null)
            {
                // The put-together commands as well, so "power" + shell stored in a variable is still seen.
                Match(dll.Text + string.Join("\n", dll.Commands.Select(c => "\"" + c.Substring(c.IndexOf(": ") + 2) + "\"")), true, report);
                if (dll.AutoRunStarts) report.Add(Danger, StartsAlone, null, null, dll.Commands);
                if (dll.AutoRunLoads) report.Add(Danger, "Loads hidden code by itself, without you clicking anything");
                if (dll.LoadsBytes) report.Add(Check, "Loads code from memory", null, "Normal for a few developer tools.");
                if (dll.CarriesProgram) report.Add(Check, "Has another program packed inside", null, "Some tools pack their own libraries this way.");
                Explain(report, dll.Text, dll.Commands);
            }

            // The raw bytes too: text can sit outside the .NET parts, and native DLLs only have this.
            var traits = Trait.None;
            using (var stream = File.OpenRead(file))
            {
                var buffer = new byte[(int)Math.Min(stream.Length, DllChunk)];
                for (long start = 0; start < stream.Length; start += DllChunk - DllOverlap)
                {
                    stream.Position = start;
                    int length = ReadFull(stream, buffer);
                    traits |= Match(ReadableText(buffer, length), true, report, dll != null);
                    if (start + length >= stream.Length) break;
                }
            }
            if (dll != null) return;

            // Without the instructions there is no telling text from commands, so assume the worse one.
            foreach (var f in report.findings) if (f.reason == MentionsShell) { f.severity = Danger; f.hint = null; }
            report.Add(Check, "Is not a .NET DLL, so only its text could be checked", null, "Normal for native plugins.");
        }

        static readonly Regex Starts = new Regex(@"\bProcess\.Start ?\([^;]{0,300}|\bnew ProcessStartInfo ?\([^;]{0,300}|\bFileName ?= ?[^;,]{1,200}|\bArguments ?= ?[^;]{1,300}", RegexOptions.CultureInvariant, Timeout);
        static readonly Regex Hosts = new Regex(@"https?://[^/\s""'<>\\]{3,}", RegexOptions.CultureInvariant | RegexOptions.IgnoreCase, Timeout);
        static readonly Regex Encoded = new Regex(@"[-/]e(?:nc|ncodedcommand)?\s+[""']?([A-Za-z0-9+/]{16,}={0,2})", RegexOptions.CultureInvariant | RegexOptions.IgnoreCase, Timeout);

        /// <summary>Adds the actual commands and addresses, so a person can judge them.</summary>
        static void Explain(FileReport report, string text, IEnumerable<string> commands)
        {
            foreach (Match m in Encoded.Matches(text))
            {
                try
                {
                    string b64 = m.Groups[1].Value;
                    string plain = Encoding.Unicode.GetString(Convert.FromBase64String(b64.Substring(0, b64.Length / 4 * 4)));
                    if (plain.Count(c => c >= ' ' && c < 127) > plain.Length * 0.8) report.Add(Danger, "Runs a disguised PowerShell command", "Decoded: " + plain);
                }
                catch (FormatException) { }
            }
            var list = commands.ToList();
            foreach (var f in report.findings)
            {
                if (f.reason == StartsPrograms || f.reason == UsesShell || f.reason == StartsAlone) f.details = list.Distinct().Take(12).ToList();
                if (f.reason == UsesInternet) f.details = Hosts.Matches(text).Cast<Match>().Select(m => m.Value).Distinct(StringComparer.OrdinalIgnoreCase).Take(12).ToList();
            }
        }

        static Trait Match(string text, bool dll, FileReport report, bool alreadyRead = false)
        {
            var traits = Trait.None;
            foreach (var rule in Rules)
            {
                var severity = dll ? rule.InDll : rule.InSource;
                if (severity == None && rule.Trait == Trait.None) continue;
                // In a DLL that was read properly, how a tool name is used is already known.
                if (alreadyRead && (rule.Reason == UsesShell || rule.Reason == MentionsShell)) continue;
                var match = rule.Regex.Match(text);
                if (!match.Success) continue;
                traits |= rule.Trait;
                report.Add(severity, rule.Reason, Snippet(text, match), rule.Hint);
            }
            if (report.findings.Exists(f => f.reason == UsesShell)) report.findings.RemoveAll(f => f.reason == MentionsShell);
            return traits;
        }

        // Tokens: compiler directives, strings, characters, then comments (group 1), so "http://x" is not read as a comment.
        static readonly Regex Tokens = new Regex(
            @"^[ \t]*\#[^\n]*|\$?@\$?""(?:[^""]|"""")*""|\$?""(?:\\.|[^""\\\n])*""|'(?:\\[^'\n]+|[^'\\\n])'|(//[^\n]*|/\*[\s\S]*?\*/)",
            RegexOptions.Multiline | RegexOptions.CultureInvariant, Timeout);
        static readonly Regex Escapes = new Regex(@"\\(?:u([0-9a-fA-F]{4})|U0000([0-9a-fA-F]{4})|x([0-9a-fA-F]{1,4}))", RegexOptions.CultureInvariant, Timeout);
        static readonly Regex JoinedStrings = new Regex(@"""\s*\+\s*[$@]{0,2}""", RegexOptions.CultureInvariant, Timeout);
        static readonly Regex Dots = new Regex(@"\s*\.\s*", RegexOptions.CultureInvariant, Timeout);
        static readonly Regex Spaces = new Regex(@"\s+", RegexOptions.CultureInvariant, Timeout);

        static readonly Regex DirectiveInside = new Regex(@"\n[ \t]*\#", RegexOptions.CultureInvariant, Timeout);

        /// <summary>Removes comments and undoes cheap hiding tricks: "power" + "shell", \u0050rocess, Process/**/.Start, @Process.</summary>
        /// <param name="unsure">A comment or string runs across an #if or #endif, which can fool this into dropping real code. Check the raw text too.</param>
        static string Untangle(string text, out bool unsure)
        {
            int[] lines = null;
            return Untangle(text, out unsure, ref lines);
        }

        /// <param name="lines">The line number of every character, or null when nobody needs them.</param>
        internal static string Untangle(string text, out bool unsure, ref int[] lines)
        {
            bool crossed = false;
            text = Swap(text, Tokens, ref lines, m =>
            {
                crossed |= DirectiveInside.IsMatch(m.Value);
                return m.Groups[1].Success ? " " : m.Value;
            });
            unsure = crossed;
            text = Swap(text, Escapes, ref lines, m => ((char)Convert.ToInt32(m.Groups[1].Value + m.Groups[2].Value + m.Groups[3].Value, 16)).ToString());
            text = Swap(text, JoinedStrings, ref lines, m => "");
            text = Swap(text, Dots, ref lines, m => ".");
            text = Swap(text, Spaces, ref lines, m => " ");
            return Swap(text, AtNames, ref lines, m => "");
        }

        static readonly Regex AtNames = new Regex(@"@(?=[A-Za-z_])", RegexOptions.CultureInvariant, Timeout);

        /// <summary>Regex.Replace that keeps track of which line everything came from.</summary>
        static string Swap(string text, Regex regex, ref int[] lines, MatchEvaluator change)
        {
            if (lines == null) return regex.Replace(text, change);
            var result = new StringBuilder(text.Length);
            var kept = new List<int>(text.Length);
            int at = 0;
            foreach (Match m in regex.Matches(text))
            {
                result.Append(text, at, m.Index - at);
                for (; at < m.Index; at++) kept.Add(lines[at]);
                string now = change(m);
                result.Append(now);
                for (int i = 0; i < now.Length; i++) kept.Add(lines[m.Index + (now == m.Value ? i : Math.Max(0, m.Value.IndexOf(now[i])))]);
                at = m.Index + m.Length;
            }
            result.Append(text, at, text.Length - at);
            for (; at < text.Length; at++) kept.Add(lines[at]);
            lines = kept.ToArray();
            return result.ToString();
        }

        /// <summary>Pulls names (ASCII) and text constants (UTF-16, both alignments) out of a DLL.</summary>
        static string ReadableText(byte[] bytes, int length)
        {
            var text = new StringBuilder(length * 2 + 2);
            for (int i = 0; i < length; i++) Append(text, bytes[i]);
            for (int offset = 0; offset < 2; offset++)
            {
                text.Append('\n');
                for (int i = offset; i + 1 < length; i += 2) Append(text, bytes[i] | (bytes[i + 1] << 8));
            }
            return text.ToString();
        }

        static void Append(StringBuilder text, int c)
        {
            if (c >= 0x20 && c < 0x7F) text.Append((char)c);
            else if (text.Length > 0 && text[text.Length - 1] != '\n') text.Append('\n');
        }

        static string Snippet(string text, Match match)
        {
            int start = match.Index, end = Math.Min(text.Length, match.Index + Math.Min(match.Length, 80));
            while (start > 0 && match.Index - start < 40 && text[start - 1] != '\n') start--;
            while (end < text.Length && end - match.Index < 120 && text[end] != '\n') end++;
            return Regex.Replace(text.Substring(start, end - start), @"\s+", " ").Trim();
        }

        static bool IsWindowsProgram(string file)
        {
            var head = new byte[64];
            using (var stream = File.OpenRead(file))
            {
                if (ReadFull(stream, head) < 64 || head[0] != 'M' || head[1] != 'Z') return false;
                // Follow the header to "PE" so a text file that starts with "MZ" is not flagged.
                int offset = BitConverter.ToInt32(head, 60);
                if (offset < 0 || offset > stream.Length - 4) return false;
                stream.Position = offset;
                return stream.ReadByte() == 'P' && stream.ReadByte() == 'E';
            }
        }

        static int ReadFull(Stream stream, byte[] buffer)
        {
            int total = 0, read;
            while (total < buffer.Length && (read = stream.Read(buffer, total, buffer.Length - total)) > 0) total += read;
            return total;
        }

        static string Hash(string file)
        {
            using (var sha = SHA256.Create())
            using (var stream = File.OpenRead(file))
                return BitConverter.ToString(sha.ComputeHash(stream)).Replace("-", "").ToLowerInvariant();
        }
    }
}
