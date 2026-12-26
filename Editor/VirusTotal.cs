using System;
using System.Collections.Concurrent;
using System.IO;
using System.Net;
using System.Net.Http;
using System.Threading.Tasks;
using UnityEditor;
using UnityEngine;

namespace ImportGuard
{
    /// <summary>
    /// Asks VirusTotal about a file. Needs the user's own free API key; without one, it only opens the website.
    /// Nothing is sent until a button is pressed, and files are only uploaded after a separate confirmation.
    /// </summary>
    internal static class VirusTotal
    {
        public enum State { Working, Unknown, Done, Failed }

        public class Status
        {
            public State State;
            public string Message;
            public int Bad, Total;
        }

        [Serializable] class Stats { public int malicious, suspicious, undetected, harmless; }
        [Serializable] class Attributes { public Stats last_analysis_stats, stats; public string status; }
        [Serializable] class Data { public string id; public Attributes attributes; }
        [Serializable] class Reply { public Data data; }
        [Serializable] class UrlReply { public string data; }

        const string KeyPref = "ImportGuard.VirusTotalKey";
        const long SmallFile = 32L * 1024 * 1024, BiggestFile = 650L * 1024 * 1024;

        internal static string Api = "https://www.virustotal.com/api/v3/";
        internal static int PollSeconds = 20; // The free key allows 4 requests a minute.

        static readonly ConcurrentDictionary<string, Status> s_status = new ConcurrentDictionary<string, Status>();
        static readonly HttpClient s_http = new HttpClient(new HttpClientHandler { AllowAutoRedirect = false }) { Timeout = TimeSpan.FromMinutes(15) };

        /// <summary>Kept in this PC's Unity preferences, not in the project, so it isn't shared with it.</summary>
        public static string Key
        {
            get => EditorPrefs.GetString(KeyPref, "");
            set { if (string.IsNullOrWhiteSpace(value)) EditorPrefs.DeleteKey(KeyPref); else EditorPrefs.SetString(KeyPref, value.Trim()); }
        }

        public static Status Get(string sha256) => s_status.TryGetValue(sha256, out var s) ? s : null;
        public static string Page(string sha256) => "https://www.virustotal.com/gui/file/" + sha256;

        public static void LookUp(string sha256) => Run(sha256, Key, key => Ask(sha256, key));
        public static void Upload(string sha256, string file, string name) => Run(sha256, Key, key => Send(sha256, file, name, key));

        static void Run(string sha256, string key, Func<string, Task> work)
        {
            if (Get(sha256)?.State == State.Working) return;
            Set(sha256, State.Working, "Asking VirusTotal...");
            // On a background thread, because Unity's own async doesn't run while the import question is open.
            Task.Run(async () =>
            {
                try { await work(key).ConfigureAwait(false); }
                catch (TaskCanceledException) { Set(sha256, State.Failed, "VirusTotal took too long to answer."); }
                catch (Exception e) { Set(sha256, State.Failed, e is InvalidOperationException ? e.Message : "Could not reach VirusTotal: " + e.GetBaseException().Message); }
            });
        }

        static void Set(string sha256, State state, string message, Stats stats = null) => s_status[sha256] = new Status
        {
            State = state, Message = message, Bad = stats == null ? 0 : stats.malicious + stats.suspicious,
            Total = stats == null ? 0 : stats.malicious + stats.suspicious + stats.undetected + stats.harmless
        };

        static void Finish(string sha256, Stats stats)
        {
            Set(sha256, State.Done, "", stats);
            var s = s_status[sha256];
            if (s.Total == 0) Set(sha256, State.Unknown, "VirusTotal knows this file but has no results for it.");
            else s.Message = s.Bad == 0 ? $"None of {s.Total} antivirus engines flag it. New malware can still be missed." : $"{s.Bad} of {s.Total} antivirus engines flag it.";
        }

        static async Task Ask(string sha256, string key)
        {
            var (code, body) = await Request(HttpMethod.Get, Api + "files/" + sha256, key).ConfigureAwait(false);
            if (code == HttpStatusCode.NotFound) { Set(sha256, State.Unknown, "VirusTotal has never seen this file."); return; }
            Check(code);
            Finish(sha256, JsonUtility.FromJson<Reply>(body)?.data?.attributes?.last_analysis_stats);
        }

        static async Task Send(string sha256, string file, string name, string key)
        {
            long size = new FileInfo(file).Length;
            if (size > BiggestFile) throw new InvalidOperationException("The file is too big for VirusTotal (650 MB at most).");

            Set(sha256, State.Working, $"Uploading {size / 1048576f:0.0} MB...");
            string target = Api + "files";
            if (size > SmallFile)
            {
                var (urlCode, urlBody) = await Request(HttpMethod.Get, Api + "files/upload_url", key).ConfigureAwait(false);
                Check(urlCode);
                target = JsonUtility.FromJson<UrlReply>(urlBody).data;
                // The key goes with this request, so only follow an address that is VirusTotal's.
                var address = new Uri(target);
                if (address.Host != new Uri(Api).Host && !address.Host.EndsWith(".virustotal.com")) throw new InvalidOperationException("VirusTotal gave an unexpected upload address.");
                if (Api.StartsWith("https://")) target = new UriBuilder(address) { Scheme = "https", Port = 443 }.Uri.ToString();
            }

            string id;
            using (var stream = File.OpenRead(file))
            {
                // Closed together with the request. Closing it twice crashes in Unity's Mono.
                var form = new MultipartFormDataContent();
                form.Add(new StreamContent(stream), "file", Uri.EscapeDataString(name));
                var (code, body) = await Request(HttpMethod.Post, target, key, form).ConfigureAwait(false);
                Check(code);
                id = JsonUtility.FromJson<Reply>(body)?.data?.id;
            }
            if (string.IsNullOrEmpty(id)) throw new InvalidOperationException("VirusTotal did not accept the file.");

            Set(sha256, State.Working, "Uploaded. Waiting for the antivirus engines, which can take a few minutes...");
            for (var end = DateTime.UtcNow.AddMinutes(15); DateTime.UtcNow < end;)
            {
                await Task.Delay(PollSeconds * 1000).ConfigureAwait(false);
                var (code, body) = await Request(HttpMethod.Get, Api + "analyses/" + Uri.EscapeDataString(id), key).ConfigureAwait(false);
                if ((int)code == 429) continue;
                Check(code);
                var result = JsonUtility.FromJson<Reply>(body)?.data?.attributes;
                if (result?.status == "completed") { Finish(sha256, result.stats); return; }
            }
            Set(sha256, State.Unknown, "Uploaded, but the results aren't ready yet. Look it up again later.");
        }

        static async Task<(HttpStatusCode, string)> Request(HttpMethod method, string url, string key, HttpContent content = null)
        {
            using (var request = new HttpRequestMessage(method, url) { Content = content })
            {
                request.Headers.Add("x-apikey", key);
                using (var response = await s_http.SendAsync(request).ConfigureAwait(false))
                    return (response.StatusCode, await response.Content.ReadAsStringAsync().ConfigureAwait(false));
            }
        }

        static void Check(HttpStatusCode code)
        {
            if ((int)code == 200) return;
            throw new InvalidOperationException((int)code == 401 ? "VirusTotal rejected the API key. Check it under Tools > Import Guard."
                : (int)code == 429 ? "VirusTotal's limit is reached (4 requests a minute, 500 a day). Try again in a minute."
                : $"VirusTotal answered with error {(int)code}.");
        }
    }
}
