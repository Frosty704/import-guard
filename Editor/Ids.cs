using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Security.Cryptography;
using System.Text;

namespace ImportGuard
{
    /// <summary>
    /// Finds and swaps asset IDs (GUIDs) inside files. It looks for the 32 characters themselves, not for Unity's "guid:" label,
    /// because tools write them in their own ways: VRCFury as "id: 1234...|Assets/x", Poiyomi as "AllLockedGUIDS: 1234...,5678...".
    /// Files saved as binary hold them as 16 bytes with every pair of digits flipped. A swap never changes a file's length.
    /// </summary>
    internal static class Ids
    {
        /// <summary>Compressed or compiled formats. These hold no IDs Unity uses, and must not be touched.</summary>
        static readonly HashSet<string> Opaque = new HashSet<string>((".png .jpg .jpeg .tga .psd .psb .tif .tiff .bmp .gif .exr .hdr .webp .dds .kra .clip .xcf .fbx .obj .dae .blend .blend1 .glb .vrm .3ds .max .ma .mb .stl .ply .so .dylib .bundle .exe " +
            ".wav .mp3 .ogg .aif .aiff .flac .mp4 .mov .webm .avi .ttf .otf .zip .rar .7z .unitypackage .pdf .spp .sbsar .sbs").Split(' '));

        public static bool CanHoldIds(string type) => !Opaque.Contains(type) && type != ".dll";

        public static List<string> Find(string file, string type)
        {
            var found = new HashSet<string>();
            if (File.Exists(file) && !Opaque.Contains(type))
            {
                var bytes = File.ReadAllBytes(file);
                if (type == ".mat") HideSiblings(bytes);
                Scan(bytes, 1, (at, id) => found.Add(id));
                if (type == ".dll") for (int odd = 0; odd < 2; odd++) Scan(bytes, 2, (at, id) => found.Add(id), odd); // Texts in DLLs are UTF-16.
            }
            if (File.Exists(file + ".meta")) Scan(File.ReadAllBytes(file + ".meta"), 1, (at, id) => found.Add(id));
            return found.ToList();
        }

        /// <summary>Locked Poiyomi materials list every material that uses the same shader. That doesn't mean they need them.</summary>
        static void HideSiblings(byte[] bytes)
        {
            var text = Encoding.GetEncoding(28591).GetString(bytes); // One character for each byte.
            for (int at = text.IndexOf("AllLockedGUIDS:", StringComparison.Ordinal); at >= 0; at = text.IndexOf("AllLockedGUIDS:", at + 1, StringComparison.Ordinal))
                for (int i = at + 15; i < bytes.Length && bytes[i] != '\n'; i++) bytes[i] = (byte)' ';
        }

        /// <summary>Also finds IDs in binary form, which only works for IDs you already know.</summary>
        public static HashSet<string> FindKnown(byte[] bytes, HashSet<string> known)
        {
            var found = new HashSet<string>();
            Scan(bytes, 1, (at, id) => { if (known.Contains(id)) found.Add(id); });
            if (IsBinary(bytes)) ScanBinary(bytes, known.ToDictionary(k => k, k => k), (at, id) => found.Add(id));
            return found;
        }

        /// <returns>How many IDs were swapped.</returns>
        public static int Swap(byte[] bytes, Dictionary<string, string> map)
        {
            int count = 0;
            Scan(bytes, 1, (at, id) =>
            {
                if (!map.TryGetValue(id, out var to)) return;
                Encoding.ASCII.GetBytes(to, 0, 32, bytes, at);
                count++;
            });
            if (IsBinary(bytes))
                ScanBinary(bytes, map, (at, to) => { Buffer.BlockCopy(ToBinary(to), 0, bytes, at, 16); count++; });
            return count;
        }

        static bool IsHex(byte b) => b >= '0' && b <= '9' || b >= 'a' && b <= 'f' || b >= 'A' && b <= 'F';

        /// <summary>Calls back for every run of exactly 32 hex digits.</summary>
        static void Scan(byte[] bytes, int step, Action<int, string> hit, int start = 0)
        {
            int run = 0;
            for (int i = start; ; i += step)
            {
                bool hex = i + step <= bytes.Length && IsHex(bytes[i]) && (step == 1 || bytes[i + 1] == 0);
                if (hex) { run++; continue; }
                if (run == 32)
                {
                    int at = i - 32 * step;
                    var id = new char[32];
                    for (int c = 0; c < 32; c++) id[c] = char.ToLowerInvariant((char)bytes[at + c * step]);
                    hit(at, new string(id));
                }
                run = 0;
                if (i >= bytes.Length) return;
            }
        }

        static bool IsBinary(byte[] bytes)
        {
            for (int i = 0; i < Math.Min(bytes.Length, 1024); i++) if (bytes[i] == 0) return true;
            return false;
        }

        static byte[] ToBinary(string id)
        {
            var result = new byte[16];
            for (int i = 0; i < 16; i++) result[i] = (byte)(Convert.ToInt32(id[i * 2 + 1].ToString(), 16) << 4 | Convert.ToInt32(id[i * 2].ToString(), 16));
            return result;
        }

        static void ScanBinary(byte[] bytes, Dictionary<string, string> map, Action<int, string> hit)
        {
            var wanted = new Dictionary<ulong, List<KeyValuePair<byte[], string>>>();
            foreach (var pair in map)
            {
                var key = ToBinary(pair.Key);
                ulong first = BitConverter.ToUInt64(key, 0);
                if (!wanted.TryGetValue(first, out var list)) wanted[first] = list = new List<KeyValuePair<byte[], string>>();
                list.Add(new KeyValuePair<byte[], string>(key, pair.Value));
            }
            if (bytes.Length < 16 || wanted.Count == 0) return;
            ulong window = BitConverter.ToUInt64(bytes, 0);
            for (int i = 0; ; i++)
            {
                if (wanted.TryGetValue(window, out var list))
                    foreach (var pair in list)
                    {
                        int n = 8;
                        while (n < 16 && bytes[i + n] == pair.Key[n]) n++;
                        if (n == 16) { hit(i, pair.Value); break; }
                    }
                if (i + 16 >= bytes.Length) return;
                window = window >> 8 | (ulong)bytes[i + 8] << 56;
            }
        }

        public static string Hash(string file)
        {
            using (var sha = SHA256.Create())
            using (var stream = File.OpenRead(file))
                return BitConverter.ToString(sha.ComputeHash(stream)).Replace("-", "").ToLowerInvariant();
        }
    }
}
