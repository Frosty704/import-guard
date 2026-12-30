using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Reflection;
using System.Threading.Tasks;
using UnityEditor;

namespace ImportGuard
{
    /// <summary>One file or folder in a package, wrapped around Unity's internal ImportPackageItem.</summary>
    internal class PackageFile
    {
        public const string Settings = "Project settings", NoExtension = "No extension", EmptyFolder = "Empty folder";

        public readonly object Item;
        public readonly Package Package;
        /// <summary>Where the package says it goes, and where Unity would put it: next to nothing you have, or on top of yours.</summary>
        public readonly string Original, UnityPath;
        public readonly string ExistingPath, Source, PreviewPath, Type, Guid;
        public readonly bool IsFolder, NotInPackage, Exists, Unchanged;
        readonly bool _unityConflict;

        // Filled in by Place.
        /// <summary>Where it goes, before any new IDs. Files you already have stay where yours is.</summary>
        public string Path { get; private set; }
        /// <summary>Where a new copy of it would go. Null for a folder that is left out.</summary>
        public string Placed { get; private set; }
        /// <summary>A different file is already there.</summary>
        public bool Conflict { get; private set; }
        public bool KeptFolders;
        public readonly long Size;

        public FileReport Report;
        public bool Blocked; // Red and not trusted.
        public bool Ticked;

        public Severity Level => Report?.Level ?? Severity.None;
        /// <summary>Unity skips files that are already in the project with the same content, unless you want a copy.</summary>
        public bool CanTick => !Unchanged || Plan.Mode == Duplicates.Copy;

        // Filled in by Plan.
        public Outcome Outcome;
        public string NewGuid, NewPath, Note;
        public string FinalPath => NewPath ?? Path;

        List<string> _references;
        /// <summary>Every ID mentioned in this file or its import settings.</summary>
        public List<string> References => _references ??= Ids.Find(Source, Type);

        List<Missing.Parent> _parents;
        /// <summary>Prefabs this prefab or scene is built on.</summary>
        public List<Missing.Parent> Parents => _parents ??= Missing.ParentsOf(Source, Type);

        List<string> _mentions, _includes, _relative;
        /// <summary>Places in Assets that this code file names.</summary>
        public List<string> Mentions => _mentions ??= Place.Mentions(this, out _includes, out _relative);
        public List<string> Includes => Mentions == null ? null : _includes;
        /// <summary>Paths in a script that leave out "Assets/", which is added here. Many of them are something else, like a menu.</summary>
        public List<string> Relative => Mentions == null ? null : _relative;

        Task<Audit> _audit;
        /// <summary>For paranoid mode. Null while it is still being read in the background.</summary>
        public Audit Audit
        {
            get
            {
                _audit ??= Task.Run(() => ImportGuard.Audit.Read(Source));
                return _audit.IsCompleted ? _audit.Result : null;
            }
        }

        string _lockId;
        /// <summary>For locked Poiyomi shaders: the material ID in the shader's name.</summary>
        public string LockId => (_lockId ??= File.Exists(Source) ? Plan.LockIdOf(Source, Original) ?? "" : "") == "" ? null : _lockId;
        public readonly string NewLockId = System.Guid.NewGuid().ToString("N");

        bool? _udon;
        /// <summary>UdonSharp allows only one of these for each script.</summary>
        public bool IsUdonProgram => _udon ??= Size < 1 << 20 && File.Exists(Source) && File.ReadAllText(Source).Contains("sourceCsScript:");

        public PackageFile(object item, Package package)
        {
            Item = item;
            Package = package;
            Guid = Get<string>("guid") ?? "";
            Original = (Get<string>("exportedAssetPath") ?? "").Replace('\\', '/');
            UnityPath = (Get<string>("destinationAssetPath") ?? "").Replace('\\', '/');
            if (UnityPath.Length == 0) UnityPath = Original;
            if (Original.Length == 0) Original = UnityPath;
            ExistingPath = Get<string>("existingAssetPath") ?? "";
            PreviewPath = Get<string>("previewPath");
            Source = Get<string>("sourceFolder") + "/asset";
            IsFolder = Get<bool>("isFolder");
            Exists = Get<bool>("exists");
            _unityConflict = Get<bool>("pathConflict");
            SetPlace(UnityPath);
            // Unity also lists files that are only in the project. It never imports ProjectVersion.txt either.
            NotInPackage = Get<bool>("projectAsset") || UnityPath == "ProjectSettings/ProjectVersion.txt";
            Unchanged = IsFolder ? Exists : !Get<bool>("assetChanged");
            Type = TypeOf(UnityPath, IsFolder);
            if (!IsFolder && File.Exists(Source)) Size = new FileInfo(Source).Length;
        }

        public void SetPlace(string place)
        {
            Placed = place;
            Path = Exists || place == null ? UnityPath : place;
            Conflict = Path == UnityPath ? _unityConflict : File.Exists(Path) && AssetDatabase.AssetPathToGUID(Path) != Guid;
        }

        /// <summary>For the same file after unpacking the package again.</summary>
        public void TakeOver(PackageFile before)
        {
            Ticked = before.Ticked && CanTick;
            Blocked = before.Blocked;
            Outcome = before.Outcome;
            NewGuid = before.NewGuid;
            NewPath = before.NewPath;
            TwiceIn = before.TwiceIn;
            SetPlace(before.Placed);
        }

        T Get<T>(string field) => (T)Field(field).GetValue(Item);
        FieldInfo Field(string field) => Item.GetType().GetField(field, BindingFlags.Instance | BindingFlags.Public | BindingFlags.NonPublic);

        public int Status { get => Get<int>("enabledStatus"); set => Field("enabledStatus").SetValue(Item, value); }

        static string TypeOf(string path, bool folder)
        {
            if (folder) return EmptyFolder;
            if (path.StartsWith("ProjectSettings/", StringComparison.OrdinalIgnoreCase)) return Settings;
            string name = path.Substring(path.LastIndexOf('/') + 1).TrimEnd('.', ' ');
            int dot = name.LastIndexOf('.');
            return dot < 0 ? NoExtension : name.Substring(dot).ToLowerInvariant();
        }

        /// <summary>Writes the ticks into Unity's items. Folders follow what is inside them, like in Unity's own window.</summary>
        public static void WriteTicks(List<PackageFile> files, List<PackageFile> folders)
        {
            foreach (var f in files)
                if (f.CanTick) f.Status = f.Ticked ? 1 : 0;
                else if (f.Blocked) f.Status = 0;

            var ticked = new Dictionary<string, int>();
            var total = new Dictionary<string, int>();
            foreach (var f in files.Where(f => f.CanTick))
                for (int i = f.Path.LastIndexOf('/'); i > 0; i = f.Path.LastIndexOf('/', i - 1))
                {
                    string folder = f.Path.Substring(0, i);
                    total[folder] = (total.TryGetValue(folder, out int t) ? t : 0) + 1;
                    ticked[folder] = (ticked.TryGetValue(folder, out int n) ? n : 0) + (f.Ticked ? 1 : 0);
                }
            foreach (var f in folders)
                f.Status = !total.TryGetValue(f.Path, out int all) ? -1 : ticked[f.Path] == 0 ? 0 : ticked[f.Path] == all ? 1 : 2;
        }

        static readonly Dictionary<string, string> Kinds = new[]
        {
            "Image|.png .jpg .jpeg .tga .psd .psb .tif .tiff .bmp .gif .exr .hdr .svg .webp .dds .kra .clip .xcf", "3D model|.fbx .obj .dae .blend .blend1 .gltf .glb .vrm .3ds .max .ma .mb .stl .ply",
            "Script|.cs", "Compiled code|.dll .so .dylib .bundle", "Script settings|.asmdef .asmref .rsp", "Shader|.shader .cginc .hlsl .glsl .compute .shadergraph .shadersubgraph .orlshader .lilblock .lilinternal .lilcontainer .shadervariants",
            "Material|.mat", "Prefab|.prefab", "Scene|.unity", "Animation|.anim", "Animator|.controller .overridecontroller", "Avatar mask|.mask", "Unity data|.asset .preset .playable .lighting .giparams .rendertexture .cubemap .mixer .physicmaterial .physicsmaterial2d .flare .spriteatlas .guiskin .fontsettings",
            "Sound|.wav .mp3 .ogg .aif .aiff .flac", "Video|.mp4 .mov .webm .avi", "Font|.ttf .otf", "Document|.txt .md .pdf .rtf .doc .docx .html .htm .csv .url", "Data|.json .xml .yaml .yml .bytes", "UI layout|.uxml .uss", "Archive|.zip .rar .7z .unitypackage", "Program|.exe .bat .cmd .ps1 .msi .vbs .lnk", "Script file|.py .js .sh"
        }.SelectMany(l => l.Split('|')[1].Split(' ').Select(e => new KeyValuePair<string, string>(e, l.Split('|')[0]))).ToDictionary(p => p.Key, p => p.Value);

        public static string Kind(string type) => Kinds.TryGetValue(type, out var k) ? k : "";

        /// <summary>Your project has a different file with the same ID.</summary>
        public bool SameId => ExistingPath.Length > 0 && ExistingPath != UnityPath && !Exists;
        /// <summary>Importing this the normal way overwrites something, or mixes it up with something.</summary>
        public bool Clashes => !IsFolder && !Unchanged && Type != Settings && (SameId || Conflict || Exists || TwiceIn != null);
        /// <summary>Nothing in your project has this place or this ID yet.</summary>
        public bool IsNew => !Unchanged && !SameId && !Conflict && !Exists && Type != Settings;
        public string TwiceIn; // Another opened package has a different file with this ID or path.

        public string State
        {
            get
            {
                if (Ticked)
                    switch (Outcome)
                    {
                        case Outcome.NewId: return Plan.Mode == Duplicates.Copy ? "Copy" : NewPath != null && NewPath != Path ? "New ID, moved" : "New ID";
                        case Outcome.Moved: return "Moved";
                        case Outcome.KeepYours: return "Keeps yours";
                        case Outcome.Shared: return "Shared";
                    }
                return Unchanged ? "Already here" : Type == Settings ? "Overwrites" : TwiceIn != null ? "In 2 packages" : SameId ? "Same ID" : Conflict || Exists ? "Overwrites" : "New";
            }
        }

        public string StateHelp
        {
            get
            {
                if (Ticked && Outcome != Outcome.Normal) return Note;
                return Unchanged ? $"This is already in your project, at {Path}, so there is nothing to import."
                    : Type == Settings ? "Overwrites your project's own settings. Unticked unless you want that."
                    : TwiceIn != null ? $"{TwiceIn} has a different file with the same ID or the same place. The one imported last wins, unless you pick Keep both."
                    : SameId ? $"Your project already uses this ID for {ExistingPath}. Unity would point this package at that file instead. Keep both prevents it."
                    : Conflict ? "Your project has a different file in this place. It would be overwritten."
                    : Exists ? $"Your project has another version of this file, at {Path}. It would be overwritten there." : KeptFolders ? "This isn't in your project yet. It keeps its folders, because another file with this name goes in the same place." : "This isn't in your project yet.";
            }
        }

        public static string Bytes(long b) => b >= 1 << 20 ? $"{b / 1048576f:0.0} MB" : b >= 1 << 10 ? $"{b / 1024f:0} KB" : b + " B";
    }
}
