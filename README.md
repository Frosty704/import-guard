# Import Guard

Checks `.unitypackage` files for dangerous code **before** they are imported. Unity 2022.3 and Unity 6.

![The import window: two dangerous files are unticked, and files are marked New, Already here or Overwrites](Documentation~/import-window.png)

## Install
**With VCC or ALCOM (recommended)**
1. Add the listing: [open the listing page](https://frosty704.github.io/vpm/) and press **Add to VCC**, or paste `https://frosty704.github.io/vpm/index.json` under Settings > Packages > Add Repository.
2. Add **Import Guard** to your project from Manage Project.

**By hand:** download the zip from [Releases](https://github.com/Frosty704/import-guard/releases) and unzip it into `Packages/dev.frosty704.import-guard`.

If you have an older copy in `Packages/local.import-guard`, delete that folder first. Two copies don't compile.

It uses Unity's own `Mono Cecil` package to read DLLs. Unity downloads that by itself if the project doesn't have it yet.

The first time it runs, it lists files already in `Assets` that look dangerous. It doesn't move them.

## Colours
| | Meaning | Imported? |
|---|---|---|
| Red, DANGER | Malware does this and normal packages almost never do | Only if you tick it yourself |
| Yellow, WORTH A LOOK | Powerful, but normal tools do it too | Yes |
| Green, LOW RISK | Common and harmless on its own | Yes |

A file gets the colour of its worst finding. **Show what it uses** lists the programs it starts and the websites in it. Parts that are only known while it runs are shown as `{name}`.

Clicking a file shows why it got its colour:

![Details of a dangerous script, with the exact command it would run](Documentation~/file-details.png)

### Paranoid mode
For people who want to judge the code themselves without opening every file. Press **Paranoid** in the toolbar, then point at a `.cs` file:

![Pointing at a script lists its imports and nine lines to check, one of them red](Documentation~/paranoid.png)

- **Imports:** every `using`, with a note on the powerful ones. Also names written out in full without an import, and imports used under another name.
- **Lines to check:** anything that could be part of an attack, with its line number: programs, internet, files, reflection, native calls, hidden data, code that runs by itself, clipboard, logins, invisible characters and more.
- Text that was split up or disguised also shows what it really says, as `[reads as: ...]`.
- **Click the file** for the whole list. Point at a line there to see why it's listed. **Copy list** copies it as text.

It's a wide net on purpose, so most lines in it are normal. It never changes a file's colour or tick. It only covers `.cs` files, not DLLs, and a script with nothing listed isn't proven safe.

## The import window
It replaces Unity's own. Nothing is in your project until you press Import, and closing the window cancels.

- **File types:** tick or untick every file of a type at once. **Show** lists only that type, and you can show several.
- **Tick shown / Untick shown** only change what you can see. Ticking a folder does too.
- **Red files** start unticked. They can only be ticked on their own row, and it asks first.
- **Project settings** in a package start unticked too.
- **Several packages:** open or drop as many as you like, also onto the window. They are listed together and imported one after another.

### Choosing where it goes
![Importing into the folder the package was dropped on, with two of its folders left out](Documentation~/choose-folder.png)

- **Import into:** the package's own place, the folder you dropped it on in the Project window, or any other folder in `Assets`. It remembers whether you last used the dropped folder.
- **Folders to keep:** untick the parent folders you don't need. What is in them moves one level up. **Leave out** in the list does the same for any other folder.
- **Goes to** and the list show the final place. Click a file to see its full path and its path in the package.

Some things keep their place:
- Files you already have are updated where they are now, wherever that is. Pick **Separate copy** for a second set in the new folder.
- Folders that only work directly in `Assets`, such as `Gizmos` and `Plugins`.
- `Editor` and `Resources` folders, and folders with an `.asmdef`, can be moved but not left out.

If two files would end up in the same place, the second one keeps the folder that tells them apart.

### Files you already have
**Tick only new files** ticks what your project doesn't have yet and unticks the rest, so nothing is replaced. It covers the whole package, also what a filter hides. If you also want to skip a type, such as `.txt`, untick it afterwards.

| | |
|---|---|
| **Overwrite** | Unity's normal way. Files in the same place are replaced. |
| **Keep both** | Files that clash with yours get a new ID (GUID), or go in a "From <package>" folder next to yours. Nothing is replaced. Your version of scripts and shaders is kept. |
| **Separate copy** | Everything gets a new ID and its own folder ("Outfit 2"), so you can have the same asset twice. |

New IDs are changed everywhere in the package: Unity's own links, VRCFury's text links, Poiyomi's locked materials and shader names, and files saved as binary. Afterwards the imported files are read back and checked.

Scripts, DLLs, shaders and U# programs can only exist once in a project, so a copy shares them, together with the files they look up by ID and everything in `Editor` and `Resources` folders.

A copied avatar still has the same VRChat blueprint ID. Detach it before uploading, or it replaces the original.

### Prefabs with something missing
Some packages don't bring everything their prefabs are built on. Unity then says "Missing Prefab Variant parent". The window warns about this before you import, and says what to do:
- **You left it out:** which file to tick.
- **It's an add-on:** import the original avatar or asset first. An original you imported as a **Separate copy** has new IDs, so add-ons can't find it.
- **It has a patcher**, like many face tracking packages: which menu to run after the import, and where it expects the original model.

Import Guard never runs a patcher itself.

## Everything else
Imports started by scripts and files copied into `Assets` don't get a window. Red ones are moved to quarantine before Unity loads their code.

`Tools > Import Guard` shows the quarantine, with Restore and Delete, and can scan the project.

## VirusTotal
- **Look up** only sends the file's fingerprint.
- **Upload** sends the whole file, after asking. VirusTotal shares files with antivirus companies and its paying customers, so don't upload paid assets you aren't allowed to share.

With a free API key, both show their result in the window. Without one, they open the website instead. Save the key under `Tools > Import Guard`. It's kept unencrypted in this PC's Unity preferences, not in the project. The free key allows 4 requests a minute and 500 a day.

## What it can't do
- If a package contains project settings, Unity shows its own "complete project" warning first. **Import** there only opens this window.
- A script that finds its files by folder path instead of ID uses the original, not the copy. If you import into another folder it may find nothing. The window warns about scripts and shaders where it can see this.
- It looks for known patterns. Well-hidden code can get past it. Green or a clean VirusTotal result doesn't prove a file is safe.
- Files added while Unity is **closed** run once at the next start, and are quarantined after that.
- `Packages/` (VCC, Package Manager) isn't watched, so VRChat SDK updates don't break. A `.unitypackage` that writes there is still checked.

## Data
Trusted files and the quarantine are in `UserSettings/ImportGuard`, separately for each project.

## Licence
MIT, see [LICENSE.md](LICENSE.md).
