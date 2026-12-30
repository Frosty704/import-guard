# Changelog

## 1.6.0 (2026-12-30)
- Warns before importing when a prefab is built on a file that isn't in the package or your project ("Missing Prefab Variant parent"). It says whether to tick something, import the original first, or run the package's patcher.
- For packages with a patcher, it shows which menu to use and where the patcher expects the original model.
- Also logs a warning after the import when prefabs are still broken.
- Notices scripts that look for files in fixed folders when they build the path from pieces.

## 1.5.1 (2026-12-28)
- Paranoid mode no longer lists SPS sockets as internet, or the words "Ping" and "Clipboard" in ordinary text.

## 1.5.0 (2026-12-27)
- **Paranoid** button: point at a `.cs` file to see its imports and every line that could possibly be misused, with line numbers. Click the file for the whole list.

## 1.4.0 (2026-12-27)
- Import into the folder you dropped the package on, or any other folder in `Assets`.
- Leave out folders you don't need, such as the maker's name.
- **Goes to** and the file list show where everything really ends up.
- Warnings for code that looks for files in their old folder, and for folders where imported files wouldn't work.

## 1.3.0 (2026-12-26)
- First public release.
- Added **Tick only new files** and a warning when a new file needs one that was left out.

## 1.2.0 (2026-12-24)
- Own import window with file type filters, Overwrite / Keep both / Separate copy, and several packages at once.

## 1.1.0 (2026-12-23)
- Red, yellow and green safety levels, the commands inside DLLs, VirusTotal upload.

## 1.0.0 (2026-12-23)
- Scanner, import question and quarantine.
