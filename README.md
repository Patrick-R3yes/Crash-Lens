# CrashLens

[![Windows build and tests](https://github.com/Patrick-R3yes/Crash-Lens/actions/workflows/windows.yml/badge.svg)](https://github.com/Patrick-R3yes/Crash-Lens/actions/workflows/windows.yml)

A modern viewer for Windows blue screen (bug check) crash dumps, written in Rust.
It does the job BlueScreenView does: read the small dumps Windows saves in
`C:\Windows\Minidump` and show what crashed. It adds plain-language
explanations, a smarter guess at the culprit, grouping of repeat crashes and
reports you can share.

CrashLens is original code. It doesn't use any NirSoft code, icons or branding.

![Dark theme](screenshots/dark-overview.png)

## Download

Get `CrashLens-0.1.0-windows-x64.zip` from the [Releases page](https://github.com/Patrick-R3yes/Crash-Lens/releases), unzip it and run `crashlens.exe`. It's a single file with no installer and needs 64-bit Windows 10 or 11.

The executables aren't code-signed yet, so Windows SmartScreen may show "Windows protected your PC" the first time. Choose **More info**, then **Run anyway**.

> This is the first release. The dump reader follows the published file layout and passes its tests, but it hasn't been checked against many real crash dumps yet. If a dump is read wrongly, please open an issue (you can attach the `.dmp` file if you're comfortable sharing it).

## What it shows

- **Crash list** with time, stop code, likely cause, confidence and file, sortable and searchable (stop code, driver, file, process).
- **Likely cause with a reason**: "Bug check parameter 4 is the address of the failing code, and it's inside Netwtw10.sys", plus a High/Medium/Low confidence.
- **Plain-language help** for about 80 common stop codes: what it means, what to try, and what each of the four parameters is (IRQL names, read/write/execute, exception codes such as `0xC0000005 Access violation`).
- **Repeat crashes**: crashes grouped by stop code and cause, with counts and first/last dates.
- **Drivers tab**: every loaded driver with address, build date and how often it appears on the stack. On Windows it also shows version, company and description, and flags drivers that **changed since the crash** (a sign an update may already have fixed it).
- **Stack tab**: the driver addresses found on the crashing thread's stack, nearest first, with exported function names when the driver file matches; CPU registers.
- **Raw details**: header fields, exception record, notes about anything the file was missing.
- **Exports**: HTML report (light/dark aware), CSV and JSON, for all crashes or just the filtered list. **Copy summary** gives a short text block for a forum post or support ticket.
- Dashboard cards (total, latest, most frequent cause, distinct causes, a 12-week histogram), dark and light themes, drag and drop, keyboard shortcuts (Ctrl+O, Ctrl+F, F5, Ctrl+C, arrow keys).
- **Try fixes**: repair tools matched to the likely cause, each with a Run button. Nothing runs until you confirm, the confirmation shows the exact command, and tools that change Windows can make a restore point first. See below.
- **Command-line tool** `crashlens-cli` for scripts: table, JSON, CSV or HTML output.

## Try fixes

The **Try fixes** tab (and the button under "What to try") lists the tools that fit the crash, most useful first:

| Tool | What it runs | Admin | Changes Windows |
|---|---|---|---|
| Create a restore point | `Checkpoint-Computer` | yes | no |
| Find a newer driver | web search for the suspect driver and its maker | no | no |
| Open Device Manager | `devmgmt.msc`, to roll back, update or uninstall the device | no | no |
| Show the driver file | Explorer, with the driver file selected | no | no |
| Repair Windows system files | `sfc /scannow`, then `DISM /Online /Cleanup-Image /RestoreHealth` | yes | yes |
| Check the system drive | `chkdsk C: /scan` (report only) | yes | no |
| Test the memory | Windows Memory Diagnostic (it asks before restarting) | no | no |
| Check Windows Update / installed apps | the Settings pages | no | no |
| Look for hardware errors | Event Viewer (WHEA-Logger entries) | no | no |
| Turn off Fast Startup | for power/sleep stop codes; `HiberbootEnabled = 0` | yes | yes |
| Turn off Driver Verifier | for Verifier stop codes; `verifier /reset` | yes | yes |

Admin tools open in a visible console through the normal Windows permission prompt, so you see every step and its output. **Copy command** lets you run it yourself instead.

![Fix confirmation](screenshots/fix-confirm-dialog.png)

## Weak spots in BlueScreenView that CrashLens fixes

| Problem | What CrashLens does |
|---|---|
| Often blames `ntoskrnl.exe` or `hal.dll`, which are on almost every stack | Weighs evidence: the documented "failing code address" parameter counts most, then the exception address and instruction pointer, then stack mentions (earlier counts more). Windows core modules are discounted, and a kernel-only verdict is marked Low confidence. |
| Hardware stop codes (`WHEA_UNCORRECTABLE_ERROR`, `CLOCK_WATCHDOG_TIMEOUT`, `MEMORY_MANAGEMENT`…) get pinned on a random driver | Reports "Likely hardware" unless a third-party driver has strong evidence against it. |
| Drivers that were already unloaded (`0xCE`, `0xD5`) aren't named | Reads the unloaded-drivers list and matches parameters and stack values against it. |
| `0x1000007E`-style codes aren't recognised | Mapped to their base stop code. |
| Minidump folder silently empty when not run as administrator | Detects the permission problem and offers **Restart as administrator**. |
| Corrupt or half-written dumps fail quietly | Every field is bounds-checked; problems are listed under "Notes about this file" instead of crashing. |
| Reads all of a multi-GB `MEMORY.DMP` | Reads only the header of kernel/complete dumps. |
| No ARM64 support, no process name | Reads ARM64 and x86 dumps; makes a best-effort guess at the crashing process. |
| Misses `LiveKernelReports` dumps in sub-folders | Scans two folder levels. |

## Using it

Run `crashlens.exe`. It opens `C:\Windows\Minidump` (and `MEMORY.DMP` / `LiveKernelReports` if present).
Use **Open folder** / **Open files** or drag `.dmp` files onto the window for dumps from another PC.
**Try sample crashes** (shown when nothing is loaded) loads made-up dumps to look around; they are clearly labelled.

```
crashlens-cli                          # read the Windows dump folders
crashlens-cli --details D:\dumps       # table with parameters and suspects
crashlens-cli -f html -o report.html D:\dumps
crashlens-cli --windows-dir E:\Windows D:\dumps   # driver details from a mounted disk
```

## Building

Needs Rust 1.95 or newer (`rustup update`).

```
cargo build --release                                   # on Windows
cargo test
# Cross-compile from Linux:
rustup target add x86_64-pc-windows-gnu
sudo apt install gcc-mingw-w64-x86-64
cargo build --release --target x86_64-pc-windows-gnu
```

The Windows build is a single `.exe` with no extra DLLs. It uses egui/eframe with the OpenGL renderer (works on almost any GPU, including VMs).

## How the code is laid out

| File | What it does |
|---|---|
| `src/dump.rs` | Reads the dump format: `DUMP_HEADER32/64`, the small-dump `TRIAGE_DUMP` block, driver list, unloaded drivers, stack, CPU context, exception record. |
| `src/analysis.rs` | Stack scan and the culprit scoring. |
| `src/bugcheck.rs` | Stop-code database: names, plain-language summaries, advice, parameter meanings. |
| `src/fileinfo.rs` | Finds driver files (System32, drivers, DriverStore), reads version info and exports, checks the build matches. |
| `src/record.rs` | Ties a dump, its analysis and driver files together; grouping. |
| `src/export.rs` | HTML, CSV, JSON. |
| `src/app.rs` | The window. |
| `src/synth.rs` | Builds synthetic dumps for tests and the sample mode. |
| `src/bin/crashlens-cli.rs` | Command-line tool. |

## Known limits

- The likely cause is an informed guess from the data a small dump keeps. For important cases, confirm with WinDbg (`!analyze -v`).
- No full stack unwinding or Microsoft symbol server lookups; the stack view is a scan for driver addresses, like BlueScreenView's.
- Kernel and complete dumps (`MEMORY.DMP`) show the summary only.
- Application (user-mode) crash dumps (`MDMP`) aren't supported; they're reported as such.

## License

MIT. See [LICENSE](LICENSE).
