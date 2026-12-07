# nu_plugin_windows

Native Windows commands and formatters for [Nushell](https://www.nushell.sh/) (`0.117.0`).

## Build & Register

```nushell
cargo build --release
plugin add target/release/nu_plugin_windows.exe
plugin use windows
```

All subsystems are Cargo features enabled by default. To build a subset:

```nushell
cargo build --release --no-default-features --features reg,winerr,pe
```

## Commands

| Feature | Commands | Description |
| --- | --- | --- |
| *(core)* | `win` | Plugin version and registered commands |
| `reg` | `reg ls`, `reg get`, `reg set`, `reg rm`, `reg find` | Windows Registry with typed values and `--view 32\|64` |
| `svc` | `svc ls`, `svc get`, `svc start`, `svc stop`, `svc restart` | Windows Services and drivers via SCM |
| `winerr` | `winerr` | Decode Win32, HRESULT, and NTSTATUS codes (`FormatMessageW`) |
| `evtx` | `evtx channels`, `evtx query`, `evtx tail`, `from evtx` | Live/offline Event Logs (`open foo.evtx` auto-dispatches) |
| `pe` | `from pe` (`from dll`, `from exe`, `from sys`), `pe headers`, `pe sections`, `pe imports`, `pe exports`, `pe sig`, `pe strings` | PE32/PE32+ inspection, PDB info, entropy, Authenticode, strings (`open foo.dll` auto-dispatches) |
| `wmi` | `wmi query`, `wmi get`, `wmi classes` | WMI/CIM queries with native Nushell types |
| `acl` | `acl get`, `acl ads`, `acl enrich` | Security descriptors/SDDL, NTFS ADS, `ls \| acl enrich` |
| `clip` | `clip`, `clip get`, `clip set`, `clip formats`, `clip clear` | Unicode text, `CF_HDROP` file drops, tee-style piping (`-f md\|json\|...`) |
| `cert` | `cert ls`, `cert get`, `cert stores` | Windows Certificate Stores (`cu` / `lm`) |
| `etw` | `etw providers`, `etw sessions`, `etw trace` | ETW provider/session listing and live TDH event streaming |
| `proc` | `proc ls`, `proc tokens`, `proc modules`, `proc handles`, `proc close-handle`, `proc enrich` | Process tokens, integrity, DLLs, system-wide handles, `ps \| proc enrich` |
| `pipe` | `pipelist` | Active `\\.\pipe\*` named pipes with instance counts |
| `winobj` | `winobj` | Browse NT Object Manager namespace and symlink targets |
| `net` | `net connections` | Active TCP/UDP sockets mapped to owning PID and process |

## Examples

```nushell
reg get HKCU\Environment
winerr 0xC0000022
evtx query System --level error | first 10
pe sig C:\Windows\System32\ntdll.dll
wmi get Win32_LogicalDisk -f 'DriveType = 3' -p [DeviceID Size FreeSpace]
ps | where pid == $nu.pid | proc enrich | clip
proc handles -f locked.txt | proc close-handle --all
```

External Windows executables shadowed by plugin commands remain accessible via `^` (e.g. `^reg`, `^clip`).
