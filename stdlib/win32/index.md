# Generated Win32 headers

Produced by `entc-win32gen`. Each row is one namespace.

Compiler support note: generated structs may contain 64-bit fields, fixed-size arrays, and nested by-value records. The compiler now lays out embedded structs recursively, so Win32 records that contain another generated struct keep their ABI-sized field layout as long as both struct definitions are imported.

| Namespace | File | Structs | Constants | Skipped |
|---|---|---:|---:|---:|
| Windows.Win32.Foundation | `foundation.h` | 42 | 10495 | 0 |
| Windows.Win32.System.Memory | `memory.h` | 18 | 144 | 0 |
| Windows.Win32.System.Threading | `threading.h` | 45 | 560 | 0 |
| Windows.Win32.System.Diagnostics.Debug | `debug.h` | 241 | 1678 | 1 |
| Windows.Win32.System.WindowsProgramming | `windowsprogramming.h` | 67 | 645 | 4 |
| Windows.Win32.System.Kernel | `kernel.h` | 22 | 43 | 0 |
| Windows.Win32.System.IO | `io.h` | 3 | 0 | 0 |
| Windows.Win32.System.LibraryLoader | `libraryloader.h` | 3 | 28 | 0 |
| Windows.Win32.System.Console | `console.h` | 29 | 141 | 0 |
| Windows.Win32.System.Pipes | `pipes.h` | 0 | 14 | 0 |
| Windows.Win32.System.Registry | `registry.h` | 8 | 951 | 0 |
| Windows.Win32.System.SystemServices | `systemservices.h` | 176 | 2378 | 0 |
| Windows.Win32.System.SystemInformation | `systeminformation.h` | 22 | 484 | 0 |
| Windows.Win32.System.Environment | `environment.h` | 13 | 22 | 0 |
| Windows.Win32.Security | `security.h` | 76 | 390 | 0 |
| Windows.Win32.Security.Authorization | `authorization.h` | 50 | 487 | 3 |
| Windows.Win32.Security.Cryptography | `cryptography.h` | 457 | 3979 | 5 |
| Windows.Win32.Storage.FileSystem | `filesystem.h` | 191 | 984 | 0 |
| Windows.Win32.Networking.WinSock | `winsock.h` | 259 | 1617 | 0 |
| Windows.Win32.Networking.WinHttp | `winhttp.h` | 40 | 743 | 1 |
| Windows.Win32.Networking.WinInet | `wininet.h` | 77 | 1087 | 1 |

## Skipped types

### Windows.Win32.Networking.WinHttp
- struct WinHttpRequest: no representable fields

### Windows.Win32.Networking.WinInet
- struct ProofOfPossessionCookieInfoManager: no representable fields

### Windows.Win32.Security.Authorization
- struct AzBizRuleContext: no representable fields
- struct AzAuthorizationStore: no representable fields
- struct AzPrincipalLocator: no representable fields

### Windows.Win32.Security.Cryptography
- struct CCertSrvSetupKeyInformation: no representable fields
- struct CCertificateEnrollmentPolicyServerSetup: no representable fields
- struct CCertificateEnrollmentServerSetup: no representable fields
- struct CCertSrvSetup: no representable fields
- struct CMSCEPSetup: no representable fields

### Windows.Win32.System.Diagnostics.Debug
- struct ARM64_NT_NEON128: floating-point fields not supported

### Windows.Win32.System.WindowsProgramming
- struct EditionUpgradeHelper: no representable fields
- struct CameraUIControl: no representable fields
- struct DefaultBrowserSyncSettings: no representable fields
- struct EditionUpgradeBroker: no representable fields
