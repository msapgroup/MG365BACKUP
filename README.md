# MG365 Backup — Windows x64 test build 0.2

**[Microsoft 365 setup — illustrated step-by-step guide](docs/MICROSOFT-365-SETUP.md)** (includes application screenshots and Microsoft Entra portal examples).

**Your Data. Your Backup. Your Control.**

MG365 Backup is a self-hosted Microsoft 365 archive and recovery application for businesses and MSPs. Customer data is downloaded through authorized Microsoft Graph endpoints to storage you control. No Microsoft 365 Backup Storage subscription is required for this implementation. Powered By: [MSAPGROUP LLC](https://msapgroupllc.com).

**Status: early live-test build, not a certified production backup product.** Do not use it as the only backup of business or legally important records. Live Microsoft 365 tenant and Windows runtime tests are outstanding. The included Linux engine tests use a controlled Graph substitute and real local encrypted storage. There are no GitHub Actions workflows or artifacts in this build.

## 1. Install and sign in

1. Extract the Windows x64 ZIP into a folder under your own Windows account (for example `C:\MG365Backup` or your user profile). Run `MG365Backup.exe`. This is an unsigned portable executable, not an MSI; review the source and checksum before running. Do not disable antivirus protection.
2. Open `http://localhost:8765` if the browser does not open automatically. Initial access is loopback-only. Keep the program running for the scheduler to run.
3. Sign in locally as `admin` with initial password `mg365backup`. Change it immediately using **Change password**. The initial password expires after 48 hours; the app blocks normal authenticated operations until it is changed. Choose a unique password of at least 12 characters.
4. Go to **Organizations** > add organization. Enter a recognizable name and its Microsoft 365 domain. Each customer has its own random identifier, data key and certificate.

Default app state: `%APPDATA%\MG365Backup` (or choose a protected folder with `-data`). Preserve it across upgrades; it contains the index, credentials, key and user settings. Never copy it to a public or shared folder. Restrict access with NTFS ACLs and maintain an encrypted offline copy of the state and repositories; loss of the key prevents recovery. Windows service installation, native tray and unattended operation across sign-out/reboot are not yet implemented. Do not treat the running console as a Windows service.

## 2. Connect a customer to Microsoft 365

Use a separate single-tenant Entra application per customer; do not use a global administrator password in the backup app. This build uses OAuth 2.0 client credentials with a signed certificate assertion and Microsoft Graph v1.0. Only commercial Microsoft cloud endpoints are supported in this build.

1. Open **Microsoft 365 Connections** in the application. Select step 2 and visit [Microsoft Entra admin center](https://entra.microsoft.com). Sign in to the correct customer tenant with an administrator authorized to register applications and grant application permissions.
2. In Entra ID > App registrations > New registration, choose a name such as `MG365 Backup - Customer Name`. Select **Accounts in this organizational directory only**. Leave redirect URI empty. Register.
3. Copy **Directory (tenant) ID** and **Application (client) ID** from Overview. Enter them in MG365 Backup and save.
4. In the wizard's Certificate step, select **Generate certificate** and **Download public certificate**. In the Entra registration open Certificates & secrets > Certificates > Upload certificate; upload the public `.cer`. Do not upload or share the private PEM key. The generated certificate lasts one year; automated rotation is not supported yet.
5. Entra > API permissions > Add a permission > Microsoft Graph > **Application permissions**. Add the minimum applicable permissions from the table below. Do not choose Delegated permissions. Grant admin consent for this tenant and check Granted status. If tenant policies require scoped application access, have the customer's administrator review those separately. Selecting resources in MG365 Backup does not narrow the Entra permission itself.
6. Click **Test connection** (wizard step 6). This tests certificate token acquisition and user discovery only; it does not guarantee all workload permissions. Resolve errors before proceeding.
7. In step 7 choose the workloads and add resource IDs (one per line). **Discover resources** can list users, SharePoint sites and Teams; copy the desired IDs/user principal names into each relevant field. Include shared mailbox IDs explicitly. Save selections. Test a small resource first.
8. Open **Storage & Repositories**. Create and enter an existing absolute path such as `D:\MG365Backups` or UNC `\\NAS01\Backup\CustomerA`. Shared mode uses separate customer subdirectories; dedicated mode checks for conflicting paths. Optional secondary repository must be a different path. The Windows account running the app needs access. Use a separate physical drive/NAS for true redundancy. Set retention preferences, but automatic deletion is intentionally disabled in this build.
9. Open **Backup Jobs**. Select **Full** for the first test; run selected workloads and inspect each result in Backup History & Reporting. Only configure a schedule after a successful recovery test. A successful connection test alone is not evidence of a complete backup.

| Workload | Proposed Graph application permissions for this build |
|---|---|
| Discovery | `User.Read.All` |
| Exchange mail, calendar and contacts | `Mail.Read`, `Calendars.Read`, `Contacts.Read` |
| SharePoint sites, lists and libraries | `Sites.Read.All`, `Files.Read.All` |
| OneDrive | `Files.Read.All` |
| Teams | `Team.ReadBasic.All`, `Channel.ReadBasic.All`, `ChannelMessage.Read.All`, `Files.Read.All`, `Sites.Read.All` |

Endpoint support and permissions must be verified with a real tenant; consent policies, licenses, restricted app access, private/shared channels and mailbox configuration can affect availability. Do not grant unnecessary write permissions. The current app does not perform Microsoft-side legal holds or direct cloud restore.

Official reference: [App-only authentication](https://learn.microsoft.com/en-us/graph/auth-v2-service), [Graph permissions reference](https://learn.microsoft.com/en-us/graph/permissions-reference), [Get driveItem](https://learn.microsoft.com/en-us/graph/api/driveitem-get), [Get message MIME](https://learn.microsoft.com/en-us/graph/outlook-get-mime-message).

## 3. Backup modes and schedules

In **Backup Jobs**, select a backup type and run. In **Backup Schedule**, choose Manual, Hourly, Every 4 hours or Daily (server-local time) and the desired scheduled type. Incremental is the default. First run without a usable baseline automatically performs a full capture. Modes apply per selected resource and workload.

| Type | Implemented behavior |
|---|---|
| Full | Enumerates and downloads all supported selected resources; encrypted storage deduplicates by content hash within each customer. |
| Incremental | Enumerates current resources, compares drive eTags and message changeKeys against the latest usable recovery point, reuses verified unchanged file/MIME bytes, downloads changed/unknown items. |
| Differential | Same version comparison against the latest full or synthetic full point rather than latest incremental. |
| Synthetic full | Creates a new independently browsable point from the latest local manifest after verifying/copying each blob; does not connect to Microsoft or capture new changes. |
| Secondary copy | Writes/verifies each content blob and manifest to the configured secondary repository during capture. |

Each point contains its own complete index of captured items. A deleted source item is absent from the new index but remains in earlier points. This is version-aware incremental capture, **not Graph delta-token tracking**; it still enumerates source metadata and re-downloads workloads without stable version tags (including calendar/contact/list/channel JSON). No automatic weekly full rotation, continuous backup or block-level delta support yet. Backup history shows type, reused items and downloaded versioned items. The latter does not count every metadata request.

## 4. Recover individual files without Microsoft 365

1. Select the customer and open **Backup File Explorer**.
2. Select the recovery point by date/workload/resource, click **Open backup**.
3. Open folders, or enter a filename/path in Search. Select one or more items.
4. Click **Export file** for one item or **Export selected ZIP** for multiple. The engine decrypts and verifies each item against its SHA-256 checksum, using the secondary repository if the primary cannot be read. A complete recovery-point ZIP is also available in Restore Center.
5. Extract the ZIP and manually upload documents to SharePoint or OneDrive with your authorized Microsoft account. EML files can be opened in a compatible mail application. No direct cloud upload, browser content preview, mailbox PST, advanced full-fidelity mailbox export/import or native Teams restoration in this build.

## 5. Legal holds, user permissions and reports

- **Retention & Legal Hold**: record positive retention days, mark points Do Not Delete, and create organization/workload/resource holds with case and reason. Holds protect captured records at the application layer. Cleanup is disabled; ordinary disk/NAS storage is not immutable, and local holds are not Purview or Exchange Litigation Hold. Release requires an admin acknowledgement and reason; dual approval is not implemented.
- **User Management**: administrator creates accounts, assigns accessible customers and sidebar permissions. Use unique passwords (12+ characters). Backend enforces explicit supported operation permissions; some settings remain administrator-only. A read-only user cannot export; protected records require a separate permission. Test roles before granting access to real customer data.
- **Backup History & Reporting**: overview, history filters, generate CSV backup activity/failure/mailbox reports and history retention settings. Scheduled reports, email delivery, PDF/Excel and automatic history cleanup are not implemented.

## 6. Network access (optional, HTTPS required)

1. Change the default admin password locally first. Stop the app gracefully when no jobs are active.
2. Obtain a trusted TLS certificate and matching PEM private key for the server hostname. Restrict file permissions.
3. Run from PowerShell: `.\MG365Backup.exe -bind 0.0.0.0 -port 8443 -tls-cert C:\Secure\server.pem -tls-key C:\Secure\server-key.pem -no-browser`. Use the actual certificate and key paths. Prefer binding a specific LAN address.
4. Configure Windows Firewall to allow TCP 8443 from authorized LAN subnets only. Open `https://your-server-hostname:8443` from the authorized workstation. Never expose this service directly to the public internet; use a VPN. Do not bypass certificate warnings. Network server settings currently use command-line flags, not an in-app configuration switch.

## 7. Build locally (no GitHub Actions)

Windows x64 is the first supported test target. A Linux build is planned after Windows and live Microsoft 365 validation. The Go engine and embedded web UI are designed to be portable; Linux service and packaging are not yet supported.

Install Go 1.23 or later on a trusted development computer. Run `go test ./...`, `go vet ./...`, then `go build -trimpath -o MG365Backup.exe .` on x64 Windows, or cross-compile from Linux with `GOOS=windows GOARCH=amd64 CGO_ENABLED=0 go build -trimpath -o MG365Backup.exe .`. The UI is embedded; no Go installation is needed to run the compiled EXE. The portable ZIP includes the source.

## 8. Known limits and testing checklist

- Local tests verify full fallback, changed/deleted files, incremental and differential baselines, synthetic full with no source download, selected-file export from secondary, customer permissions, hold scope. Windows execution and live Entra/Graph access are unverified.
- No application-imposed file-size, total backup-size, resource-count, folder-depth or 24-hour job cap. Files use authenticated 1 MiB streaming encryption; previous encrypted files remain readable. Microsoft API limits, throttling and permissions, filesystem capacity, RAM for indexes, and network reliability still apply. Unsupported files, inaccessible resources and API errors can fail a resource; review every job, do not infer complete coverage. Large ZIP exports require temporary disk space and the browser may buffer downloads. Older 0.1 binaries cannot read new chunked blobs; back up state and repositories before upgrading.
- Exchange captures accessible message MIME and metadata, calendar/contact JSON and top-level folder metadata, not all recoverable items, online archives or native restore semantics. SharePoint captures files and list field JSON, not complete versions, ACLs or site fidelity. Teams captures selected channel messages, replies and accessible channel files; private chats, recordings beyond backed-up files, hosted content and complete fidelity are not guaranteed.
- No actual application screenshots in this package: browser capture was blocked by the execution environment. The running UI is embedded in the executable and source.
- No native Windows service/installer, scheduled report delivery, automatic retention cleanup, DPAPI key protection, immutable storage enforcement, quota or certificate renewal automation. Do not rely on this preview for compliance obligations.
- Before using real data: test on an authorized non-production tenant, confirm each resource, back up keys/state safely, run Full then Incremental, delete a test file, recover the earlier copy, disconnect tenant and recover offline, test a secondary repository outage and role isolation. Keep an independent backup during evaluation.

This preview is supplied for development and testing. Review repository license before redistributing.
