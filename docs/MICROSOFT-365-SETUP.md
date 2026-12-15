# MG365 Backup — Microsoft 365 illustrated setup

**Your Data. Your Backup. Your Control.**  
Powered By: MSAPGROUP LLC | Windows x64 v0.2 evaluation

This guide covers the commercial Microsoft 365 cloud. Use an authorized test tenant and a separate single-tenant app registration for each customer. Screens labeled OFFLINE GUIDE are screenshots of the actual v0.2 interface rendered with fictional data, not successful live Microsoft connections. Microsoft portal images below are official Microsoft Learn examples (internet access required; labels may vary by tenant and portal update).

## 1. Sign in and add a customer

Run `MG365Backup.exe` and open `http://localhost:8765`. Sign in as `admin` using the initial password `mg365backup`. Change the password promptly (mandatory within 48 hours). Click **Organizations**, enter the customer name and Microsoft 365 domain, then **Create and connect**. Select that organization in the customer selector.

![MG365 login](screenshots/01-login.png)
![Add customer](screenshots/02-add-customer.png)

## 2. Register an application in the customer's tenant

Open [Microsoft Entra admin center](https://entra.microsoft.com) and switch to the customer's directory. An administrator authorized to grant Microsoft Graph application permissions must approve the connection; use a Global Administrator or Privileged Role Administrator as appropriate.

Go to **Entra ID > App registrations > New registration** (some portal layouts show Identity > Applications). Name the app `MG365 Backup - Customer Name`. Choose **single tenant only** (older label: Accounts in this organizational directory only). Leave Redirect URI empty. Click **Register**.

![Microsoft example: App registrations](https://learn.microsoft.com/en-us/graph/tutorials/images/entra-portal-app-registrations.png)
![Microsoft example: Register an application](https://learn.microsoft.com/en-us/graph/images/quickstart-register-app/portal-02-app-reg-01.png)

## 3. Copy the correct IDs

From the new application's **Overview**, copy **Directory (tenant) ID** and **Application (client) ID**. Do not use Object ID. In MG365 Backup, open **Microsoft 365 Connections > 2. App registration**, paste both values into their matching fields, then **Save IDs**. The IDs shown below are fictional; do not copy them.

![Microsoft example: Overview IDs](https://learn.microsoft.com/en-us/graph/images/quickstart-register-app/portal-03-app-reg-02.png)
![MG365: enter IDs](screenshots/04-enter-ids.png)

## 4. Generate and upload the public certificate

Open **3. Certificate** in MG365 Backup. Click **Generate certificate**, then **Download public certificate**. Save the `.cer` file. In Entra, open the same application registration, then **Certificates & secrets > Certificates > Upload certificate**, choose the downloaded `.cer`, and click **Add**. Confirm it appears in the certificate list. The Microsoft illustration initially shows the Client secrets tab; switch to **Certificates** instead. Do not create a client secret for this build or share the private key. Do not regenerate a certificate after uploading it unless you also update Entra; the certificate is valid for one year.

![MG365 certificate](screenshots/05-certificate.png)
![Microsoft example: Certificates and secrets](https://learn.microsoft.com/en-us/graph/images/quickstart-register-app/portal-05-app-reg-04-credentials.png)

## 5. Add Microsoft Graph application permissions

In Entra select **API permissions > Add a permission > Microsoft Graph > Application permissions**. Choose only the permissions needed for the workloads you intend to back up, using the table below. Search each exact permission name and click **Add permissions**. Do not select Delegated permissions or use the unrelated permission shown checked in Microsoft's example image. The default delegated User.Read permission is not required by this app.

![Microsoft example: select Application permissions](https://learn.microsoft.com/en-us/graph/images/auth-v2/v2-application-permissions.png)
![MG365 permission instructions](screenshots/06-api-permissions.png)

| Workload | Graph application permissions in v0.2 |
|---|---|
| Connection test / user discovery | `User.Read.All` |
| Exchange Online email, calendars, contacts | `Mail.Read`, `Calendars.Read`, `Contacts.Read` |
| SharePoint | `Sites.Read.All`, `Files.Read.All` |
| OneDrive | `Files.Read.All` |
| Teams channels and accessible files | `Team.ReadBasic.All`, `Channel.ReadBasic.All`, `ChannelMessage.Read.All`, `Files.Read.All`, `Sites.Read.All` |

These are the proposed permissions for the implemented endpoints. Microsoft tenant configuration, licensing and resource restrictions can affect access. These tenant-wide permissions can grant broad access; get explicit customer approval. Selecting resources in MG365 Backup does not reduce the app's Entra permission scope. No write permissions are needed for local exports. Advanced mailbox export, private chats, full version/ACL fidelity, direct cloud restore and Microsoft-side litigation holds are not implemented in v0.2.

## 6. Grant administrator consent

Return to the **API permissions** page. An authorized administrator selects **Grant admin consent for [customer]**, reviews the tenant and permissions and confirms. Check every required Application permission displays Granted. The Microsoft screenshot is an example showing only User.Read.All, not the complete MG365 list.

![Microsoft example: Granted status](https://learn.microsoft.com/en-us/graph/tutorials/images/aad-configured-permissions.png)
![MG365 consent instructions](screenshots/07-admin-consent.png)

## 7. Test and select resources

In MG365 Backup choose **6. Connection test > Test connection**. The test checks token acquisition and user discovery only. A verified token is not proof that all workloads can be captured. Resolve any errors. Next choose **7. Resource discovery > Discover resources**; select or paste the IDs of authorized mailboxes, SharePoint sites, OneDrive users and Teams, one per line, and **Save resources**. Select each enabled workload. Include shared mailboxes explicitly. Start with a small known test set. Do not use the example.invalid identifiers.

![Connection test, not tested in this example](screenshots/08-test-connection.png)
![Select resources](screenshots/09-resource-discovery.png)

## 8. Configure storage and retention

Choose **Storage & Repositories**. Enter an existing absolute primary folder on the Windows server (for example `D:\MG365Backups`) and optional secondary path (for example `\\NAS01\Backup\ExampleCustomer`). Make sure the Windows account running the app has read/write access. For dedicated storage select its checkbox; shared storage uses separate customer subdirectories. Click **Test and save paths**. Keep the secondary on separate storage. Retention rules and local holds can be recorded, but automatic deletion is disabled in this preview.

![Storage configuration](screenshots/12-storage.png)

## 9. Run a full backup and verify recovery

Return to **9. Activate customer** or **Backup Jobs**. Choose **Full** and run the selected workloads. Review all results under **Backup History & Reporting**. Use **Backup File Explorer** to open a recovery point and export individual files or a ZIP. Open recovered files and compare with the source. Check a known email and attachment. Only after a successful backup and recovery test should you enable a schedule. The running app must remain open in v0.2; the native Windows service is not implemented.

![Activation checklist](screenshots/11-activate-customer.png)
![First full backup](screenshots/13-first-backup.png)

## Troubleshooting

| Problem | Check |
|---|---|
| Token rejected / invalid client | Correct customer tenant and application client IDs; uploaded public certificate matches the local private key; certificate not expired; server time correct. |
| 401 / 403 | Application permissions, granted admin consent, tenant access policies, resource configuration and licensing. Re-consent if permissions change. |
| Resource discovery empty | Verify the required discovery permissions, identifiers, and enabled workloads. |
| Storage test fails | Path exists; Windows account can write; UNC path is accessible; disk has free space. |
| Backup job fails | Read per-resource errors in job history. Do not interpret a successful token test as successful protection. |

Official references: [Register an app](https://learn.microsoft.com/en-us/graph/auth-register-app-v2), [Add credentials](https://learn.microsoft.com/en-us/entra/identity-platform/how-to-add-credentials), [App-only authentication](https://learn.microsoft.com/en-us/graph/auth-v2-service), [Admin consent](https://learn.microsoft.com/en-us/entra/identity/enterprise-apps/grant-admin-consent), [Permission reference](https://learn.microsoft.com/en-us/graph/permissions-reference). Microsoft portal examples are from Microsoft Learn's registration and app-only tutorials. No real customer credentials or data are present in the screenshot package.