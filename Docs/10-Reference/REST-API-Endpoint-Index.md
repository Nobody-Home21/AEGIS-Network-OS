# REST API: exhaustive UX7 route registry

**Source:** `src/control.rs`, the `Operation::from_route` method. This is a **route registry**; it is not an OpenAPI request/response schema. Routes without complete examples must be used through their dedicated topic guides or the GUI, after reviewing typed DTOs in `src/server.rs`.

| Method | API path | Authorized operation | Primary documentation |
|---|---|---|---|
| `POST` | `/api/auth/login` | `Login` | [Guide](../03-Administration/Authenticated-API.md) |
| `GET` | `/api/auth/status` | `AuthStatus` | [Guide](../03-Administration/Authenticated-API.md) |
| `POST` | `/api/auth/logout` | `Logout` | [Guide](../03-Administration/Authenticated-API.md) |
| `POST` | `/api/auth/password` | `ChangePassword` | [Guide](../03-Administration/Authenticated-API.md) |
| `GET` | `/api/status` | `Status` | [Guide](../03-Administration/Authenticated-API.md) |
| `GET` | `/api/dashboard` | `Dashboard` | [Guide](../03-Administration/Authenticated-API.md) |
| `GET` | `/api/system/installation` | `Installation` | [Guide](../03-Administration/Authenticated-API.md) |
| `POST` | `/api/system/power` | `SystemPower` | [Guide](../03-Administration/Authenticated-API.md) |
| `GET` | `/api/services` | `Services` | [Guide](../05-Services/Optional-Operational-Services.md) |
| `GET` | `/api/extensions` | `Extensions` | [Guide](../03-Administration/Authenticated-API.md) |
| `GET` | `/api/geo` | `Geo` | [Guide](../06-Firewall/Country-Geo-Policies.md) |
| `PUT` | `/api/geo` | `SetGeo` | [Guide](../06-Firewall/Country-Geo-Policies.md) |
| `POST` | `/api/geo/import` | `GeoImport` | [Guide](../06-Firewall/Country-Geo-Policies.md) |
| `POST` | `/api/geo/delete` | `GeoDelete` | [Guide](../06-Firewall/Country-Geo-Policies.md) |
| `GET` | `/api/qos` | `Qos` | [Guide](../06-Firewall/Queues-and-QoS.md) |
| `PUT` | `/api/qos` | `SetQos` | [Guide](../06-Firewall/Queues-and-QoS.md) |
| `GET` | `/api/utm` | `Utm` | [Guide](../07-Security-AI/Web-Protection-UTM-Proxy-Antivirus.md) |
| `PUT` | `/api/utm` | `SetUtm` | [Guide](../07-Security-AI/Web-Protection-UTM-Proxy-Antivirus.md) |
| `GET` | `/api/utm/ca` | `UtmCa` | [Guide](../07-Security-AI/Web-Protection-UTM-Proxy-Antivirus.md) |
| `POST` | `/api/utm/ca/generate` | `UtmCaGenerate` | [Guide](../07-Security-AI/Web-Protection-UTM-Proxy-Antivirus.md) |
| `POST` | `/api/utm/ca/import` | `UtmCaImport` | [Guide](../07-Security-AI/Web-Protection-UTM-Proxy-Antivirus.md) |
| `POST` | `/api/utm/signatures/update` | `UtmSignaturesUpdate` | [Guide](../07-Security-AI/Web-Protection-UTM-Proxy-Antivirus.md) |
| `GET` | `/api/advanced` | `Advanced` | [Guide](../05-Services/Optional-Operational-Services.md) |
| `PUT` | `/api/advanced` | `SetAdvanced` | [Guide](../05-Services/Optional-Operational-Services.md) |
| `POST` | `/api/advanced/secret` | `AdvancedSecret` | [Guide](../05-Services/Optional-Operational-Services.md) |
| `GET` | `/api/ssh` | `Ssh` | [Guide](../03-Administration/Authenticated-API.md) |
| `PUT` | `/api/ssh` | `SetSsh` | [Guide](../03-Administration/Authenticated-API.md) |
| `PUT` | `/api/services` | `SetServices` | [Guide](../05-Services/Optional-Operational-Services.md) |
| `PUT` | `/api/inspection` | `SetInspection` | [Guide](../03-Administration/Authenticated-API.md) |
| `GET` | `/api/network` | `Network` | [Guide](../04-Network/Interfaces-and-MAC-Override.md) |
| `PUT` | `/api/network` | `SetNetwork` | [Guide](../04-Network/Interfaces-and-MAC-Override.md) |
| `POST` | `/api/network/dhcp-client/action` | `DhcpClientAction` | [Guide](../04-Network/Interfaces-and-MAC-Override.md) |
| `POST` | `/api/network/offloads/inspect` | `InspectOffloads` | [Guide](../04-Network/Interfaces-and-MAC-Override.md) |
| `POST` | `/api/network/offloads/apply` | `ApplyOffload` | [Guide](../04-Network/Interfaces-and-MAC-Override.md) |
| `POST` | `/api/network/confirm` | `ConfirmNetwork` | [Guide](../04-Network/Interfaces-and-MAC-Override.md) |
| `POST` | `/api/network/rollback` | `RollbackNetwork` | [Guide](../04-Network/Interfaces-and-MAC-Override.md) |
| `GET` | `/api/snapshot` | `Snapshot` | [Guide](../03-Administration/Authenticated-API.md) |
| `GET` | `/api/policy` | `Policy` | [Guide](../06-Firewall/Firewall-Design-and-Policy-Basics.md) |
| `PUT` | `/api/policy` | `SetPolicy` | [Guide](../06-Firewall/Firewall-Design-and-Policy-Basics.md) |
| `POST` | `/api/policy/confirm` | `ConfirmPolicy` | [Guide](../06-Firewall/Firewall-Design-and-Policy-Basics.md) |
| `GET` | `/api/firewall` | `Firewall` | [Guide](../06-Firewall/Firewall-Design-and-Policy-Basics.md) |
| `GET` | `/api/connections` | `Connections` | [Guide](../03-Administration/Authenticated-API.md) |
| `POST` | `/api/evidence` | `IngestEvidence` | [Guide](../03-Administration/Authenticated-API.md) |
| `POST` | `/api/proposals` | `Propose` | [Guide](../03-Administration/Authenticated-API.md) |
| `POST` | `/api/autonomy/freeze` | `Freeze` | [Guide](../03-Administration/Authenticated-API.md) |
| `PUT` | `/api/providers` | `SetProviders` | [Guide](../07-Security-AI/AI-Providers-Models-and-Credential-Vault.md) |
| `GET` | `/api/providers/catalog` | `ProviderCatalog` | [Guide](../07-Security-AI/AI-Providers-Models-and-Credential-Vault.md) |
| `POST` | `/api/providers/probe` | `ProviderProbe` | [Guide](../07-Security-AI/AI-Providers-Models-and-Credential-Vault.md) |
| `GET` | `/api/providers/credentials` | `ProviderCredentials` | [Guide](../07-Security-AI/AI-Providers-Models-and-Credential-Vault.md) |
| `PUT` | `/api/providers/credentials` | `SetProviderCredential` | [Guide](../07-Security-AI/AI-Providers-Models-and-Credential-Vault.md) |
| `POST` | `/api/providers/credentials/remove` | `RemoveProviderCredential` | [Guide](../07-Security-AI/AI-Providers-Models-and-Credential-Vault.md) |
| `POST` | `/api/ai/analyze` | `Analyze` | [Guide](../07-Security-AI/AI-Providers-Models-and-Credential-Vault.md) |
| `GET` | `/api/audit` | `Audit` | [Guide](../08-Operations/Audit-Logging-and-Time.md) |
| `GET` | `/api/qualification` | `Qualification` | [Guide](../07-Security-AI/Behavioral-Intelligence-and-Qualification.md) |
| `GET` | `/api/qualification/corpus` | `QualificationCorpus` | [Guide](../07-Security-AI/Behavioral-Intelligence-and-Qualification.md) |
| `POST` | `/api/qualification/replay` | `QualificationReplay` | [Guide](../07-Security-AI/Behavioral-Intelligence-and-Qualification.md) |
| `POST` | `/api/qualification/run` | `QualificationRun` | [Guide](../07-Security-AI/Behavioral-Intelligence-and-Qualification.md) |
| `POST` | `/api/qualification/cancel` | `QualificationCancel` | [Guide](../07-Security-AI/Behavioral-Intelligence-and-Qualification.md) |
| `GET` | `/api/detection` | `Detection` | [Guide](../07-Security-AI/IPS-IDS-and-Detection-Rules.md) |
| `PUT` | `/api/detection/sources` | `DetectionSources` | [Guide](../07-Security-AI/IPS-IDS-and-Detection-Rules.md) |
| `POST` | `/api/detection/stage` | `DetectionStage` | [Guide](../07-Security-AI/IPS-IDS-and-Detection-Rules.md) |
| `POST` | `/api/detection/activate` | `DetectionActivate` | [Guide](../07-Security-AI/IPS-IDS-and-Detection-Rules.md) |
| `POST` | `/api/detection/rollback` | `DetectionRollback` | [Guide](../07-Security-AI/IPS-IDS-and-Detection-Rules.md) |
| `POST` | `/api/detection/fetch` | `DetectionFetch` | [Guide](../07-Security-AI/IPS-IDS-and-Detection-Rules.md) |
| `POST` | `/api/detection/sensor` | `DetectionSensor` | [Guide](../07-Security-AI/IPS-IDS-and-Detection-Rules.md) |
| `GET` | `/api/updates` | `Updates` | [Guide](../08-Operations/Signed-Updates-and-Rollback.md) |
| `POST` | `/api/updates/upload` | `UpdateUpload` | [Guide](../08-Operations/Signed-Updates-and-Rollback.md) |
| `POST` | `/api/updates/chunk` | `UpdateChunk` | [Guide](../08-Operations/Signed-Updates-and-Rollback.md) |
| `POST` | `/api/updates/download` | `UpdateDownload` | [Guide](../08-Operations/Signed-Updates-and-Rollback.md) |
| `POST` | `/api/updates/delete` | `UpdateDelete` | [Guide](../08-Operations/Signed-Updates-and-Rollback.md) |
| `POST` | `/api/updates/stage` | `UpdateStage` | [Guide](../08-Operations/Signed-Updates-and-Rollback.md) |
| `POST` | `/api/updates/arm` | `UpdateArm` | [Guide](../08-Operations/Signed-Updates-and-Rollback.md) |
| `POST` | `/api/updates/cancel` | `UpdateCancel` | [Guide](../08-Operations/Signed-Updates-and-Rollback.md) |
| `GET` | `/api/backup/vault` | `BackupVaultList` | [Guide](../08-Operations/Backups-and-Recovery.md) |
| `POST` | `/api/backup/vault/save` | `BackupVaultSave` | [Guide](../08-Operations/Backups-and-Recovery.md) |
| `POST` | `/api/backup/vault/download` | `BackupVaultDownload` | [Guide](../08-Operations/Backups-and-Recovery.md) |
| `POST` | `/api/backup/vault/delete` | `BackupVaultDelete` | [Guide](../08-Operations/Backups-and-Recovery.md) |
| `POST` | `/api/backup/export` | `BackupExport` | [Guide](../08-Operations/Backups-and-Recovery.md) |
| `POST` | `/api/backup/inspect` | `BackupInspect` | [Guide](../08-Operations/Backups-and-Recovery.md) |
| `POST` | `/api/backup/restore` | `BackupRestore` | [Guide](../08-Operations/Backups-and-Recovery.md) |
| `POST` | `/api/backup/commit` | `BackupCommit` | [Guide](../08-Operations/Backups-and-Recovery.md) |
| `POST` | `/api/backup/cancel` | `BackupCancel` | [Guide](../08-Operations/Backups-and-Recovery.md) |

The additional **dynamic action** route is defined by the same control enum:
| `POST` | `/api/actions/{id}/{action}` | `Activate`, `Withdraw` or `Feedback` (validated `{id}` and `{action}`) | [Autonomous response](../07-Security-AI/Autonomous-Response-and-Approval.md) |

### Safe request template
```sh
curl --fail-with-body --cacert /path/to/trusted-ca.pem \
  -H "Authorization: Bearer $AEGIS_TOKEN" \
  "https://192.168.50.1:8443/api/network"
```

Use a corresponding guide for JSON body structure; **do not** substitute arbitrary keys, query strings or unverified tokens. `GET` does not alter state; `PUT` and `POST` may. Revisions, permissions and pending confirmation gates still apply.

---

**UX7 implementation references:** `src/control.rs`, `src/server.rs`, `src/frontend.rs`.
