-- V7: Shared foundations for Threat Hunting (Phase 8) and Detection Engineering (Phase 9).
--   1. telemetry_events: the event store hunts and detection rules query. Until real integrations exist (Phase 11)
--      it holds SYNTHETIC events only, which the CHECK on `simulated` enforces.
--   2. A subset of the MITRE ATT&CK(R) Enterprise matrix (tactics, techniques, sub-techniques) as reference data,
--      used to map hunts and detection rules and to compute coverage. Platform-wide, not per tenant.
--   3. Permissions for hunting and detection engineering.
-- V1–V6 are never edited.

-- ---------------------------------------------------------------------------
-- Telemetry (synthetic)
-- ---------------------------------------------------------------------------
CREATE TABLE telemetry_events (
    id               UUID          PRIMARY KEY DEFAULT gen_random_uuid(),
    tenant_id        UUID          NOT NULL REFERENCES tenants (id),
    occurred_at      TIMESTAMPTZ   NOT NULL,
    ingested_at      TIMESTAMPTZ   NOT NULL DEFAULT now(),
    event_type       VARCHAR(20)   NOT NULL,
    sensor           VARCHAR(50)   NOT NULL,
    action           VARCHAR(10),
    host_name        VARCHAR(253),
    user_name        VARCHAR(254),
    source_ip        INET,
    destination_ip   INET,
    destination_port INTEGER,
    protocol         VARCHAR(10),
    bytes_out        BIGINT,
    process_name     VARCHAR(260),
    command_line     VARCHAR(4000),
    parent_process   VARCHAR(260),
    file_path        VARCHAR(1024),
    file_hash        VARCHAR(128),
    dns_query        VARCHAR(253),
    auth_outcome     VARCHAR(10),
    auth_method      VARCHAR(20),
    simulated        BOOLEAN       NOT NULL DEFAULT TRUE,

    CONSTRAINT uq_telemetry_events_tenant_id UNIQUE (tenant_id, id),
    CONSTRAINT ck_telemetry_events_type
        CHECK (event_type IN ('PROCESS', 'NETWORK', 'DNS', 'AUTHENTICATION', 'FILE')),
    CONSTRAINT ck_telemetry_events_action  CHECK (action IS NULL OR action IN ('ALLOWED', 'BLOCKED')),
    CONSTRAINT ck_telemetry_events_outcome CHECK (auth_outcome IS NULL OR auth_outcome IN ('SUCCESS', 'FAILURE')),
    CONSTRAINT ck_telemetry_events_port    CHECK (destination_port IS NULL OR destination_port BETWEEN 0 AND 65535),
    CONSTRAINT ck_telemetry_events_bytes   CHECK (bytes_out IS NULL OR bytes_out >= 0),
    -- Synthetic data only until authorised integrations replace the generator (Phase 11 drops this check).
    CONSTRAINT ck_telemetry_events_simulated CHECK (simulated)
);
CREATE INDEX ix_telemetry_events_tenant_time      ON telemetry_events (tenant_id, occurred_at DESC);
CREATE INDEX ix_telemetry_events_tenant_type_time ON telemetry_events (tenant_id, event_type, occurred_at DESC);

-- ---------------------------------------------------------------------------
-- MITRE ATT&CK(R) reference data: a subset of the Enterprise matrix (v15 identifiers and names).
-- ATT&CK is a registered trademark of The MITRE Corporation, used under the ATT&CK terms of use.
-- ---------------------------------------------------------------------------
CREATE TABLE attack_tactics (
    id            VARCHAR(6)   PRIMARY KEY,
    name          VARCHAR(100) NOT NULL,
    display_order SMALLINT     NOT NULL,

    CONSTRAINT uq_attack_tactics_order UNIQUE (display_order),
    CONSTRAINT ck_attack_tactics_id    CHECK (id ~ '^TA[0-9]{4}$')
);

CREATE TABLE attack_techniques (
    id        VARCHAR(9)   PRIMARY KEY,
    name      VARCHAR(150) NOT NULL,
    parent_id VARCHAR(9)   REFERENCES attack_techniques (id),

    CONSTRAINT ck_attack_techniques_id     CHECK (id ~ '^T[0-9]{4}(\.[0-9]{3})?$'),
    -- Sub-techniques (T1059.001) always have their technique (T1059) as parent; techniques have none.
    CONSTRAINT ck_attack_techniques_parent CHECK (
        (parent_id IS NULL) = (position('.' IN id) = 0)
        AND (parent_id IS NULL OR parent_id = split_part(id, '.', 1)))
);

CREATE TABLE attack_technique_tactics (
    technique_id VARCHAR(9) NOT NULL REFERENCES attack_techniques (id),
    tactic_id    VARCHAR(6) NOT NULL REFERENCES attack_tactics (id),
    PRIMARY KEY (technique_id, tactic_id)
);
CREATE INDEX ix_attack_technique_tactics_tactic ON attack_technique_tactics (tactic_id);

INSERT INTO attack_tactics (id, name, display_order) VALUES
    ('TA0043', 'Reconnaissance', 1),
    ('TA0042', 'Resource Development', 2),
    ('TA0001', 'Initial Access', 3),
    ('TA0002', 'Execution', 4),
    ('TA0003', 'Persistence', 5),
    ('TA0004', 'Privilege Escalation', 6),
    ('TA0005', 'Defense Evasion', 7),
    ('TA0006', 'Credential Access', 8),
    ('TA0007', 'Discovery', 9),
    ('TA0008', 'Lateral Movement', 10),
    ('TA0009', 'Collection', 11),
    ('TA0011', 'Command and Control', 12),
    ('TA0010', 'Exfiltration', 13),
    ('TA0040', 'Impact', 14);

-- Techniques first (parent_id NULL), then sub-techniques.
INSERT INTO attack_techniques (id, name) VALUES
    ('T1595', 'Active Scanning'),
    ('T1592', 'Gather Victim Host Information'),
    ('T1598', 'Phishing for Information'),
    ('T1583', 'Acquire Infrastructure'),
    ('T1588', 'Obtain Capabilities'),
    ('T1608', 'Stage Capabilities'),
    ('T1566', 'Phishing'),
    ('T1190', 'Exploit Public-Facing Application'),
    ('T1078', 'Valid Accounts'),
    ('T1133', 'External Remote Services'),
    ('T1189', 'Drive-by Compromise'),
    ('T1059', 'Command and Scripting Interpreter'),
    ('T1204', 'User Execution'),
    ('T1047', 'Windows Management Instrumentation'),
    ('T1053', 'Scheduled Task/Job'),
    ('T1547', 'Boot or Logon Autostart Execution'),
    ('T1136', 'Create Account'),
    ('T1543', 'Create or Modify System Process'),
    ('T1098', 'Account Manipulation'),
    ('T1068', 'Exploitation for Privilege Escalation'),
    ('T1548', 'Abuse Elevation Control Mechanism'),
    ('T1055', 'Process Injection'),
    ('T1027', 'Obfuscated Files or Information'),
    ('T1070', 'Indicator Removal'),
    ('T1218', 'System Binary Proxy Execution'),
    ('T1562', 'Impair Defenses'),
    ('T1036', 'Masquerading'),
    ('T1110', 'Brute Force'),
    ('T1003', 'OS Credential Dumping'),
    ('T1621', 'Multi-Factor Authentication Request Generation'),
    ('T1555', 'Credentials from Password Stores'),
    ('T1558', 'Steal or Forge Kerberos Tickets'),
    ('T1087', 'Account Discovery'),
    ('T1018', 'Remote System Discovery'),
    ('T1046', 'Network Service Discovery'),
    ('T1082', 'System Information Discovery'),
    ('T1069', 'Permission Groups Discovery'),
    ('T1016', 'System Network Configuration Discovery'),
    ('T1021', 'Remote Services'),
    ('T1570', 'Lateral Tool Transfer'),
    ('T1550', 'Use Alternate Authentication Material'),
    ('T1560', 'Archive Collected Data'),
    ('T1005', 'Data from Local System'),
    ('T1114', 'Email Collection'),
    ('T1113', 'Screen Capture'),
    ('T1071', 'Application Layer Protocol'),
    ('T1573', 'Encrypted Channel'),
    ('T1105', 'Ingress Tool Transfer'),
    ('T1568', 'Dynamic Resolution'),
    ('T1572', 'Protocol Tunneling'),
    ('T1041', 'Exfiltration Over C2 Channel'),
    ('T1048', 'Exfiltration Over Alternative Protocol'),
    ('T1567', 'Exfiltration Over Web Service'),
    ('T1030', 'Data Transfer Size Limits'),
    ('T1486', 'Data Encrypted for Impact'),
    ('T1490', 'Inhibit System Recovery'),
    ('T1489', 'Service Stop'),
    ('T1485', 'Data Destruction'),
    ('T1531', 'Account Access Removal');

INSERT INTO attack_techniques (id, name, parent_id) VALUES
    ('T1566.001', 'Spearphishing Attachment', 'T1566'),
    ('T1566.002', 'Spearphishing Link', 'T1566'),
    ('T1059.001', 'PowerShell', 'T1059'),
    ('T1059.003', 'Windows Command Shell', 'T1059'),
    ('T1204.002', 'Malicious File', 'T1204'),
    ('T1053.005', 'Scheduled Task', 'T1053'),
    ('T1547.001', 'Registry Run Keys / Startup Folder', 'T1547'),
    ('T1543.003', 'Windows Service', 'T1543'),
    ('T1548.002', 'Bypass User Account Control', 'T1548'),
    ('T1070.001', 'Clear Windows Event Logs', 'T1070'),
    ('T1218.011', 'Rundll32', 'T1218'),
    ('T1562.001', 'Disable or Modify Tools', 'T1562'),
    ('T1110.001', 'Password Guessing', 'T1110'),
    ('T1110.003', 'Password Spraying', 'T1110'),
    ('T1003.001', 'LSASS Memory', 'T1003'),
    ('T1558.003', 'Kerberoasting', 'T1558'),
    ('T1021.001', 'Remote Desktop Protocol', 'T1021'),
    ('T1021.002', 'SMB/Windows Admin Shares', 'T1021'),
    ('T1550.002', 'Pass the Hash', 'T1550'),
    ('T1071.001', 'Web Protocols', 'T1071'),
    ('T1071.004', 'DNS', 'T1071'),
    ('T1568.002', 'Domain Generation Algorithms', 'T1568'),
    ('T1567.002', 'Exfiltration to Cloud Storage', 'T1567');

INSERT INTO attack_technique_tactics (technique_id, tactic_id) VALUES
    ('T1595', 'TA0043'), ('T1592', 'TA0043'), ('T1598', 'TA0043'),
    ('T1583', 'TA0042'), ('T1588', 'TA0042'), ('T1608', 'TA0042'),
    ('T1566', 'TA0001'), ('T1190', 'TA0001'), ('T1189', 'TA0001'),
    ('T1078', 'TA0001'), ('T1078', 'TA0003'), ('T1078', 'TA0004'), ('T1078', 'TA0005'),
    ('T1133', 'TA0001'), ('T1133', 'TA0003'),
    ('T1059', 'TA0002'), ('T1204', 'TA0002'), ('T1047', 'TA0002'),
    ('T1053', 'TA0002'), ('T1053', 'TA0003'), ('T1053', 'TA0004'),
    ('T1547', 'TA0003'), ('T1547', 'TA0004'),
    ('T1136', 'TA0003'),
    ('T1543', 'TA0003'), ('T1543', 'TA0004'),
    ('T1098', 'TA0003'), ('T1098', 'TA0004'),
    ('T1068', 'TA0004'),
    ('T1548', 'TA0004'), ('T1548', 'TA0005'),
    ('T1055', 'TA0004'), ('T1055', 'TA0005'),
    ('T1027', 'TA0005'), ('T1070', 'TA0005'), ('T1218', 'TA0005'), ('T1562', 'TA0005'), ('T1036', 'TA0005'),
    ('T1550', 'TA0005'), ('T1550', 'TA0008'),
    ('T1110', 'TA0006'), ('T1003', 'TA0006'), ('T1621', 'TA0006'), ('T1555', 'TA0006'), ('T1558', 'TA0006'),
    ('T1087', 'TA0007'), ('T1018', 'TA0007'), ('T1046', 'TA0007'), ('T1082', 'TA0007'), ('T1069', 'TA0007'),
    ('T1016', 'TA0007'),
    ('T1021', 'TA0008'), ('T1570', 'TA0008'),
    ('T1560', 'TA0009'), ('T1005', 'TA0009'), ('T1114', 'TA0009'), ('T1113', 'TA0009'),
    ('T1071', 'TA0011'), ('T1573', 'TA0011'), ('T1105', 'TA0011'), ('T1568', 'TA0011'), ('T1572', 'TA0011'),
    ('T1041', 'TA0010'), ('T1048', 'TA0010'), ('T1567', 'TA0010'), ('T1030', 'TA0010'),
    ('T1486', 'TA0040'), ('T1490', 'TA0040'), ('T1489', 'TA0040'), ('T1485', 'TA0040'), ('T1531', 'TA0040');

-- Sub-techniques belong to the same tactics as their technique.
INSERT INTO attack_technique_tactics (technique_id, tactic_id)
SELECT s.id, tt.tactic_id
  FROM attack_techniques s
  JOIN attack_technique_tactics tt ON tt.technique_id = s.parent_id
 WHERE s.parent_id IS NOT NULL;

-- ---------------------------------------------------------------------------
-- Permissions
--   hunts.read         view hunts, runs and the hunting dashboard
--   hunts.manage       create and run hunts, query telemetry, link and raise alerts from findings
--   detections.read    view detection rules, versions, tests and ATT&CK coverage
--   detections.manage  author, version and test detection rules (deploying needs detections.deploy, from V2)
-- ---------------------------------------------------------------------------
INSERT INTO permissions (code, description) VALUES
    ('hunts.read',        'View threat hunts, their runs and the hunting dashboard'),
    ('hunts.manage',      'Create and run threat hunts, query telemetry and act on findings'),
    ('detections.read',   'View detection rules, versions, tests and ATT&CK coverage'),
    ('detections.manage', 'Author, version and test detection rules');

INSERT INTO role_permissions (role_id, permission_id)
SELECT r.id, p.id
FROM (VALUES
    ('PLATFORM_OWNER', 'hunts.read'), ('PLATFORM_OWNER', 'hunts.manage'),
    ('PLATFORM_OWNER', 'detections.read'), ('PLATFORM_OWNER', 'detections.manage'),
    ('SOC_MANAGER', 'hunts.read'), ('SOC_MANAGER', 'hunts.manage'), ('SOC_MANAGER', 'detections.read'),
    ('TIER2_RESPONDER', 'hunts.read'), ('TIER2_RESPONDER', 'detections.read'),
    ('THREAT_HUNTER', 'hunts.read'), ('THREAT_HUNTER', 'hunts.manage'),
    ('THREAT_HUNTER', 'detections.read'), ('THREAT_HUNTER', 'detections.manage'),
    ('DETECTION_ENGINEER', 'hunts.read'), ('DETECTION_ENGINEER', 'detections.read'),
    ('DETECTION_ENGINEER', 'detections.manage'),
    ('THREAT_INTEL_ANALYST', 'hunts.read'), ('THREAT_INTEL_ANALYST', 'detections.read'),
    ('AUDITOR', 'hunts.read'), ('AUDITOR', 'detections.read')
) AS m (role_code, permission_code)
JOIN roles r       ON r.code = m.role_code
JOIN permissions p ON p.code = m.permission_code;
