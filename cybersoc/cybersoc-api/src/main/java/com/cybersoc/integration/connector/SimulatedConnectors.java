package com.cybersoc.integration.connector;

import com.cybersoc.telemetry.TelemetryDtos.NewEvent;
import com.cybersoc.telemetry.query.TelemetryField;
import java.time.Instant;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.concurrent.ThreadLocalRandom;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;

/**
 * The connector catalog: SIMULATED SIEM, EDR, firewall, identity provider, e-mail gateway, threat-intelligence and
 * log-source connectors. None of them opens a network connection. Values in samples use documentation ranges
 * (RFC 5737 addresses, .example domains).
 */
@Configuration
public class SimulatedConnectors {

    static final List<String> HOSTS = List.of("fin-ws-042", "fin-ws-017", "eng-ws-101", "eng-ws-115", "hr-ws-008",
            "srv-web-01", "srv-db-01", "dc-01");
    static final List<String> USERS = List.of("corp\\j.alvarez", "corp\\m.chen", "corp\\s.patel", "corp\\a.okafor",
            "corp\\l.novak", "corp\\svc-backup");

    @Bean
    Connector simSiem() { return new Siem(); }

    @Bean
    Connector simEdr() { return new Edr(); }

    @Bean
    Connector simFirewall() { return new Firewall(); }

    @Bean
    Connector simIdp() { return new IdentityProvider(); }

    @Bean
    Connector simEmail() { return new EmailGateway(); }

    @Bean
    Connector simThreatIntel() { return new ThreatIntelFeed(); }

    @Bean
    Connector simLogSource() { return new LogSource(); }

    // ---- helpers -----------------------------------------------------------------------

    static <T> T pick(List<T> values) {
        return values.get(ThreadLocalRandom.current().nextInt(values.size()));
    }

    static String internalIp() {
        ThreadLocalRandom r = ThreadLocalRandom.current();
        return "10.20." + r.nextInt(4) + "." + (10 + r.nextInt(200));
    }

    static Map<String, Object> record(Object... kv) {
        Map<String, Object> map = new HashMap<>();
        for (int i = 0; i + 1 < kv.length; i += 2) {
            if (kv[i + 1] != null) {
                map.put((String) kv[i], kv[i + 1]);
            }
        }
        return map;
    }

    static Map<String, Object> alert(Instant now, String title, String severity, String srcIp, String dstIp) {
        return record("kind", "alert", "timestamp", now.toString(), "title", title, "severity", severity,
                "srcIp", srcIp, "dstIp", dstIp, "description", "SIMULATED alert from the connector runtime.");
    }

    static String severity() {
        double roll = ThreadLocalRandom.current().nextDouble();
        return roll < 0.07 ? "CRITICAL" : roll < 0.27 ? "HIGH" : roll < 0.67 ? "MEDIUM" : "LOW";
    }

    static NewEvent event(Instant at, String type, String sensor) {
        return new NewEvent(at, type, sensor, null, null, null, null, null, null, null, null, null, null, null, null,
                null, null, null, null);
    }

    // ---- SIEM ---------------------------------------------------------------------------

    /** Forwards correlated alerts. Alerts only. */
    static final class Siem extends SimulatedConnector {
        static final List<String> TITLES = List.of("Multiple failed login attempts detected",
                "Privileged account used outside business hours", "Impossible travel sign-in",
                "Security group opened to the internet", "Lateral movement over SMB");

        @Override public String type() { return "SIM_SIEM"; }
        @Override public String category() { return "SIEM"; }
        @Override public String displayName() { return "SIEM (simulated)"; }
        @Override public String description() { return "Receives correlated alerts from a SIEM. SIMULATED: no SIEM is contacted."; }
        @Override protected String sensor() { return "SIM-SIEM"; }
        @Override protected List<ConfigField> ownFields() {
            return List.of(ConfigField.text("index", "Alert index", true, "soc-alerts", "Index of notable events"));
        }
        @Override public List<ActionDefinition> actions() { return List.of(); }

        @Override
        protected MappedRecord mapEvent(Map<String, Object> raw, Instant now) {
            throw new IllegalArgumentException("this connector accepts alerts only (\"kind\": \"alert\")");
        }

        @Override
        public List<Map<String, Object>> sample(ConnectorContext context, Instant now) {
            return ThreadLocalRandom.current().nextDouble() < 0.3
                    ? List.of(alert(now, pick(TITLES), severity(), internalIp(), "198.51.100." + (1 + ThreadLocalRandom.current().nextInt(50))))
                    : List.of();
        }
    }

    // ---- EDR ----------------------------------------------------------------------------

    /** Process telemetry and host containment. */
    static final class Edr extends SimulatedConnector {
        static final List<String[]> PROCESSES = List.of(
                new String[] {"chrome.exe", "explorer.exe", "\"C:\\Program Files\\Google\\Chrome\\chrome.exe\""},
                new String[] {"outlook.exe", "explorer.exe", "\"C:\\Program Files\\Microsoft Office\\OUTLOOK.EXE\""},
                new String[] {"svchost.exe", "services.exe", "C:\\Windows\\system32\\svchost.exe -k netsvcs"},
                new String[] {"powershell.exe", "explorer.exe", "powershell.exe -File C:\\Scripts\\inventory.ps1"});

        @Override public String type() { return "SIM_EDR"; }
        @Override public String category() { return "EDR"; }
        @Override public String displayName() { return "Endpoint detection and response (simulated)"; }
        @Override public String description() { return "Process events from endpoints and host containment. SIMULATED: no endpoint is changed."; }
        @Override protected String sensor() { return "SIM-EDR"; }
        @Override protected List<ConfigField> ownFields() {
            return List.of(ConfigField.text("tenantName", "EDR tenant", true, "corp", "Tenant in the EDR console"));
        }

        @Override
        public List<ActionDefinition> actions() {
            return List.of(
                    new ActionDefinition("isolate_host", "Isolate host", "Cut a host off the network except the EDR channel",
                            List.of(new ActionParam("host", "Host name", "HOST", true)), ActionSafety.SET_STATE),
                    new ActionDefinition("release_host", "Release host", "Undo a host isolation",
                            List.of(new ActionParam("host", "Host name", "HOST", true)), ActionSafety.SET_STATE),
                    new ActionDefinition("kill_process", "Kill process", "Terminate a process on a host",
                            List.of(new ActionParam("host", "Host name", "HOST", true),
                                    new ActionParam("process", "Process name", "TEXT", true)), ActionSafety.ONE_SHOT));
        }

        @Override
        protected MappedRecord mapEvent(Map<String, Object> raw, Instant now) {
            NewEvent e = new NewEvent(timestamp(raw, "timestamp", now), "PROCESS", sensor(), null,
                    lower(limit(required(raw, "device"), 253)), limit(text(raw, "account"), 254), null, null, null, null,
                    null, lower(limit(required(raw, "image"), 260)), limit(text(raw, "commandLine"), 4000),
                    lower(limit(text(raw, "parentImage"), 260)), limit(text(raw, "path"), 1024),
                    lower(limit(text(raw, "sha256"), 128)), null, null, null);
            return new EventRecord(e);
        }

        @Override
        public List<Map<String, Object>> sample(ConnectorContext context, Instant now) {
            List<Map<String, Object>> records = new ArrayList<>();
            ThreadLocalRandom r = ThreadLocalRandom.current();
            for (int i = 0, n = 1 + r.nextInt(2); i < n; i++) {
                String[] p = pick(PROCESSES);
                records.add(record("timestamp", now.minusSeconds(r.nextInt(10)).toString(), "device", pick(HOSTS),
                        "account", pick(USERS), "image", p[0], "parentImage", p[1], "commandLine", p[2]));
            }
            double roll = r.nextDouble();
            if (roll < 0.04) {
                records.add(record("timestamp", now.toString(), "device", pick(HOSTS.subList(0, 5)), "account", pick(USERS),
                        "image", "powershell.exe", "parentImage", "winword.exe",
                        "commandLine", "powershell.exe -NoProfile -WindowStyle Hidden -EncodedCommand SQBFAFgAIAAoAE4AZQB3AA=="));
            } else if (roll < 0.12) {
                records.add(alert(now, pick(List.of("Suspicious PowerShell execution", "Credential dumping tool detected",
                        "Unsigned binary executed from temp directory")), severity(), internalIp(), null));
            }
            return records;
        }
    }

    // ---- Firewall ----------------------------------------------------------------------

    /** Connection logs and IP blocking. */
    static final class Firewall extends SimulatedConnector {
        @Override public String type() { return "SIM_FIREWALL"; }
        @Override public String category() { return "FIREWALL"; }
        @Override public String displayName() { return "Next-generation firewall (simulated)"; }
        @Override public String description() { return "Connection logs and address blocking. SIMULATED: no rule is pushed to a firewall."; }
        @Override protected String sensor() { return "SIM-Firewall"; }
        @Override protected List<ConfigField> ownFields() {
            return List.of(ConfigField.text("policyName", "Block policy", true, "soc-quarantine", "Address group for blocks"));
        }

        @Override
        public List<ActionDefinition> actions() {
            return List.of(
                    new ActionDefinition("block_ip", "Block IP address", "Add an address to the block policy",
                            List.of(new ActionParam("ip", "IP address", "IP", true)), ActionSafety.SET_STATE),
                    new ActionDefinition("unblock_ip", "Unblock IP address", "Remove an address from the block policy",
                            List.of(new ActionParam("ip", "IP address", "IP", true)), ActionSafety.SET_STATE));
        }

        @Override
        protected MappedRecord mapEvent(Map<String, Object> raw, Instant now) {
            String verdict = lower(text(raw, "verdict"));
            String action = verdict == null ? null : switch (verdict) {
                case "allow", "allowed", "accept" -> "ALLOWED";
                case "deny", "denied", "drop", "block", "blocked" -> "BLOCKED";
                default -> throw new IllegalArgumentException("verdict must be allow or deny");
            };
            NewEvent e = new NewEvent(timestamp(raw, "timestamp", now), "NETWORK", sensor(), action,
                    lower(limit(text(raw, "device"), 253)), null, ip(required(raw, "src")), ip(required(raw, "dst")),
                    port(raw, "dport"), limit(text(raw, "proto"), 10), bytes(raw, "bytes"), lower(limit(text(raw, "app"), 260)),
                    null, null, null, null, null, null, null);
            return new EventRecord(e);
        }

        @Override
        public List<Map<String, Object>> sample(ConnectorContext context, Instant now) {
            ThreadLocalRandom r = ThreadLocalRandom.current();
            List<Map<String, Object>> records = new ArrayList<>();
            records.add(record("timestamp", now.toString(), "device", pick(HOSTS), "src", internalIp(),
                    "dst", "198.51.100." + (1 + r.nextInt(20)), "dport", 443, "proto", "TCP", "bytes", 2000 + r.nextInt(80_000),
                    "verdict", "allow"));
            if (r.nextDouble() < 0.06) {
                records.add(record("timestamp", now.toString(), "device", "fin-ws-042", "src", "10.20.1.42",
                        "dst", "203.0.113.45", "dport", 443, "proto", "TCP", "bytes", 1200 + r.nextInt(300),
                        "verdict", "allow", "app", "updater.exe"));
            }
            if (r.nextDouble() < 0.08) {
                records.add(alert(now, pick(List.of("Outbound connection to known malicious IP", "Port scan detected from external host")),
                        severity(), internalIp(), "203.0.113." + (100 + r.nextInt(50))));
            }
            return records;
        }
    }

    // ---- Identity provider ----------------------------------------------------------------

    /** Sign-in logs and account actions. */
    static final class IdentityProvider extends SimulatedConnector {
        @Override public String type() { return "SIM_IDP"; }
        @Override public String category() { return "IDENTITY"; }
        @Override public String displayName() { return "Identity provider (simulated)"; }
        @Override public String description() { return "Sign-in logs and account actions. SIMULATED: no account is changed."; }
        @Override protected String sensor() { return "SIM-IdP"; }
        @Override protected List<ConfigField> ownFields() {
            return List.of(ConfigField.text("domain", "Directory domain", true, "corp.example", "Domain of the accounts"));
        }

        @Override
        public List<ActionDefinition> actions() {
            return List.of(
                    new ActionDefinition("disable_account", "Disable account", "Block sign-ins for an account",
                            List.of(new ActionParam("user", "Account", "USER", true)), ActionSafety.SET_STATE),
                    new ActionDefinition("revoke_sessions", "Revoke sessions", "Sign an account out everywhere",
                            List.of(new ActionParam("user", "Account", "USER", true)), ActionSafety.ONE_SHOT));
        }

        @Override
        protected MappedRecord mapEvent(Map<String, Object> raw, Instant now) {
            String result = lower(required(raw, "result"));
            String outcome = switch (result) {
                case "success", "succeeded" -> "SUCCESS";
                case "failure", "failed" -> "FAILURE";
                default -> throw new IllegalArgumentException("result must be success or failure");
            };
            NewEvent e = new NewEvent(timestamp(raw, "timestamp", now), "AUTHENTICATION", sensor(), null,
                    lower(limit(text(raw, "host"), 253)), limit(required(raw, "user"), 254), optionalIp(raw, "clientIp"), null,
                    null, null, null, null, null, null, null, null, null, outcome,
                    limit(text(raw, "method") == null ? null : text(raw, "method").toUpperCase(Locale.ROOT), 20));
            return new EventRecord(e);
        }

        @Override
        public List<Map<String, Object>> sample(ConnectorContext context, Instant now) {
            ThreadLocalRandom r = ThreadLocalRandom.current();
            List<Map<String, Object>> records = new ArrayList<>();
            records.add(record("timestamp", now.toString(), "host", "dc-01", "user", pick(USERS), "clientIp", internalIp(),
                    "result", r.nextInt(10) == 0 ? "failure" : "success", "method", r.nextBoolean() ? "kerberos" : "password"));
            if (r.nextDouble() < 0.02) {
                String attacker = "203.0.113." + (100 + r.nextInt(50));
                for (int i = 0; i < 12; i++) {
                    records.add(record("timestamp", now.minusSeconds(i * 4L).toString(), "host", "dc-01",
                            "user", "corp\\user" + (100 + i), "clientIp", attacker, "result", "failure", "method", "password"));
                }
            }
            if (r.nextDouble() < 0.05) {
                records.add(alert(now, pick(List.of("Impossible travel sign-in", "MFA fatigue attack suspected")), severity(),
                        "203.0.113." + (100 + r.nextInt(50)), null));
            }
            return records;
        }
    }

    // ---- E-mail gateway ----------------------------------------------------------------

    /** Phishing alerts and message quarantine. Alerts only. */
    static final class EmailGateway extends SimulatedConnector {
        @Override public String type() { return "SIM_EMAIL"; }
        @Override public String category() { return "EMAIL"; }
        @Override public String displayName() { return "E-mail security gateway (simulated)"; }
        @Override public String description() { return "Phishing alerts and sender quarantine. SIMULATED: no mailbox is touched."; }
        @Override protected String sensor() { return "SIM-Email"; }

        @Override
        public List<ActionDefinition> actions() {
            return List.of(new ActionDefinition("quarantine_sender", "Quarantine sender",
                    "Move every message from a sender to quarantine", List.of(new ActionParam("sender", "Sender address", "TEXT", true)), ActionSafety.ONE_SHOT));
        }

        @Override
        protected MappedRecord mapEvent(Map<String, Object> raw, Instant now) {
            throw new IllegalArgumentException("this connector accepts alerts only (\"kind\": \"alert\")");
        }

        @Override
        public List<Map<String, Object>> sample(ConnectorContext context, Instant now) {
            return ThreadLocalRandom.current().nextDouble() < 0.06
                    ? List.of(alert(now, pick(List.of("Phishing email delivered to multiple users", "Malicious attachment quarantined")),
                    severity(), null, null))
                    : List.of();
        }
    }

    // ---- Threat intelligence --------------------------------------------------------------

    /** Indicator lookups for playbooks. No ingestion. */
    static final class ThreatIntelFeed extends SimulatedConnector {
        @Override public String type() { return "SIM_THREAT_INTEL"; }
        @Override public String category() { return "THREAT_INTEL"; }
        @Override public String displayName() { return "Threat intelligence service (simulated)"; }
        @Override public String description() { return "Reputation lookups for playbooks. SIMULATED: verdicts are synthetic and deterministic."; }
        @Override protected String sensor() { return "SIM-TI"; }
        @Override public boolean ingests() { return false; }
        @Override protected List<ConfigField> ownFields() {
            return List.of(ConfigField.text("feedName", "Feed", true, "community", "Feed used for lookups"));
        }

        @Override
        public List<ActionDefinition> actions() {
            return List.of(new ActionDefinition("lookup_indicator", "Look up indicator",
                    "Reputation of an IP, domain, URL or hash", List.of(new ActionParam("value", "Indicator", "TEXT", true)), ActionSafety.READ_ONLY));
        }

        @Override
        protected ActionResult perform(ConnectorContext context, ActionDefinition action, Map<String, String> params) {
            String value = params.get("value").toLowerCase(Locale.ROOT);
            int score = stable(context.setting("feedName", "community") + "|" + value);
            String verdict = score >= 70 ? "MALICIOUS" : score >= 40 ? "SUSPICIOUS" : "BENIGN";
            return ActionResult.ok("SIMULATED: " + value + " is " + verdict.toLowerCase(Locale.ROOT) + " (score " + score + ")",
                    Map.of("value", value, "score", score, "verdict", verdict));
        }

        @Override
        protected MappedRecord mapEvent(Map<String, Object> raw, Instant now) {
            throw new IllegalArgumentException("this connector does not ingest records");
        }

        @Override
        public List<Map<String, Object>> sample(ConnectorContext context, Instant now) {
            return List.of();
        }
    }

    // ---- Log source --------------------------------------------------------------------

    /**
     * Generic log source (syslog, DNS, cloud audit, network sensors) using the platform's own field names, e.g.
     * {@code {"@timestamp": "...", "event.type": "dns", "host.name": "fin-ws-042", "dns.query": "x.example"}}.
     */
    static final class LogSource extends SimulatedConnector {
        static final List<String> DOMAINS = List.of("updates.vendor.example", "intranet.corp.example", "mail.corp.example",
                "cdn.office.example", "time.corp.example");

        @Override public String type() { return "SIM_LOG_SOURCE"; }
        @Override public String category() { return "LOG_SOURCE"; }
        @Override public String displayName() { return "Log source (simulated syslog / cloud / DNS)"; }
        @Override public String description() { return "Events in the CyberSOC field format. SIMULATED: no collector is connected."; }
        @Override protected String sensor() { return "SIM-DNS"; }
        @Override protected List<ConfigField> ownFields() {
            return List.of(ConfigField.select("format", "Sample format", List.of("DNS", "NETWORK", "CLOUD"), "DNS",
                    "What the simulation sends"));
        }
        @Override public List<ActionDefinition> actions() { return List.of(); }

        @Override
        protected MappedRecord mapEvent(Map<String, Object> raw, Instant now) {
            Map<String, String> v = new HashMap<>();
            raw.forEach((key, value) -> {
                if (key.equals("@timestamp") || value == null) {
                    return;
                }
                TelemetryField field = TelemetryField.byName(key)
                        .orElseThrow(() -> new IllegalArgumentException("unknown field '" + key + "'"));
                v.put(field.fieldName(), value.toString().trim());
            });
            String type = v.getOrDefault("event.type", "").toUpperCase(Locale.ROOT);
            if (!TelemetryField.EVENT_TYPE.allowedValues().contains(type)) {
                throw new IllegalArgumentException("event.type must be one of process, network, dns, authentication, file");
            }
            Map<String, Object> values = new HashMap<>(v);
            NewEvent e = new NewEvent(timestamp(raw, "@timestamp", now), type,
                    limit(v.getOrDefault("event.sensor", sensor()), 50), enumValue(v, "event.action", List.of("ALLOWED", "BLOCKED")),
                    lower(limit(v.get("host.name"), 253)), limit(v.get("user.name"), 254), optionalIp(values, "source.ip"),
                    optionalIp(values, "destination.ip"), port(values, "destination.port"), limit(v.get("network.protocol"), 10),
                    bytes(values, "network.bytes_out"), lower(limit(v.get("process.name"), 260)),
                    limit(v.get("process.command_line"), 4000), lower(limit(v.get("process.parent_name"), 260)),
                    limit(v.get("file.path"), 1024), lower(limit(v.get("file.hash"), 128)), lower(limit(v.get("dns.query"), 253)),
                    enumValue(v, "auth.outcome", List.of("SUCCESS", "FAILURE")), limit(v.get("auth.method"), 20));
            return new EventRecord(e);
        }

        private static String enumValue(Map<String, String> v, String key, List<String> allowed) {
            String value = v.get(key);
            if (value == null) {
                return null;
            }
            String upper = value.toUpperCase(Locale.ROOT);
            if (!allowed.contains(upper)) {
                throw new IllegalArgumentException(key + " must be one of " + String.join(", ", allowed).toLowerCase(Locale.ROOT));
            }
            return upper;
        }

        @Override
        public List<Map<String, Object>> sample(ConnectorContext context, Instant now) {
            ThreadLocalRandom r = ThreadLocalRandom.current();
            List<Map<String, Object>> records = new ArrayList<>();
            switch (context.setting("format", "DNS")) {
                case "NETWORK" -> records.add(record("@timestamp", now.toString(), "event.type", "network",
                        "event.sensor", "SIM-IDS", "host.name", pick(HOSTS), "source.ip", internalIp(), "destination.ip",
                        "10.20." + r.nextInt(4) + "." + (10 + r.nextInt(200)), "destination.port", 445, "network.protocol", "TCP",
                        "network.bytes_out", 500 + r.nextInt(20_000), "event.action", "allowed"));
                case "CLOUD" -> records.add(record("@timestamp", now.toString(), "event.type", "authentication",
                        "event.sensor", "SIM-Cloud", "host.name", "cloud-console", "user.name", pick(USERS),
                        "source.ip", "198.51.100." + (1 + r.nextInt(50)), "auth.outcome", "success", "auth.method", "OAUTH"));
                default -> {
                    records.add(record("@timestamp", now.toString(), "event.type", "dns", "host.name", pick(HOSTS),
                            "source.ip", internalIp(), "dns.query", pick(DOMAINS), "network.protocol", "DNS", "event.action", "allowed"));
                    if (r.nextDouble() < 0.05) {
                        records.add(record("@timestamp", now.toString(), "event.type", "dns", "host.name", "fin-ws-042",
                                "source.ip", "10.20.1.42", "dns.query", "cdn-update.example", "network.protocol", "DNS",
                                "event.action", "allowed"));
                    }
                }
            }
            return records;
        }
    }
}
