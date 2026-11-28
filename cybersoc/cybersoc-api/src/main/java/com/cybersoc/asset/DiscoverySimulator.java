package com.cybersoc.asset;

import com.cybersoc.asset.AssetEnums.AssetType;
import com.cybersoc.asset.AssetEnums.DiscoverySource;
import com.cybersoc.common.exception.BusinessException;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.util.ArrayList;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Random;
import java.util.Set;
import java.util.regex.Matcher;
import java.util.regex.Pattern;
import org.springframework.http.HttpStatus;

/**
 * SIMULATED discovery. Nothing is scanned and no network is contacted: candidates are generated deterministically
 * from the source and scope, so the same run always finds the same hosts (repeatable demos and tests).
 *
 * <p>Network and EDR scopes are IPv4 CIDR blocks inside private ranges (10/8, 172.16/12, 192.168/16) with a prefix of
 * /16 to /30; cloud scopes are account labels. A public range is refused, so even a future real scanner wired to this
 * contract could never be pointed at someone else's network.
 */
public final class DiscoverySimulator {

    /** A host the simulated source reports. */
    public record Candidate(String hostname, String ipAddress, AssetType assetType, String operatingSystem) {}

    /** A validated scope; {@code cidr} is null for cloud accounts. */
    public record Scope(String text, String cidr, long network, int prefix) {

        boolean contains(long address) {
            if (cidr == null) {
                return false;
            }
            long mask = prefix == 0 ? 0 : (0xFFFFFFFFL << (32 - prefix)) & 0xFFFFFFFFL;
            return (address & mask) == network;
        }
    }

    private static final Pattern CIDR = Pattern.compile("^(\\d{1,3})\\.(\\d{1,3})\\.(\\d{1,3})\\.(\\d{1,3})/(\\d{1,2})$");
    private static final Pattern ACCOUNT = Pattern.compile("^[a-z][a-z0-9-]{2,39}$");

    private static final String[][] NETWORK_HOSTS = {
            {"SERVER", "lab-srv", "Ubuntu 24.04 LTS"}, {"SERVER", "app-srv", "Windows Server 2022"},
            {"NETWORK", "sw-core", "Simulated switch OS 9"}, {"NETWORK", "ap-floor", "Simulated wireless OS 3"},
            {"ENDPOINT", "printer", "Embedded firmware"}, {"ENDPOINT", "kiosk", "Windows 11 IoT"},
            {"APPLICATION", "intranet-web", "Debian 12"}};
    private static final String[][] EDR_HOSTS = {
            {"ENDPOINT", "ws", "Windows 11 Enterprise"}, {"ENDPOINT", "lt", "Windows 11 Enterprise"},
            {"ENDPOINT", "mac", "macOS 15"}, {"SERVER", "srv", "Windows Server 2022"}};
    private static final String[][] CLOUD_HOSTS = {
            {"CLOUD", "vm", "Ubuntu 24.04 LTS"}, {"CLOUD", "k8s-node", "Container-optimised OS"},
            {"CLOUD", "db", "Managed PostgreSQL 16"}, {"APPLICATION", "fn", "Serverless runtime"}};

    private DiscoverySimulator() {}

    public static Scope parseScope(DiscoverySource source, String raw) {
        String text = raw == null ? "" : raw.trim().toLowerCase();
        if (source == DiscoverySource.SIM_CLOUD_INVENTORY) {
            if (!ACCOUNT.matcher(text).matches()) {
                throw invalid("A cloud inventory scope is an account label: 3–40 lower-case letters, digits or hyphens.");
            }
            return new Scope(text, null, 0, 0);
        }
        Matcher m = CIDR.matcher(text);
        if (!m.matches()) {
            throw invalid("The scope must be an IPv4 range in CIDR notation, for example 10.20.0.0/24.");
        }
        long address = 0;
        for (int i = 1; i <= 4; i++) {
            int octet = Integer.parseInt(m.group(i));
            if (octet > 255) {
                throw invalid("'" + text + "' is not a valid IPv4 range.");
            }
            address = (address << 8) | octet;
        }
        int prefix = Integer.parseInt(m.group(5));
        if (prefix < 16 || prefix > 30) {
            throw invalid("The range must be between /16 and /30.");
        }
        long mask = (0xFFFFFFFFL << (32 - prefix)) & 0xFFFFFFFFL;
        long network = address & mask;
        if (!isPrivate(network, prefix)) {
            throw invalid("Only private ranges (10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16) can be discovered.");
        }
        String cidr = toIp(network) + "/" + prefix;
        return new Scope(cidr, cidr, network, prefix);
    }

    /** The candidates the simulated source reports for this scope (4–8 hosts, always the same for the same input). */
    public static List<Candidate> discover(DiscoverySource source, Scope scope) {
        Random random = new Random(seed(source.name() + "|" + scope.text()));
        String[][] pool = switch (source) {
            case SIM_NETWORK_SCAN -> NETWORK_HOSTS;
            case SIM_EDR_INVENTORY -> EDR_HOSTS;
            case SIM_CLOUD_INVENTORY -> CLOUD_HOSTS;
        };
        int count = 4 + random.nextInt(5);
        if (scope.cidr() != null) {
            count = (int) Math.min(count, Math.max(1, (1L << (32 - scope.prefix())) - 2));
        }
        List<Candidate> candidates = new ArrayList<>();
        Set<String> names = new LinkedHashSet<>();
        Set<Long> addresses = new LinkedHashSet<>();
        String suffix = scope.cidr() == null ? scope.text() : null;
        while (candidates.size() < count) {
            String[] kind = pool[random.nextInt(pool.length)];
            String name = kind[1] + "-" + (suffix == null ? String.format("%04d", 1000 + random.nextInt(9000))
                    : suffix + "-" + String.format("%02d", 1 + random.nextInt(99)));
            long ip = scope.cidr() == null
                    ? ((10L << 24) | (200L << 16) | ((long) random.nextInt(256) << 8) | (1 + random.nextInt(254)))
                    : hostIn(scope, random);
            if (names.add(name) && addresses.add(ip)) {
                candidates.add(new Candidate(name, toIp(ip), AssetType.valueOf(kind[0]), kind[2]));
            }
        }
        return candidates;
    }

    private static long hostIn(Scope scope, Random random) {
        long size = 1L << (32 - scope.prefix());
        long usable = Math.max(1, size - 2);
        return scope.network() + 1 + (long) (random.nextDouble() * usable);
    }

    static boolean isPrivate(long network, int prefix) {
        return within(network, prefix, 10L << 24, 8)
                || within(network, prefix, (172L << 24) | (16L << 16), 12)
                || within(network, prefix, (192L << 24) | (168L << 16), 16);
    }

    private static boolean within(long network, int prefix, long block, int blockPrefix) {
        if (prefix < blockPrefix) {
            return false;
        }
        long mask = (0xFFFFFFFFL << (32 - blockPrefix)) & 0xFFFFFFFFL;
        return (network & mask) == block;
    }

    static String toIp(long address) {
        return ((address >> 24) & 255) + "." + ((address >> 16) & 255) + "." + ((address >> 8) & 255) + "." + (address & 255);
    }

    static long parseIp(String ip) {
        String[] parts = ip.split("\\.");
        if (parts.length != 4) {
            return -1;
        }
        long address = 0;
        for (String p : parts) {
            address = (address << 8) | Integer.parseInt(p);
        }
        return address;
    }

    private static long seed(String text) {
        try {
            byte[] digest = MessageDigest.getInstance("SHA-256").digest(text.getBytes(StandardCharsets.UTF_8));
            long seed = 0;
            for (int i = 0; i < 8; i++) {
                seed = (seed << 8) | (digest[i] & 0xFF);
            }
            return seed;
        } catch (NoSuchAlgorithmException e) {
            throw new IllegalStateException(e);
        }
    }

    private static BusinessException invalid(String message) {
        return new BusinessException(HttpStatus.BAD_REQUEST, "INVALID_SCOPE", message);
    }
}
