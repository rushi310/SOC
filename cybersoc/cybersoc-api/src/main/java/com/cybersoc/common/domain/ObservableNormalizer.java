package com.cybersoc.common.domain;

import com.cybersoc.common.exception.BusinessException;
import java.net.IDN;
import java.net.Inet4Address;
import java.net.Inet6Address;
import java.net.InetAddress;
import java.net.URI;
import java.net.URISyntaxException;
import java.net.UnknownHostException;
import java.util.Locale;
import java.util.Set;
import java.util.regex.Pattern;
import org.springframework.http.HttpStatus;

/**
 * Validates observable values and brings them into one canonical form, so the same entity is always stored and
 * matched the same way ({@code HXXPS://Evil[.]Example} and {@code https://evil.example/} are one URL).
 *
 * <ul>
 *   <li>Refangs common defanged notation first: {@code [.]}, {@code (.)}, {@code [dot]}, {@code [:]}, {@code [@]},
 *       {@code hxxp(s)}.</li>
 *   <li>IPv4 in dotted-quad form (no leading zeros); IPv6 compressed per RFC 5952. No DNS lookups are ever made.</li>
 *   <li>Domains and hostnames lower-cased, trailing dot removed, IDN converted to punycode.</li>
 *   <li>URLs: http, https or ftp only; scheme and host lower-cased, default port and fragment dropped.</li>
 *   <li>File hashes: hexadecimal MD5 (32), SHA-1 (40) or SHA-256 (64), lower-cased.</li>
 * </ul>
 */
public final class ObservableNormalizer {

    public enum HashAlgorithm { MD5, SHA1, SHA256 }

    /** A canonical value; {@code hashAlgorithm} is set for file hashes only. */
    public record Normalized(ObservableType type, String value, HashAlgorithm hashAlgorithm) {}

    public static final int MAX_LENGTH = 2048;

    private static final String OCTET = "(25[0-5]|2[0-4]\\d|1\\d\\d|[1-9]?\\d)";
    private static final Pattern IPV4 = Pattern.compile("^" + OCTET + "(\\." + OCTET + "){3}$");
    private static final Pattern IPV6_CHARS = Pattern.compile("^[0-9a-fA-F:.]+$");
    private static final Pattern LABEL = Pattern.compile("^(?!-)[a-z0-9-]{1,63}(?<!-)$");
    private static final Pattern TLD = Pattern.compile("^([a-z]{2,63}|xn--[a-z0-9-]{1,59})$");
    private static final Pattern HEX = Pattern.compile("^[0-9a-f]+$");
    private static final Pattern EMAIL_LOCAL = Pattern.compile("^[a-z0-9!#$%&'*+/=?^_`{|}~-]+(\\.[a-z0-9!#$%&'*+/=?^_`{|}~-]+)*$");
    private static final Pattern CONTROL = Pattern.compile("\\p{Cntrl}");
    private static final Set<String> URL_SCHEMES = Set.of("http", "https", "ftp");

    private ObservableNormalizer() {}

    public static Normalized normalize(ObservableType type, String raw) {
        if (type == null) {
            throw new BusinessException(HttpStatus.BAD_REQUEST, "INVALID_OBSERVABLE", "A type is required.");
        }
        if (raw == null || raw.isBlank()) {
            throw invalid(type);
        }
        String value = refang(raw.strip());
        if (value.length() > MAX_LENGTH) {
            throw invalid(type);
        }
        return switch (type) {
            case IP_ADDRESS -> new Normalized(type, ip(value, type), null);
            case DOMAIN -> new Normalized(type, domain(value, false, type), null);
            case HOSTNAME -> new Normalized(type, domain(value, true, type), null);
            case URL -> new Normalized(type, url(value), null);
            case FILE_HASH -> hash(value);
            case EMAIL_ADDRESS -> new Normalized(type, email(value), null);
            case USER_ACCOUNT -> new Normalized(type, account(value), null);
        };
    }

    /** Undoes the usual "defanging" analysts apply so indicators cannot be clicked by accident. */
    static String refang(String value) {
        String result = value
                .replaceAll("(?i)\\[(\\.|dot)]|\\((\\.|dot)\\)|\\{(\\.|dot)}", ".")
                .replace("[:]", ":")
                .replaceAll("(?i)\\[(@|at)]", "@");
        String lower = result.toLowerCase(Locale.ROOT);
        if (lower.startsWith("hxxps")) {
            result = "https" + result.substring(5);
        } else if (lower.startsWith("hxxp")) {
            result = "http" + result.substring(4);
        } else if (lower.startsWith("fxp")) {
            result = "ftp" + result.substring(3);
        }
        return result;
    }

    // ---- per type --------------------------------------------------------------------

    static String ip(String value, ObservableType reportAs) {
        if (IPV4.matcher(value).matches()) {
            return value;
        }
        if (value.contains(":") && IPV6_CHARS.matcher(value).matches()) {
            try {
                // A literal containing ':' is parsed, never resolved: no DNS lookup happens here.
                InetAddress address = InetAddress.getByName(value);
                if (address instanceof Inet6Address) {
                    return compressIpv6(address.getAddress());
                }
                if (address instanceof Inet4Address) {
                    return address.getHostAddress(); // IPv4-mapped IPv6 (::ffff:a.b.c.d)
                }
            } catch (UnknownHostException e) {
                // fall through to the validation error
            }
        }
        throw invalid(reportAs);
    }

    static String domain(String value, boolean singleLabelAllowed, ObservableType reportAs) {
        String name = value.toLowerCase(Locale.ROOT);
        if (name.endsWith(".")) {
            name = name.substring(0, name.length() - 1);
        }
        try {
            name = IDN.toASCII(name).toLowerCase(Locale.ROOT);
        } catch (IllegalArgumentException e) {
            throw invalid(reportAs);
        }
        if (name.isEmpty() || name.length() > 253 || IPV4.matcher(name).matches()) {
            throw invalid(reportAs);
        }
        String[] labels = name.split("\\.", -1);
        if (labels.length < (singleLabelAllowed ? 1 : 2)) {
            throw invalid(reportAs);
        }
        for (String label : labels) {
            if (!LABEL.matcher(label).matches()) {
                throw invalid(reportAs);
            }
        }
        if (labels.length > 1 && !TLD.matcher(labels[labels.length - 1]).matches()) {
            throw invalid(reportAs);
        }
        return name;
    }

    static String url(String value) {
        URI uri;
        try {
            uri = new URI(value);
        } catch (URISyntaxException e) {
            throw invalid(ObservableType.URL);
        }
        String scheme = uri.getScheme() == null ? null : uri.getScheme().toLowerCase(Locale.ROOT);
        String host = uri.getHost();
        if (scheme == null || !URL_SCHEMES.contains(scheme) || host == null) {
            throw invalid(ObservableType.URL);
        }
        String canonicalHost;
        if (host.startsWith("[") && host.endsWith("]")) {
            canonicalHost = "[" + ip(host.substring(1, host.length() - 1), ObservableType.URL) + "]";
        } else if (IPV4.matcher(host).matches()) {
            canonicalHost = host;
        } else {
            canonicalHost = domain(host, true, ObservableType.URL);
        }
        int port = uri.getPort();
        boolean defaultPort = port == -1 || (scheme.equals("http") && port == 80)
                || (scheme.equals("https") && port == 443) || (scheme.equals("ftp") && port == 21);
        String path = uri.getRawPath() == null || uri.getRawPath().isEmpty() ? "/" : uri.getRawPath();
        StringBuilder url = new StringBuilder(scheme).append("://");
        if (uri.getRawUserInfo() != null) {
            url.append(uri.getRawUserInfo()).append('@');
        }
        url.append(canonicalHost);
        if (!defaultPort) {
            url.append(':').append(port);
        }
        url.append(path);
        if (uri.getRawQuery() != null) {
            url.append('?').append(uri.getRawQuery());
        }
        return url.toString();
    }

    static Normalized hash(String value) {
        String hex = value.toLowerCase(Locale.ROOT);
        if (!HEX.matcher(hex).matches()) {
            throw invalid(ObservableType.FILE_HASH);
        }
        HashAlgorithm algorithm = switch (hex.length()) {
            case 32 -> HashAlgorithm.MD5;
            case 40 -> HashAlgorithm.SHA1;
            case 64 -> HashAlgorithm.SHA256;
            default -> throw invalid(ObservableType.FILE_HASH);
        };
        return new Normalized(ObservableType.FILE_HASH, hex, algorithm);
    }

    static String email(String value) {
        String address = value.toLowerCase(Locale.ROOT);
        int at = address.lastIndexOf('@');
        if (at <= 0 || at == address.length() - 1) {
            throw invalid(ObservableType.EMAIL_ADDRESS);
        }
        String local = address.substring(0, at);
        if (local.length() > 64 || !EMAIL_LOCAL.matcher(local).matches()) {
            throw invalid(ObservableType.EMAIL_ADDRESS);
        }
        return local + "@" + domain(address.substring(at + 1), false, ObservableType.EMAIL_ADDRESS);
    }

    static String account(String value) {
        if (value.length() > 256 || CONTROL.matcher(value).find()) {
            throw invalid(ObservableType.USER_ACCOUNT);
        }
        return value.toLowerCase(Locale.ROOT); // directory accounts compare case-insensitively
    }

    /** RFC 5952: lower-case hex, no leading zeros, the longest run (2+) of zero groups written as "::". */
    static String compressIpv6(byte[] bytes) {
        int[] groups = new int[8];
        for (int i = 0; i < 8; i++) {
            groups[i] = ((bytes[2 * i] & 0xff) << 8) | (bytes[2 * i + 1] & 0xff);
        }
        int bestStart = -1;
        int bestLength = 0;
        int i = 0;
        while (i < 8) {
            if (groups[i] != 0) {
                i++;
                continue;
            }
            int end = i;
            while (end < 8 && groups[end] == 0) {
                end++;
            }
            if (end - i > bestLength) {
                bestStart = i;
                bestLength = end - i;
            }
            i = end;
        }
        if (bestLength < 2) {
            bestStart = -1;
        }
        StringBuilder out = new StringBuilder();
        for (int g = 0; g < 8; g++) {
            if (g == bestStart) {
                out.append("::");
                g += bestLength - 1;
                continue;
            }
            if (out.length() > 0 && out.charAt(out.length() - 1) != ':') {
                out.append(':');
            }
            out.append(Integer.toHexString(groups[g]));
        }
        return out.toString();
    }

    private static BusinessException invalid(ObservableType type) {
        String expected = switch (type) {
            case IP_ADDRESS -> "an IPv4 or IPv6 address, e.g. 203.0.113.7";
            case DOMAIN -> "a domain name, e.g. login.example.com";
            case HOSTNAME -> "a host name, e.g. fin-ws-042 or fin-ws-042.corp.example";
            case URL -> "an http, https or ftp URL, e.g. https://example.com/path";
            case FILE_HASH -> "an MD5, SHA-1 or SHA-256 hash in hexadecimal";
            case EMAIL_ADDRESS -> "an e-mail address, e.g. user@example.com";
            case USER_ACCOUNT -> "an account name of at most 256 characters";
        };
        return new BusinessException(HttpStatus.BAD_REQUEST, "INVALID_OBSERVABLE",
                "Not a valid " + type.name().toLowerCase(Locale.ROOT).replace('_', ' ') + ": expected " + expected + ".");
    }
}
