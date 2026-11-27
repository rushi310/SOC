package com.cybersoc.intel.enrichment;

import com.cybersoc.common.domain.ObservableType;
import com.cybersoc.intel.IndicatorScoring;
import com.cybersoc.intel.IntelEnums.IntelVerdict;
import java.net.URI;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.time.LocalDate;
import java.util.List;
import java.util.Map;
import java.util.Set;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;

/**
 * SIMULATED ENRICHMENT: not real threat intelligence.
 *
 * <p>Four synthetic providers that answer deterministically from a hash of the indicator, so the same indicator
 * always gets the same result (stable demos and tests). They never contact any external system. Every result is
 * stored with {@code simulated = true} and its summary starts with "SIMULATED". Real, authorised providers replace
 * them in Phase 11 behind the same {@link EnrichmentProvider} interface.
 *
 * <p>Network values in results use documentation ranges only (RFC 5737 addresses, RFC 5398 AS numbers).
 */
@Configuration
public class SimulatedProviders {

    static final String PREFIX = "SIMULATED: ";

    @Bean
    EnrichmentProvider simulatedReputation() {
        return new Simulated("SIM-Reputation", 3, Set.of(ObservableType.IP_ADDRESS, ObservableType.DOMAIN,
                ObservableType.URL, ObservableType.FILE_HASH)) {
            @Override
            public Result lookup(ObservableType type, String value) {
                if (type == ObservableType.IP_ADDRESS && isPrivate(value)) {
                    return new Result(IntelVerdict.BENIGN, 0, PREFIX + "private or loopback address, no public reputation",
                            Map.of("private", true));
                }
                int score = roll(value, 101);
                int feeds = 12;
                int listing = Math.round(score / 100f * feeds);
                return new Result(IndicatorScoring.verdict(score), score,
                        PREFIX + "reputation " + score + "/100, listed by " + listing + " of " + feeds + " synthetic feeds",
                        Map.of("feedsListing", listing, "feedsChecked", feeds));
            }
        };
    }

    @Bean
    EnrichmentProvider simulatedGeoIp() {
        return new Simulated("SIM-GeoIP", 0, Set.of(ObservableType.IP_ADDRESS)) {
            private static final List<String> COUNTRIES = List.of("NL", "US", "DE", "SG", "BR", "ZA", "FR", "JP");

            @Override
            public Result lookup(ObservableType type, String value) {
                if (isPrivate(value)) {
                    return new Result(IntelVerdict.UNKNOWN, null, PREFIX + "private address, no geolocation", Map.of());
                }
                int asn = 64496 + roll(value, 16); // RFC 5398 documentation AS numbers
                String country = COUNTRIES.get(roll(value + "#c", COUNTRIES.size()));
                return new Result(IntelVerdict.UNKNOWN, null,
                        PREFIX + "AS" + asn + " (Example Hosting " + (asn - 64495) + "), country " + country,
                        Map.of("asn", asn, "country", country));
            }
        };
    }

    @Bean
    EnrichmentProvider simulatedPassiveDns() {
        return new Simulated("SIM-PassiveDNS", 1, Set.of(ObservableType.DOMAIN, ObservableType.URL)) {
            @Override
            public Result lookup(ObservableType type, String value) {
                String domain = type == ObservableType.URL ? host(value) : value;
                int ageDays = roll(domain, 3650);
                int score = ageDays < 30 ? 80 : ageDays < 180 ? 55 : 15;
                String ip = "198.51.100." + (1 + roll(domain + "#ip", 254));
                return new Result(IndicatorScoring.verdict(score), score,
                        PREFIX + domain + " first seen " + ageDays + " days ago, resolves to " + ip,
                        Map.of("domain", domain, "domainAgeDays", ageDays,
                                "firstSeen", LocalDate.of(2026, 1, 1).minusDays(ageDays).toString(), "resolutions", List.of(ip)));
            }
        };
    }

    @Bean
    EnrichmentProvider simulatedSandbox() {
        return new Simulated("SIM-Sandbox", 3, Set.of(ObservableType.FILE_HASH)) {
            @Override
            public Result lookup(ObservableType type, String value) {
                int engines = 70;
                int detections = roll(value, engines + 1);
                int score = Math.round(detections * 100f / engines);
                return new Result(IndicatorScoring.verdict(score), score,
                        PREFIX + detections + "/" + engines + " synthetic engines flag this file",
                        Map.of("detections", detections, "engines", engines));
            }
        };
    }

    /** Shared plumbing of the simulated providers. */
    abstract static class Simulated implements EnrichmentProvider {
        private final String name;
        private final int weight;
        private final Set<ObservableType> types;

        Simulated(String name, int weight, Set<ObservableType> types) {
            this.name = name;
            this.weight = weight;
            this.types = types;
        }

        @Override public String name() { return name; }
        @Override public boolean simulated() { return true; }
        @Override public int weight() { return weight; }
        @Override public boolean supports(ObservableType type) { return types.contains(type); }

        /** Deterministic number in [0, bound) derived from the provider name and the value. */
        int roll(String value, int bound) {
            try {
                byte[] digest = MessageDigest.getInstance("SHA-256")
                        .digest((name + ":" + value).getBytes(StandardCharsets.UTF_8));
                int n = ((digest[0] & 0xff) << 16) | ((digest[1] & 0xff) << 8) | (digest[2] & 0xff);
                return n % bound;
            } catch (NoSuchAlgorithmException e) {
                throw new IllegalStateException("SHA-256 unavailable", e);
            }
        }

        static boolean isPrivate(String ip) {
            if (ip.contains(":")) {
                return ip.equals("::1") || ip.startsWith("fc") || ip.startsWith("fd") || ip.startsWith("fe80");
            }
            String[] o = ip.split("\\.");
            int a = Integer.parseInt(o[0]);
            int b = Integer.parseInt(o[1]);
            return a == 10 || a == 127 || (a == 172 && b >= 16 && b <= 31) || (a == 192 && b == 168)
                    || (a == 169 && b == 254);
        }

        static String host(String url) {
            String host = URI.create(url).getHost();
            return host == null ? url : host.replace("[", "").replace("]", "");
        }
    }
}
