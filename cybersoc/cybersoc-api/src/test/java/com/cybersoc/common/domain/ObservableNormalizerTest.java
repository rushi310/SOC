package com.cybersoc.common.domain;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import com.cybersoc.common.domain.ObservableNormalizer.HashAlgorithm;
import com.cybersoc.common.exception.BusinessException;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.CsvSource;
import org.junit.jupiter.params.provider.ValueSource;

class ObservableNormalizerTest {

    private static String norm(ObservableType type, String raw) {
        return ObservableNormalizer.normalize(type, raw).value();
    }

    @ParameterizedTest
    @CsvSource({
            "203.0.113.7, 203.0.113.7",
            "' 198.51.100.1 ', 198.51.100.1",
            "203[.]0[.]113[.]7, 203.0.113.7",
            "2001:DB8:0:0:0:0:0:1, 2001:db8::1",
            "2001:db8:0:0:1:0:0:1, 2001:db8::1:0:0:1",
            "0:0:0:0:0:0:0:1, ::1",
            "2001:db8:1:2:3:4:5:6, 2001:db8:1:2:3:4:5:6",
            "::ffff:192.0.2.1, 192.0.2.1"
    })
    void ipAddressesAreCanonical(String raw, String expected) {
        assertThat(norm(ObservableType.IP_ADDRESS, raw)).isEqualTo(expected);
    }

    @ParameterizedTest
    @ValueSource(strings = {"256.1.1.1", "1.2.3", "010.0.0.1", "1.2.3.4.5", "evil.example", "2001:db8:::1", "12345::"})
    void invalidIpAddressesAreRejected(String raw) {
        assertThatThrownBy(() -> norm(ObservableType.IP_ADDRESS, raw))
                .isInstanceOf(BusinessException.class)
                .hasMessageContaining("IPv4 or IPv6");
    }

    @ParameterizedTest
    @CsvSource({
            "Login.Example.COM, login.example.com",
            "evil[.]example., evil.example",
            "bücher.example, xn--bcher-kva.example"
    })
    void domainsAreLowerCasedRefangedAndPunycoded(String raw, String expected) {
        assertThat(norm(ObservableType.DOMAIN, raw)).isEqualTo(expected);
    }

    @ParameterizedTest
    @ValueSource(strings = {"localhost", "-bad.example", "a..example", "203.0.113.7", "under_score.example", "x.c0m1"})
    void invalidDomainsAreRejected(String raw) {
        assertThatThrownBy(() -> norm(ObservableType.DOMAIN, raw)).isInstanceOf(BusinessException.class);
    }

    @Test
    void hostnamesMayBeSingleLabels() {
        assertThat(norm(ObservableType.HOSTNAME, "FIN-WS-042")).isEqualTo("fin-ws-042");
    }

    @ParameterizedTest
    @CsvSource({
            "hxxps://Evil[.]Example/Login?x=1#top, https://evil.example/Login?x=1",
            "HTTP://evil.example:80, http://evil.example/",
            "https://evil.example:8443/a, https://evil.example:8443/a",
            "http://[2001:DB8::1]/p, http://[2001:db8::1]/p",
            "ftp://203.0.113.9/file.bin, ftp://203.0.113.9/file.bin"
    })
    void urlsAreCanonical(String raw, String expected) {
        assertThat(norm(ObservableType.URL, raw)).isEqualTo(expected);
    }

    @ParameterizedTest
    @ValueSource(strings = {"javascript:alert(1)", "evil.example/path", "file:///etc/passwd", "http://", "http://bad host/"})
    void unsafeOrIncompleteUrlsAreRejected(String raw) {
        assertThatThrownBy(() -> norm(ObservableType.URL, raw)).isInstanceOf(BusinessException.class);
    }

    @Test
    void fileHashesAreLowerCasedAndTheAlgorithmIsDetected() {
        var md5 = ObservableNormalizer.normalize(ObservableType.FILE_HASH, "D41D8CD98F00B204E9800998ECF8427E");
        var sha1 = ObservableNormalizer.normalize(ObservableType.FILE_HASH, "da39a3ee5e6b4b0d3255bfef95601890afd80709");
        var sha256 = ObservableNormalizer.normalize(ObservableType.FILE_HASH,
                "E3B0C44298FC1C149AFBF4C8996FB92427AE41E4649B934CA495991B7852B855");

        assertThat(md5.value()).isEqualTo("d41d8cd98f00b204e9800998ecf8427e");
        assertThat(md5.hashAlgorithm()).isEqualTo(HashAlgorithm.MD5);
        assertThat(sha1.hashAlgorithm()).isEqualTo(HashAlgorithm.SHA1);
        assertThat(sha256.hashAlgorithm()).isEqualTo(HashAlgorithm.SHA256);
        assertThatThrownBy(() -> norm(ObservableType.FILE_HASH, "abc123")).isInstanceOf(BusinessException.class);
        assertThatThrownBy(() -> norm(ObservableType.FILE_HASH, "z".repeat(32))).isInstanceOf(BusinessException.class);
    }

    @Test
    void emailAddressesAndAccounts() {
        assertThat(norm(ObservableType.EMAIL_ADDRESS, "Billing[@]Invoices-Portal[.]Example"))
                .isEqualTo("billing@invoices-portal.example");
        assertThatThrownBy(() -> norm(ObservableType.EMAIL_ADDRESS, "no-at-sign.example"))
                .isInstanceOf(BusinessException.class);
        assertThat(norm(ObservableType.USER_ACCOUNT, "CORP\\J.Alvarez")).isEqualTo("corp\\j.alvarez");
        assertThatThrownBy(() -> norm(ObservableType.USER_ACCOUNT, "bad\u0000name")).isInstanceOf(BusinessException.class);
    }

    @Test
    void blankAndOversizedValuesAreRejected() {
        assertThatThrownBy(() -> norm(ObservableType.DOMAIN, "  ")).isInstanceOf(BusinessException.class);
        assertThatThrownBy(() -> norm(ObservableType.URL, "https://a.example/" + "x".repeat(2100)))
                .isInstanceOf(BusinessException.class);
    }

    @Test
    void onlyNetworkAndFileKindsCanBeIndicators() {
        assertThat(ObservableType.IP_ADDRESS.isIndicatorType()).isTrue();
        assertThat(ObservableType.FILE_HASH.isIndicatorType()).isTrue();
        assertThat(ObservableType.HOSTNAME.isIndicatorType()).isFalse();
        assertThat(ObservableType.USER_ACCOUNT.isIndicatorType()).isFalse();
    }
}
