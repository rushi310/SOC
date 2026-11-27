package com.cybersoc.auth;

import com.cybersoc.security.SecurityProperties;
import jakarta.servlet.http.Cookie;
import jakarta.servlet.http.HttpServletRequest;
import java.time.Duration;
import java.util.Arrays;
import java.util.Optional;
import org.springframework.http.ResponseCookie;
import org.springframework.stereotype.Component;

/**
 * The refresh-token cookie.
 *
 * <ul>
 *   <li>{@code HttpOnly}: JavaScript (including injected XSS) cannot read it.</li>
 *   <li>{@code Secure}: HTTPS only (relaxed for http://localhost in the local profile).</li>
 *   <li>{@code SameSite=Strict}: never sent on cross-site requests (first line of CSRF defence).</li>
 *   <li>{@code Path=/api/v1/auth}: not sent with ordinary API calls, only to refresh/logout.</li>
 * </ul>
 */
@Component
public class RefreshCookies {

    static final String PATH = "/api/v1/auth";

    private final String name;
    private final boolean secure;

    public RefreshCookies(SecurityProperties properties) {
        this.name = properties.refreshToken().cookieName();
        this.secure = properties.refreshToken().cookieSecure();
    }

    public ResponseCookie issue(String refreshToken, Duration maxAge) {
        return base(refreshToken).maxAge(maxAge).build();
    }

    public ResponseCookie clear() {
        return base("").maxAge(Duration.ZERO).build();
    }

    public Optional<String> read(HttpServletRequest request) {
        Cookie[] cookies = request.getCookies();
        if (cookies == null) {
            return Optional.empty();
        }
        return Arrays.stream(cookies)
                .filter(c -> name.equals(c.getName()) && c.getValue() != null && !c.getValue().isBlank())
                .map(Cookie::getValue)
                .findFirst();
    }

    private ResponseCookie.ResponseCookieBuilder base(String value) {
        return ResponseCookie.from(name, value).httpOnly(true).secure(secure).sameSite("Strict").path(PATH);
    }
}
