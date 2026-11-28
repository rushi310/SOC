package com.cybersoc.auth;

import com.cybersoc.auth.dto.AuthDtos.AuthResponse;
import com.cybersoc.auth.dto.AuthDtos.AuthUserResponse;
import com.cybersoc.auth.dto.AuthDtos.ChangePasswordRequest;
import com.cybersoc.auth.dto.AuthDtos.LoginRequest;
import com.cybersoc.auth.dto.AuthDtos.PasswordResetRequest;
import com.cybersoc.auth.dto.AuthDtos.TokenRequest;
import com.cybersoc.security.CurrentUser;
import java.util.UUID;
import com.cybersoc.security.ClientInfo;
import com.cybersoc.security.CurrentUserProvider;
import com.cybersoc.security.LoginRateLimiter;
import io.swagger.v3.oas.annotations.Operation;
import io.swagger.v3.oas.annotations.security.SecurityRequirement;
import io.swagger.v3.oas.annotations.tags.Tag;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import jakarta.validation.Valid;
import org.springframework.http.HttpHeaders;
import org.springframework.http.ResponseEntity;
import org.springframework.security.web.csrf.CsrfToken;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

/** Thin HTTP layer: cookies and headers here, every rule in AuthService. */
@RestController
@RequestMapping("/api/v1/auth")
@Tag(name = "Authentication")
public class AuthController {

    private final AuthService authService;
    private final RefreshCookies refreshCookies;
    private final LoginRateLimiter rateLimiter;
    private final CurrentUserProvider currentUserProvider;

    private final PasswordService passwords;
    private final RefreshSessionRepository sessions;

    public AuthController(AuthService authService, RefreshCookies refreshCookies, LoginRateLimiter rateLimiter,
                          CurrentUserProvider currentUserProvider, PasswordService passwords,
                          RefreshSessionRepository sessions) {
        this.passwords = passwords;
        this.sessions = sessions;
        this.authService = authService;
        this.refreshCookies = refreshCookies;
        this.rateLimiter = rateLimiter;
        this.currentUserProvider = currentUserProvider;
    }

    /** Reading the token makes Spring Security write the XSRF-TOKEN cookie. */
    @GetMapping("/csrf")
    @Operation(summary = "Issue the XSRF-TOKEN cookie used by refresh and logout")
    public ResponseEntity<Void> csrf(CsrfToken csrfToken) {
        csrfToken.getToken();
        return ResponseEntity.noContent().build();
    }

    @PostMapping("/login")
    @Operation(summary = "Sign in with email and password")
    public AuthResponse login(@Valid @RequestBody LoginRequest request, HttpServletRequest http,
                              HttpServletResponse response) {
        ClientInfo client = ClientInfo.from(http);
        rateLimiter.check(client.ipAddress());
        return respond(authService.login(request.email(), request.password(), client), response);
    }

    @PostMapping("/refresh")
    @Operation(summary = "Rotate the refresh cookie and get a new access token (requires X-XSRF-TOKEN)")
    public AuthResponse refresh(HttpServletRequest http, HttpServletResponse response) {
        try {
            return respond(authService.refresh(refreshCookies.read(http).orElse(null), ClientInfo.from(http)), response);
        } catch (AuthenticationFailedException ex) {
            response.addHeader(HttpHeaders.SET_COOKIE, refreshCookies.clear().toString());
            throw ex;
        }
    }

    @PostMapping("/logout")
    @Operation(summary = "Revoke the refresh session and clear the cookie (requires X-XSRF-TOKEN)")
    public ResponseEntity<Void> logout(HttpServletRequest http) {
        authService.logout(refreshCookies.read(http).orElse(null), ClientInfo.from(http));
        return ResponseEntity.noContent()
                .header(HttpHeaders.SET_COOKIE, refreshCookies.clear().toString())
                .build();
    }

    @GetMapping("/me")
    @SecurityRequirement(name = "bearerAuth")
    @Operation(summary = "Current user profile")
    public AuthUserResponse me() {
        return authService.profile(currentUserProvider.require());
    }

    @PostMapping("/password-reset/inspect")
    @Operation(summary = "Who a one-time password link is for (the token travels in the body, not the URL)")
    public PasswordService.TokenInfo inspectLink(@Valid @RequestBody TokenRequest request, HttpServletRequest http) {
        rateLimiter.check(ClientInfo.from(http).ipAddress());
        return passwords.inspect(request.token());
    }

    @PostMapping("/password-reset")
    @Operation(summary = "Set a password with a one-time activation or reset link; signs the account out everywhere")
    public ResponseEntity<Void> resetPassword(@Valid @RequestBody PasswordResetRequest request, HttpServletRequest http) {
        ClientInfo client = ClientInfo.from(http);
        rateLimiter.check(client.ipAddress());
        passwords.reset(request.token(), request.newPassword(), client);
        return ResponseEntity.noContent().build();
    }

    @PostMapping("/password")
    @SecurityRequirement(name = "bearerAuth")
    @Operation(summary = "Change your own password; your other sessions are signed out")
    public ResponseEntity<Void> changePassword(@Valid @RequestBody ChangePasswordRequest request, HttpServletRequest http) {
        ClientInfo client = ClientInfo.from(http);
        rateLimiter.check(client.ipAddress());
        CurrentUser user = currentUserProvider.require();
        UUID keepFamily = refreshCookies.read(http).flatMap(token -> sessions.findByTokenHash(TokenService.hash(token)))
                .filter(s -> s.getUserId().equals(user.userId()))
                .map(RefreshSession::getFamilyId).orElse(null);
        passwords.change(user, request.currentPassword(), request.newPassword(), keepFamily, client);
        return ResponseEntity.noContent().build();
    }

    private AuthResponse respond(AuthService.AuthResult result, HttpServletResponse response) {
        response.addHeader(HttpHeaders.SET_COOKIE,
                refreshCookies.issue(result.refreshToken(), result.refreshTokenMaxAge()).toString());
        return new AuthResponse(result.accessToken(), "Bearer", result.expiresInSeconds(), result.user());
    }
}
