package com.cybersoc.security;

import java.util.Optional;
import java.util.UUID;
import org.springframework.security.authentication.AuthenticationCredentialsNotFoundException;
import org.springframework.security.core.Authentication;
import org.springframework.security.core.context.SecurityContextHolder;
import org.springframework.security.oauth2.jwt.Jwt;
import org.springframework.security.oauth2.server.resource.authentication.JwtAuthenticationToken;
import org.springframework.stereotype.Component;

/** Resolves {@link CurrentUser} from the security context populated by the JWT filter. */
@Component
public class CurrentUserProvider {

    public CurrentUser require() {
        return find().orElseThrow(() -> new AuthenticationCredentialsNotFoundException("No authenticated user"));
    }

    /**
     * Whether the caller's token grants a permission. Used to tell the UI which actions are available
     * (endpoints still enforce permissions with @PreAuthorize).
     */
    public boolean hasPermission(String permission) {
        Authentication auth = SecurityContextHolder.getContext().getAuthentication();
        return auth != null && auth.getAuthorities().stream().anyMatch(a -> permission.equals(a.getAuthority()));
    }

    /** Every permission in the caller's token. */
    public java.util.Set<String> permissions() {
        Authentication auth = SecurityContextHolder.getContext().getAuthentication();
        if (auth == null) {
            return java.util.Set.of();
        }
        return auth.getAuthorities().stream().map(a -> a.getAuthority()).collect(java.util.stream.Collectors.toUnmodifiableSet());
    }

    public Optional<CurrentUser> find() {
        Authentication auth = SecurityContextHolder.getContext().getAuthentication();
        if (auth instanceof JwtAuthenticationToken token) {
            Jwt jwt = token.getToken();
            return Optional.of(new CurrentUser(
                    UUID.fromString(jwt.getSubject()),
                    UUID.fromString(jwt.getClaimAsString(JwtConfig.CLAIM_TENANT)),
                    jwt.getClaimAsString(JwtConfig.CLAIM_EMAIL)));
        }
        return Optional.empty();
    }
}
