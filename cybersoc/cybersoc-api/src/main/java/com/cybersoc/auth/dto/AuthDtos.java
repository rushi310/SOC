package com.cybersoc.auth.dto;

import com.cybersoc.user.User;
import jakarta.validation.constraints.Email;
import jakarta.validation.constraints.NotBlank;
import jakarta.validation.constraints.Size;
import java.util.List;
import java.util.UUID;

/** Request / response DTOs of the auth API. Entities never leave the service layer. */
public final class AuthDtos {

    private AuthDtos() {}

    public record LoginRequest(
            @NotBlank @Email @Size(max = 254) String email,
            @NotBlank @Size(max = 128) String password) {

        /** Records print every field by default; never let a password reach a log line. */
        @Override
        public String toString() {
            return "LoginRequest[email=" + email + ", password=***]";
        }
    }

    public record AuthUserResponse(
            UUID id, UUID tenantId, String email, String displayName, List<String> roles, List<String> permissions) {

        public static AuthUserResponse from(User user) {
            return new AuthUserResponse(user.getId(), user.getTenantId(), user.getEmail(), user.getDisplayName(),
                    List.copyOf(user.roleCodes()), List.copyOf(user.permissionCodes()));
        }
    }

    public record TokenRequest(@NotBlank @Size(max = 100) String token) {

        @Override
        public String toString() {
            return "TokenRequest[token=***]";
        }
    }

    public record PasswordResetRequest(@NotBlank @Size(max = 100) String token, @NotBlank @Size(max = 128) String newPassword) {

        @Override
        public String toString() {
            return "PasswordResetRequest[token=***, newPassword=***]";
        }
    }

    public record ChangePasswordRequest(@NotBlank @Size(max = 128) String currentPassword,
                                        @NotBlank @Size(max = 128) String newPassword) {

        @Override
        public String toString() {
            return "ChangePasswordRequest[***]";
        }
    }

    /** Body of login and refresh. The refresh token is NOT here: it travels only in the HttpOnly cookie. */
    public record AuthResponse(String accessToken, String tokenType, long expiresIn, AuthUserResponse user) {}
}
