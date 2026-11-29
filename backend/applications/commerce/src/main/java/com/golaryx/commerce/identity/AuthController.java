package com.golaryx.commerce.identity;

import java.time.Duration;
import java.util.regex.Pattern;

import jakarta.validation.Valid;
import jakarta.validation.constraints.Email;
import jakarta.validation.constraints.NotBlank;
import jakarta.validation.constraints.Size;
import org.springframework.dao.DuplicateKeyException;
import org.springframework.http.CacheControl;
import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseEntity;
import org.springframework.security.authentication.AuthenticationManager;
import org.springframework.security.authentication.BadCredentialsException;
import org.springframework.security.authentication.UsernamePasswordAuthenticationToken;
import org.springframework.security.core.Authentication;
import org.springframework.security.core.annotation.AuthenticationPrincipal;
import org.springframework.security.oauth2.jwt.Jwt;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.ResponseStatus;
import org.springframework.web.bind.annotation.RestController;
import org.springframework.web.server.ResponseStatusException;

@RestController
@RequestMapping(IdentitySecurityConfiguration.AUTH_PATH)
class AuthController {
    private static final Pattern SPECIAL_CHARACTER = Pattern.compile("[\\p{P}\\p{S}]");

    private final IdentityAccounts accounts;
    private final AuthenticationManager authenticationManager;
    private final IdentityTokens tokens;

    AuthController(IdentityAccounts accounts, AuthenticationManager authenticationManager, IdentityTokens tokens) {
        this.accounts = accounts;
        this.authenticationManager = authenticationManager;
        this.tokens = tokens;
    }

    @PostMapping("/register")
    @ResponseStatus(HttpStatus.CREATED)
    AccountResponse register(@Valid @RequestBody Credentials credentials) {
        credentials.validateRegistrationPassword();
        try {
            return new AccountResponse(accounts.register(credentials.email(), credentials.password()));
        } catch (DuplicateKeyException exception) {
            throw new ResponseStatusException(HttpStatus.CONFLICT, "Email already registered");
        }
    }

    @PostMapping("/login")
    ResponseEntity<TokenResponse> login(@Valid @RequestBody Credentials credentials) {
        credentials.validatePassword(1);
        var login = UsernamePasswordAuthenticationToken.unauthenticated(credentials.email(), credentials.password());
        Authentication authenticated;
        try {
            authenticated = authenticationManager.authenticate(login);
        } catch (BadCredentialsException exception) {
            throw new ResponseStatusException(HttpStatus.UNAUTHORIZED, "Invalid email or password");
        }

        return tokenResponse(tokens.issue(authenticated.getName()));
    }

    @PostMapping("/refresh")
    ResponseEntity<TokenResponse> refresh(@RequestBody RefreshRequest request) {
        return tokenResponse(tokens.refresh(request.refreshToken()).orElseThrow(() ->
                new ResponseStatusException(HttpStatus.UNAUTHORIZED, "Invalid refresh token")));
    }

    @PostMapping("/logout")
    @ResponseStatus(HttpStatus.NO_CONTENT)
    void logout(@AuthenticationPrincipal Jwt token, @RequestBody(required = false) RefreshRequest request) {
        if (token != null) {
            tokens.revoke(token);
            return;
        }
        if (request == null || !tokens.revokeByRefreshToken(request.refreshToken())) {
            throw new ResponseStatusException(HttpStatus.UNAUTHORIZED, "Valid access or refresh token required");
        }
    }

    private static ResponseEntity<TokenResponse> tokenResponse(IdentityTokens.IssuedTokens issued) {
        Jwt token = issued.accessToken();
        long expiresIn = Duration.between(token.getIssuedAt(), token.getExpiresAt()).toSeconds();
        return ResponseEntity.ok().cacheControl(CacheControl.noStore())
                .body(new TokenResponse(token.getSubject(), token.getTokenValue(), issued.refreshToken(),
                        "Bearer", expiresIn));
    }

    record Credentials(@NotBlank @Email @Size(max = 254) String email, String password) {
        Credentials {
            if (email != null) {
                email = IdentityAccounts.normalizeEmail(email);
            }
        }

        void validatePassword(int minimumLength) {
            int length = password == null ? 0 : password.codePointCount(0, password.length());
            if (password == null || password.isBlank() || length < minimumLength || length > 128) {
                throw new ResponseStatusException(HttpStatus.BAD_REQUEST,
                        "Password must contain between " + minimumLength + " and 128 characters");
            }
        }

        void validateRegistrationPassword() {
            validatePassword(15);
            if (password.codePoints().noneMatch(Character::isUpperCase)
                    || !SPECIAL_CHARACTER.matcher(password).find()) {
                throw new ResponseStatusException(HttpStatus.BAD_REQUEST,
                        "Password must include an uppercase letter and a special character");
            }
        }

        @Override
        public String toString() {
            return "Credentials[redacted]";
        }
    }

    record AccountResponse(String email) {
    }

    record RefreshRequest(String refreshToken) {
        @Override
        public String toString() {
            return "RefreshRequest[redacted]";
        }
    }

    record TokenResponse(String email, String accessToken, String refreshToken, String tokenType, long expiresIn) {
        @Override
        public String toString() {
            return "TokenResponse[redacted]";
        }
    }
}
