package com.golaryx.commerce.identity;

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.security.SecureRandom;
import java.time.Duration;
import java.time.Instant;
import java.util.Base64;
import java.util.HexFormat;
import java.util.Map;
import java.util.Optional;
import java.util.UUID;
import java.util.concurrent.TimeUnit;

import com.golaryx.jwt.JwtTokens;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.jdbc.core.simple.JdbcClient;
import org.springframework.scheduling.annotation.Scheduled;
import org.springframework.security.oauth2.jwt.BadJwtException;
import org.springframework.security.oauth2.jwt.Jwt;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;
import org.springframework.util.Assert;

@Service
class IdentityTokens {
    private static final String SESSION_CLAIM = "sid";
    private static final int REFRESH_TOKEN_BYTES = 32;
    private static final int REFRESH_TOKEN_LENGTH = 43;

    private final JwtTokens jwtTokens;
    private final JdbcClient jdbc;
    private final Duration sessionLifetime;
    private final SecureRandom random = new SecureRandom();

    IdentityTokens(JwtTokens jwtTokens, JdbcClient jdbc,
            @Value("${commerce.auth.session-ttl:30d}") Duration sessionLifetime) {
        Assert.isTrue(sessionLifetime.toSeconds() >= 1, "commerce.auth.session-ttl must be at least one second");
        this.jwtTokens = jwtTokens;
        this.jdbc = jdbc;
        this.sessionLifetime = sessionLifetime;
    }

    @Transactional
    public IssuedTokens issue(String email) {
        Instant now = Instant.now();
        var session = new Session(UUID.randomUUID().toString(), email, now.plus(sessionLifetime).getEpochSecond());
        jdbc.sql("INSERT INTO identity_sessions (session_id, email, expires_at) VALUES (:id, :email, :expiresAt)")
                .param("id", session.id())
                .param("email", session.email())
                .param("expiresAt", session.expiresAt())
                .update();
        return issueTokens(session, now);
    }

    @Transactional
    public Optional<IssuedTokens> refresh(String refreshToken) {
        if (!hasRefreshTokenLength(refreshToken)) {
            return Optional.empty();
        }
        String hash = hashToken(refreshToken);
        var activeSession = lockSessionForRefreshToken(hash);
        Instant now = Instant.now();
        if (activeSession.isEmpty() || activeSession.get().expiresAt() <= now.getEpochSecond()) {
            return Optional.empty();
        }
        Session session = activeSession.get();
        if (!consumeRefreshToken(hash)) {
            deleteSession(session.id(), session.email());
            return Optional.empty();
        }
        jdbc.sql("UPDATE identity_sessions SET updated_at = CURRENT_TIMESTAMP(6) WHERE session_id = :id")
                .param("id", session.id())
                .update();
        return Optional.of(issueTokens(session, now));
    }

    Jwt decodeActive(String tokenValue) {
        Jwt token = jwtTokens.decode(tokenValue);
        String sessionId = token.getClaimAsString(SESSION_CLAIM);
        if (sessionId == null || !isActive(sessionId, token.getSubject())) {
            throw new BadJwtException("Token is no longer active");
        }
        return token;
    }

    void revoke(Jwt token) {
        deleteSession(token.getClaimAsString(SESSION_CLAIM), token.getSubject());
    }

    @Transactional
    public boolean revokeByRefreshToken(String refreshToken) {
        if (!hasRefreshTokenLength(refreshToken)) {
            return false;
        }
        String hash = hashToken(refreshToken);
        var session = lockSessionForRefreshToken(hash)
                .filter(locked -> locked.expiresAt() > Instant.now().getEpochSecond());
        if (session.isEmpty() || !consumeRefreshToken(hash)) {
            return false;
        }
        Session active = session.get();
        deleteSession(active.id(), active.email());
        return true;
    }

    @Scheduled(initialDelay = 1, fixedDelay = 1, timeUnit = TimeUnit.HOURS)
    void purgeExpiredSessions() {
        jdbc.sql("DELETE FROM identity_sessions WHERE expires_at <= :now")
                .param("now", Instant.now().getEpochSecond())
                .update();
    }

    private Optional<Session> lockSessionForRefreshToken(String tokenHash) {
        // Lock the session before touching its refresh token so rotation and revocation share a lock order.
        return jdbc.sql("SELECT session_id FROM identity_refresh_tokens WHERE token_hash = :hash")
                .param("hash", tokenHash)
                .query(String.class)
                .optional()
                .flatMap(id -> jdbc.sql("""
                        SELECT session_id, email, expires_at FROM identity_sessions
                        WHERE session_id = :id FOR UPDATE
                        """)
                        .param("id", id)
                        .query((row, rowNumber) -> new Session(
                                row.getString("session_id"), row.getString("email"), row.getLong("expires_at")))
                        .optional());
    }

    private boolean consumeRefreshToken(String tokenHash) {
        return jdbc.sql("""
                UPDATE identity_refresh_tokens SET consumed = TRUE, updated_at = CURRENT_TIMESTAMP(6)
                WHERE token_hash = :hash AND consumed = FALSE
                """)
                .param("hash", tokenHash)
                .update() != 0;
    }

    private boolean isActive(String sessionId, String email) {
        return jdbc.sql("""
                SELECT 1 FROM identity_sessions
                WHERE session_id = :id AND email = :email AND expires_at > :now
                """)
                .param("id", sessionId)
                .param("email", email)
                .param("now", Instant.now().getEpochSecond())
                .query(Integer.class)
                .optional()
                .isPresent();
    }

    private void deleteSession(String sessionId, String email) {
        jdbc.sql("DELETE FROM identity_sessions WHERE session_id = :id AND email = :email")
                .param("id", sessionId)
                .param("email", email)
                .update();
    }

    private IssuedTokens issueTokens(Session session, Instant now) {
        byte[] randomBytes = new byte[REFRESH_TOKEN_BYTES];
        random.nextBytes(randomBytes);
        String refreshToken = Base64.getUrlEncoder().withoutPadding().encodeToString(randomBytes);
        jdbc.sql("INSERT INTO identity_refresh_tokens (token_hash, session_id) VALUES (:hash, :id)")
                .param("hash", hashToken(refreshToken))
                .param("id", session.id())
                .update();
        Jwt accessToken = jwtTokens.issue(session.email(), Map.of(SESSION_CLAIM, session.id()),
                now, Instant.ofEpochSecond(session.expiresAt()));
        return new IssuedTokens(accessToken, refreshToken);
    }

    private static boolean hasRefreshTokenLength(String token) {
        return token != null && token.length() == REFRESH_TOKEN_LENGTH;
    }

    private static String hashToken(String token) {
        try {
            byte[] digest = MessageDigest.getInstance("SHA-256").digest(token.getBytes(StandardCharsets.UTF_8));
            return HexFormat.of().formatHex(digest);
        } catch (NoSuchAlgorithmException exception) {
            throw new IllegalStateException("SHA-256 is unavailable", exception);
        }
    }

    private record Session(String id, String email, long expiresAt) {
    }

    record IssuedTokens(Jwt accessToken, String refreshToken) {
        @Override
        public String toString() {
            return "IssuedTokens[redacted]";
        }
    }
}
