package com.golaryx.jwt;

import java.time.Duration;
import java.time.Instant;
import java.time.temporal.ChronoUnit;
import java.util.Base64;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.UUID;

import javax.crypto.spec.SecretKeySpec;

import org.springframework.security.oauth2.core.DelegatingOAuth2TokenValidator;
import org.springframework.security.oauth2.jose.jws.MacAlgorithm;
import org.springframework.security.oauth2.jwt.JwsHeader;
import org.springframework.security.oauth2.jwt.Jwt;
import org.springframework.security.oauth2.jwt.JwtAudienceValidator;
import org.springframework.security.oauth2.jwt.JwtClaimNames;
import org.springframework.security.oauth2.jwt.JwtClaimValidator;
import org.springframework.security.oauth2.jwt.JwtClaimsSet;
import org.springframework.security.oauth2.jwt.JwtDecoder;
import org.springframework.security.oauth2.jwt.JwtEncoder;
import org.springframework.security.oauth2.jwt.JwtEncoderParameters;
import org.springframework.security.oauth2.jwt.JwtIssuerValidator;
import org.springframework.security.oauth2.jwt.JwtTimestampValidator;
import org.springframework.security.oauth2.jwt.NimbusJwtDecoder;
import org.springframework.security.oauth2.jwt.NimbusJwtEncoder;
import org.springframework.util.Assert;
import org.springframework.util.StringUtils;

public final class JwtTokens {
    private final String issuer;
    private final String audience;
    private final Duration lifetime;
    private final JwtEncoder encoder;
    private final JwtDecoder decoder;

    JwtTokens(String secretBase64, String issuer, String audience, Duration lifetime) {
        Assert.hasText(issuer, "golaryx.jwt.issuer is required");
        Assert.hasText(audience, "golaryx.jwt.audience is required");
        Assert.isTrue(lifetime.toSeconds() >= 1, "golaryx.jwt.ttl must be at least one second");
        this.issuer = issuer;
        this.audience = audience;
        this.lifetime = lifetime;

        var key = new SecretKeySpec(decodeKey(secretBase64), "HmacSHA256");
        this.encoder = NimbusJwtEncoder.withSecretKey(key).algorithm(MacAlgorithm.HS256).build();
        var validator = new DelegatingOAuth2TokenValidator<>(
                new JwtTimestampValidator(Duration.ZERO),
                new JwtIssuerValidator(issuer),
                new JwtAudienceValidator(audience),
                new JwtClaimValidator<Instant>(JwtClaimNames.EXP, Objects::nonNull),
                new JwtClaimValidator<String>(JwtClaimNames.SUB, StringUtils::hasText),
                new JwtClaimValidator<String>(JwtClaimNames.JTI, StringUtils::hasText));
        var jwtDecoder = NimbusJwtDecoder.withSecretKey(key).macAlgorithm(MacAlgorithm.HS256).build();
        jwtDecoder.setJwtValidator(validator);
        this.decoder = jwtDecoder;
    }

    public Jwt issue(String subject) {
        return issue(subject, Map.of(), Instant.now(), Instant.MAX);
    }

    public Jwt issue(String subject, Map<String, Object> additionalClaims, Instant issuedAt, Instant expiresNoLaterThan) {
        Assert.hasText(subject, "JWT subject is required");
        var now = issuedAt.truncatedTo(ChronoUnit.SECONDS);
        var configuredExpiry = now.plus(lifetime);
        var expiresAt = expiresNoLaterThan.isBefore(configuredExpiry) ? expiresNoLaterThan : configuredExpiry;
        Assert.isTrue(expiresAt.isAfter(now), "JWT expiration must be after its issue time");
        var claims = JwtClaimsSet.builder()
                .claims(values -> values.putAll(additionalClaims))
                .issuer(issuer)
                .audience(List.of(audience))
                .subject(subject)
                .id(UUID.randomUUID().toString())
                .issuedAt(now)
                .notBefore(now)
                .expiresAt(expiresAt)
                .build();
        return encoder.encode(JwtEncoderParameters.from(JwsHeader.with(MacAlgorithm.HS256).build(), claims));
    }

    public Jwt decode(String token) {
        return decoder.decode(token);
    }

    public Duration lifetime() {
        return lifetime;
    }

    private static byte[] decodeKey(String secretBase64) {
        byte[] key;
        try {
            key = Base64.getDecoder().decode(secretBase64);
        } catch (IllegalArgumentException exception) {
            throw new IllegalArgumentException("golaryx.jwt.secret-base64 must be valid Base64");
        }
        Assert.isTrue(key.length >= 32, "golaryx.jwt.secret-base64 must encode at least 32 bytes");
        return key;
    }
}
