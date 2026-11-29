package com.golaryx.jwt;

import java.time.Duration;

import org.springframework.beans.factory.annotation.Value;
import org.springframework.boot.autoconfigure.AutoConfiguration;
import org.springframework.boot.autoconfigure.condition.ConditionalOnMissingBean;
import org.springframework.boot.autoconfigure.condition.ConditionalOnProperty;
import org.springframework.context.annotation.Bean;

@AutoConfiguration
@ConditionalOnProperty(prefix = "golaryx.jwt", name = "issuer")
public class JwtAutoConfiguration {
    @Bean
    @ConditionalOnMissingBean
    JwtTokens jwtTokens(@Value("${golaryx.jwt.secret-base64}") String secretBase64,
            @Value("${golaryx.jwt.issuer}") String issuer,
            @Value("${golaryx.jwt.audience}") String audience,
            @Value("${golaryx.jwt.ttl:15m}") Duration lifetime) {
        return new JwtTokens(secretBase64, issuer, audience, lifetime);
    }
}
