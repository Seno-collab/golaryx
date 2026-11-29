package com.golaryx.logger.http;

import java.util.List;

import org.springframework.boot.context.properties.ConfigurationProperties;
import org.springframework.boot.context.properties.bind.DefaultValue;

@ConfigurationProperties("golaryx.logging.http")
public record HttpLoggingProperties(
        @DefaultValue("false") boolean logRequestBody,
        @DefaultValue("false") boolean logResponseBody,
        @DefaultValue("4096") int maxBodyBytes,
        List<String> maskedKeys) {

    public HttpLoggingProperties {
        if (maxBodyBytes <= 0) {
            throw new IllegalArgumentException("golaryx.logging.http.max-body-bytes must be positive");
        }
        maskedKeys = maskedKeys == null ? List.of() : List.copyOf(maskedKeys);
    }
}
