package com.golaryx.logger.http;

import java.util.HashSet;
import java.util.List;
import java.util.Locale;
import java.util.Set;

import tools.jackson.core.JacksonException;
import tools.jackson.databind.DeserializationFeature;
import tools.jackson.databind.JsonNode;
import tools.jackson.databind.json.JsonMapper;
import tools.jackson.databind.node.ObjectNode;
import tools.jackson.databind.node.StringNode;

final class JsonBodyRedactor {
    private static final Set<String> DEFAULT_KEYS = Set.of(
            "password", "passwordHash", "oldPassword", "currentPassword", "newPassword", "confirmPassword",
            "token", "accessToken", "refreshToken", "idToken", "tokenHash", "resetToken", "csrfToken",
            "secret", "clientSecret", "apiKey", "authorization", "cookie", "setCookie", "credentials");
    private static final StringNode MASK = StringNode.valueOf("***");

    private final JsonMapper mapper = JsonMapper.builder()
            .enable(DeserializationFeature.FAIL_ON_TRAILING_TOKENS)
            .build();
    private final Set<String> maskedKeys = new HashSet<>();

    JsonBodyRedactor(List<String> additionalKeys) {
        DEFAULT_KEYS.forEach(key -> maskedKeys.add(normalize(key)));
        additionalKeys.forEach(key -> maskedKeys.add(normalize(key.strip())));
    }

    String redact(byte[] body) {
        if (body.length == 0) {
            return "-";
        }
        try {
            JsonNode root = mapper.readTree(body);
            if (root == null || (!root.isObject() && !root.isArray())) {
                return "[omitted]";
            }
            redact(root);
            return mapper.writeValueAsString(root);
        }
        catch (JacksonException ignored) {
            return "[omitted]";
        }
    }

    private void redact(JsonNode node) {
        if (node instanceof ObjectNode object) {
            for (var field : object.properties()) {
                if (maskedKeys.contains(normalize(field.getKey()))) {
                    field.setValue(MASK);
                }
                else {
                    redact(field.getValue());
                }
            }
        }
        else if (node.isArray()) {
            node.forEach(this::redact);
        }
    }

    private static String normalize(String key) {
        return key.toLowerCase(Locale.ROOT).replace("_", "").replace("-", "");
    }
}
