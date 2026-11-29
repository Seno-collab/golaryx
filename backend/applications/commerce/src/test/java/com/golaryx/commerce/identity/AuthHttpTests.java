package com.golaryx.commerce.identity;

import java.io.IOException;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.security.Principal;
import java.security.SecureRandom;
import java.time.Duration;
import java.time.Instant;
import java.util.Base64;
import java.util.List;
import java.util.Map;
import java.util.UUID;

import com.golaryx.commerce.bootstrap.CommerceApplication;
import com.golaryx.jwt.JwtTokens;
import javax.crypto.spec.SecretKeySpec;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.boot.test.system.CapturedOutput;
import org.springframework.boot.test.system.OutputCaptureExtension;
import org.springframework.boot.test.web.server.LocalServerPort;
import org.springframework.jdbc.core.simple.JdbcClient;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.security.oauth2.jose.jws.MacAlgorithm;
import org.springframework.security.oauth2.jwt.JwsHeader;
import org.springframework.security.oauth2.jwt.JwtClaimsSet;
import org.springframework.security.oauth2.jwt.JwtEncoderParameters;
import org.springframework.security.oauth2.jwt.NimbusJwtEncoder;
import org.springframework.test.context.DynamicPropertyRegistry;
import org.springframework.test.context.DynamicPropertySource;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RestController;
import tools.jackson.databind.json.JsonMapper;

import static org.assertj.core.api.Assertions.assertThat;
import static org.awaitility.Awaitility.await;

@ExtendWith(OutputCaptureExtension.class)
@SpringBootTest(classes = {CommerceApplication.class, AuthHttpTests.ProtectedEndpoint.class},
        webEnvironment = SpringBootTest.WebEnvironment.RANDOM_PORT,
        properties = {"spring.datasource.url=jdbc:h2:mem:commerce_identity_test", "server.address=127.0.0.1",
                "golaryx.logging.http.log-request-body=true", "golaryx.logging.http.log-response-body=true"})
class AuthHttpTests {
    private static final String EMAIL = "customer@example.test";
    private static final String PASSWORD = "Strong-Test-Pass!42";
    private static final byte[] SIGNING_KEY = new SecureRandom().generateSeed(32);
    private static final String CREDENTIALS = """
            {"email":"Customer@Example.Test","password":"%s"}
            """.formatted(PASSWORD);

    private final HttpClient client = HttpClient.newBuilder().connectTimeout(Duration.ofSeconds(5)).build();
    private final JsonMapper json = new JsonMapper();

    @LocalServerPort
    private int port;

    @Autowired
    private JdbcClient jdbc;

    @Autowired
    private PasswordEncoder passwordEncoder;

    @Autowired
    private JwtTokens jwtTokens;

    @DynamicPropertySource
    static void jwtSigningKey(DynamicPropertyRegistry properties) {
        properties.add("golaryx.jwt.secret-base64", () -> Base64.getEncoder().encodeToString(SIGNING_KEY));
    }

    @Test
    void echoesValidUuidV7AndGeneratesTraceIdsForDeniedRequests(CapturedOutput output) throws Exception {
        String header = "X-Trace-Id";
        String valid = "017f22e2-79b0-7cc3-98c4-dc0c0c07398f";
        String invalid = "89bc0dfc-a6ba-4dc2-9cd9-7c0fce97632a";
        String path = "/test/identity/principal";

        var forwarded = send(request(path).header(header, valid).GET());
        assertThat(forwarded.statusCode()).isEqualTo(401);
        assertThat(forwarded.headers().allValues(header)).containsExactly(valid);

        long before = System.currentTimeMillis();
        var replaced = send(request(path).header(header, invalid).GET());
        var generated = send(request(path).GET());
        assertThat(replaced.statusCode()).isEqualTo(401);
        assertThat(generated.statusCode()).isEqualTo(401);
        String replacementId = replaced.headers().firstValue(header).orElseThrow();
        String generatedId = generated.headers().firstValue(header).orElseThrow();
        assertThat(replacementId).isNotEqualTo(generatedId);
        for (String id : List.of(replacementId, generatedId)) {
            UUID uuid = UUID.fromString(id);
            assertThat(uuid.version()).isEqualTo(7);
            assertThat(uuid.variant()).isEqualTo(2);
            assertThat(uuid.getMostSignificantBits() >>> 16).isBetween(before, System.currentTimeMillis());
        }

        await().atMost(Duration.ofSeconds(5)).untilAsserted(() -> {
            List<String> logs = output.getAll().lines().filter(line -> line.contains("http method=")).toList();
            for (String id : List.of(valid, replacementId, generatedId)) {
                assertThat(logs).anySatisfy(line -> assertThat(line)
                        .contains("traceId=" + id, "http method=GET route=- status=401"));
            }
            assertThat(logs).noneMatch(line -> line.contains(invalid));
        });
    }

    @Test
    void masksAuthAndNestedJsonInLogsWithoutChangingHttpBodies(CapturedOutput output) throws Exception {
        String email = "http-logging@example.test";
        String credentials = CREDENTIALS.replace("Customer@Example.Test", email);
        assertThat(send(post("/api/auth/register", credentials)).statusCode()).isEqualTo(201);
        var login = send(post("/api/auth/login", credentials));
        assertThat(login.statusCode()).isEqualTo(200);
        String loginTraceId = login.headers().firstValue("X-Trace-Id").orElseThrow();
        var loginBody = json.readTree(login.body());
        String accessToken = loginBody.get("accessToken").asString();
        String refreshToken = loginBody.get("refreshToken").asString();
        assertThat(accessToken).isNotBlank();
        assertThat(refreshToken).isNotBlank();

        String path = "/test/identity/http-log/private-path?secret=private-query";
        String nested = """
                {"items":[{"Access_Token":"private-token","PHONE":"private-phone","count":2}]}
                """;
        String masked = "{\"items\":[{\"Access_Token\":\"***\",\"PHONE\":\"***\",\"count\":2}]}";
        String oversized = "{\"value\":\"" + "private-large".repeat(400) + "\"}";
        String malformed = "{\"value\":\"private-malformed\"} trailing-data";

        assertThat(send(post(path, nested)).statusCode()).isEqualTo(401);
        for (String body : List.of(nested, oversized, malformed)) {
            var echo = send(post(path, body).header("Authorization", "Bearer " + accessToken));
            assertThat(echo.statusCode()).isEqualTo(200);
            assertThat(echo.body()).isEqualTo(body);
        }

        await().atMost(Duration.ofSeconds(5)).untilAsserted(() -> {
            List<String> logs = output.getAll().lines().filter(line -> line.contains("http method=")).toList();
            assertThat(logs).anySatisfy(line -> assertThat(line).contains("route=/api/auth/login status=200",
                    "traceId=" + loginTraceId,
                    "requestBody={\"email\":\"***\",\"password\":\"***\"}",
                    "\"accessToken\":\"***\"", "\"refreshToken\":\"***\""));
            assertThat(logs).anySatisfy(line -> assertThat(line).contains("route=- status=401"));
            assertThat(logs).anySatisfy(line -> assertThat(line).contains("route=/test/identity/http-log/{id}",
                    "requestBody=" + masked, "responseBody=" + masked));
            assertThat(logs.stream().filter(line -> line.contains("route=/test/identity/http-log/{id}")
                    && line.contains("requestBody=[omitted] responseBody=[omitted]")).count()).isEqualTo(2);
            assertThat(String.join("\n", logs)).doesNotContain(email, PASSWORD, accessToken, refreshToken,
                    "private-path", "private-query", "private-token", "private-phone", "private-large",
                    "private-malformed");
        });
    }

    @Test
    void registersRotatesRefreshTokensAndRevokesOnlyTheAffectedSession() throws Exception {
        for (String weakPassword : List.of("Short!", "only-lowercase!", "Has Upper But No Symbols")) {
            String credentials = CREDENTIALS.replace(PASSWORD, weakPassword);
            assertThat(send(post("/api/auth/register", credentials)).statusCode()).isEqualTo(400);
        }
        var registered = send(post("/api/auth/register", CREDENTIALS));
        assertThat(registered.statusCode()).isEqualTo(201);
        assertThat(json.readTree(registered.body()).get("email").asString()).isEqualTo(EMAIL);
        assertThat(send(post("/api/auth/register", CREDENTIALS)).statusCode()).isEqualTo(409);

        String hash = jdbc.sql("SELECT password_hash FROM identity_accounts WHERE email = :email")
                .param("email", EMAIL)
                .query(String.class)
                .single();
        assertThat(hash).doesNotContain(PASSWORD);
        assertThat(passwordEncoder.matches(PASSWORD, hash)).isTrue();

        String wrongCredentials = CREDENTIALS.replace(PASSWORD, "wrong-password");
        assertThat(send(post("/api/auth/login", wrongCredentials)).statusCode()).isEqualTo(401);
        assertThat(send(request("/test/identity/principal").GET()).statusCode()).isEqualTo(401);
        assertThat(send(post("/api/auth/logout", "")).statusCode()).isEqualTo(401);

        var login = send(post("/api/auth/login", CREDENTIALS));
        assertThat(login.statusCode()).isEqualTo(200);
        assertThat(login.headers().allValues("Set-Cookie")).isEmpty();
        assertThat(login.headers().firstValue("Cache-Control")).hasValue("no-store");
        var loginBody = json.readTree(login.body());
        assertThat(loginBody.get("email").asString()).isEqualTo(EMAIL);
        assertThat(loginBody.get("tokenType").asString()).isEqualTo("Bearer");
        assertThat(loginBody.get("expiresIn").asLong()).isPositive();
        String token = loginBody.get("accessToken").asString();
        String refreshToken = loginBody.get("refreshToken").asString();
        var authenticatedRequest = protectedRequest(token);
        assertThat(authenticatedRequest.statusCode()).isEqualTo(200);
        assertThat(authenticatedRequest.body()).isEqualTo(EMAIL);

        var claims = jwtTokens.decode(token).getClaims();
        String storedRefreshHash = jdbc.sql("SELECT token_hash FROM identity_refresh_tokens WHERE session_id = :id")
                .param("id", claims.get("sid"))
                .query(String.class)
                .single();
        assertThat(storedRefreshHash).matches("[0-9a-f]{64}").isNotEqualTo(refreshToken);

        var encoder = NimbusJwtEncoder.withSecretKey(new SecretKeySpec(SIGNING_KEY, "HmacSHA256"))
                .algorithm(MacAlgorithm.HS256)
                .build();
        var header = JwsHeader.with(MacAlgorithm.HS256).build();
        var wrongAudience = JwtClaimsSet.builder().claims(values -> values.putAll(claims))
                .audience(List.of("other-api"))
                .build();
        assertThat(protectedRequest(encoder.encode(JwtEncoderParameters.from(header, wrongAudience)).getTokenValue())
                .statusCode()).isEqualTo(401);

        var expired = JwtClaimsSet.builder().claims(values -> values.putAll(claims))
                .notBefore(Instant.now().minusSeconds(120))
                .issuedAt(Instant.now().minusSeconds(120))
                .expiresAt(Instant.now().minusSeconds(60))
                .build();
        assertThat(protectedRequest(encoder.encode(JwtEncoderParameters.from(header, expired)).getTokenValue())
                .statusCode()).isEqualTo(401);

        var secondLogin = send(post("/api/auth/login", CREDENTIALS));
        assertThat(secondLogin.statusCode()).isEqualTo(200);
        var secondLoginBody = json.readTree(secondLogin.body());
        String secondToken = secondLoginBody.get("accessToken").asString();
        String secondRefreshToken = secondLoginBody.get("refreshToken").asString();
        assertThat(secondToken).isNotEqualTo(token);

        assertThat(send(refreshRequest("a".repeat(43))).statusCode()).isEqualTo(401);
        var refreshed = send(refreshRequest(refreshToken));
        assertThat(refreshed.statusCode()).isEqualTo(200);
        assertThat(refreshed.headers().firstValue("Cache-Control")).hasValue("no-store");
        var refreshedBody = json.readTree(refreshed.body());
        String newToken = refreshedBody.get("accessToken").asString();
        String newRefreshToken = refreshedBody.get("refreshToken").asString();
        assertThat(newToken).isNotEqualTo(token);
        assertThat(newRefreshToken).isNotEqualTo(refreshToken);
        assertThat(jwtTokens.decode(newToken).getClaimAsString("sid")).isEqualTo(claims.get("sid"));
        assertThat(protectedRequest(newToken).statusCode()).isEqualTo(200);

        assertThat(send(refreshRequest(refreshToken)).statusCode()).isEqualTo(401);
        assertThat(protectedRequest(token).statusCode()).isEqualTo(401);
        assertThat(protectedRequest(newToken).statusCode()).isEqualTo(401);
        assertThat(send(refreshRequest(newRefreshToken)).statusCode()).isEqualTo(401);
        assertThat(protectedRequest(secondToken).statusCode()).isEqualTo(200);

        assertThat(send(post("/api/auth/logout", "").header("Authorization", "Bearer " + secondToken)).statusCode())
                .isEqualTo(204);
        assertThat(protectedRequest(secondToken).statusCode()).isEqualTo(401);
        assertThat(send(refreshRequest(secondRefreshToken)).statusCode()).isEqualTo(401);
    }

    @Test
    void concurrentRefreshCanConsumeTheTokenOnlyOnce() throws Exception {
        String credentials = CREDENTIALS.replace("Customer@Example.Test", "race@example.test");
        assertThat(send(post("/api/auth/register", credentials)).statusCode()).isEqualTo(201);
        var login = send(post("/api/auth/login", credentials));
        assertThat(login.statusCode()).isEqualTo(200);
        String refreshToken = json.readTree(login.body()).get("refreshToken").asString();
        var request = refreshRequest(refreshToken).build();

        var first = client.sendAsync(request, HttpResponse.BodyHandlers.ofString());
        var second = client.sendAsync(request, HttpResponse.BodyHandlers.ofString());
        var responses = List.of(first.join(), second.join());
        assertThat(responses).extracting(HttpResponse::statusCode).containsExactlyInAnyOrder(200, 401);

        var success = responses.stream().filter(response -> response.statusCode() == 200).findFirst().orElseThrow();
        String accessToken = json.readTree(success.body()).get("accessToken").asString();
        assertThat(protectedRequest(accessToken).statusCode()).isEqualTo(401);
    }

    @Test
    void refreshTokenCanLogOutAUserWithAPreExistingPassword() throws Exception {
        String email = "legacy@example.test";
        String legacyPassword = "legacy-password";
        jdbc.sql("INSERT INTO identity_accounts (email, password_hash) VALUES (:email, :hash)")
                .param("email", email)
                .param("hash", passwordEncoder.encode(legacyPassword))
                .update();

        String credentials = json.writeValueAsString(Map.of("email", email, "password", legacyPassword));
        var login = send(post("/api/auth/login", credentials));
        assertThat(login.statusCode()).isEqualTo(200);
        var loginBody = json.readTree(login.body());
        String firstAccessToken = loginBody.get("accessToken").asString();
        String firstRefreshToken = loginBody.get("refreshToken").asString();

        var refreshed = send(refreshRequest(firstRefreshToken));
        assertThat(refreshed.statusCode()).isEqualTo(200);
        var refreshedBody = json.readTree(refreshed.body());
        String accessToken = refreshedBody.get("accessToken").asString();
        String refreshToken = refreshedBody.get("refreshToken").asString();

        assertThat(send(post("/api/auth/logout", refreshBody(firstRefreshToken))).statusCode()).isEqualTo(401);
        assertThat(protectedRequest(accessToken).statusCode()).isEqualTo(200);
        assertThat(send(post("/api/auth/logout", refreshBody(refreshToken))).statusCode()).isEqualTo(204);
        assertThat(protectedRequest(firstAccessToken).statusCode()).isEqualTo(401);
        assertThat(protectedRequest(accessToken).statusCode()).isEqualTo(401);
        assertThat(send(refreshRequest(refreshToken)).statusCode()).isEqualTo(401);
    }

    private HttpRequest.Builder refreshRequest(String refreshToken) {
        return post("/api/auth/refresh", refreshBody(refreshToken));
    }

    private String refreshBody(String refreshToken) {
        return json.writeValueAsString(Map.of("refreshToken", refreshToken));
    }

    private HttpResponse<String> protectedRequest(String token) throws IOException, InterruptedException {
        return send(request("/test/identity/principal").header("Authorization", "Bearer " + token).GET());
    }

    private HttpRequest.Builder post(String path, String body) {
        return request(path).header("Content-Type", "application/json")
                .POST(HttpRequest.BodyPublishers.ofString(body));
    }

    private HttpRequest.Builder request(String path) {
        return HttpRequest.newBuilder(URI.create("http://127.0.0.1:" + port + path)).timeout(Duration.ofSeconds(5));
    }

    private HttpResponse<String> send(HttpRequest.Builder request) throws IOException, InterruptedException {
        return client.send(request.build(), HttpResponse.BodyHandlers.ofString());
    }

    @RestController
    static class ProtectedEndpoint {
        @GetMapping("/test/identity/principal")
        String principal(Principal principal) {
            return principal.getName();
        }

        @PostMapping(path = "/test/identity/http-log/{id}", produces = "application/json")
        String echo(@RequestBody String body) {
            return body;
        }
    }
}
