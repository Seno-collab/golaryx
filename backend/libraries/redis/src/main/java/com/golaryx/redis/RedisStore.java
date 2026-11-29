package com.golaryx.redis;

import java.time.Duration;
import java.util.Objects;
import java.util.Optional;
import java.util.function.Supplier;

import org.springframework.data.redis.core.StringRedisTemplate;

/** Common operations for Redis string keys, including JSON serialized by callers. */
public final class RedisStore {
    private static final Duration MIN_CACHE_TTL = Duration.ofMillis(1);
    private final StringRedisTemplate redis;

    RedisStore(StringRedisTemplate redis) {
        this.redis = redis;
    }

    public Optional<String> get(String key) {
        return Optional.ofNullable(redis.opsForValue().get(key));
    }

    /**
     * Loads and caches a value on a cache miss. An empty loader result leaves the key absent.
     * Concurrent misses may each call the loader, but a cache fill never overwrites an existing key.
     */
    public Optional<String> getOrLoad(String key, Duration ttl, Supplier<Optional<String>> loader) {
        Objects.requireNonNull(loader, "loader");
        if (ttl.compareTo(MIN_CACHE_TTL) < 0) {
            throw new IllegalArgumentException("Cache TTL must be at least one millisecond");
        }

        return get(key).or(() -> loader.get().map(value -> {
            if (add(key, value, ttl)) {
                return value;
            }
            return get(key).orElse(value);
        }));
    }

    /** Creates a key only when it is absent. */
    public boolean add(String key, String value) {
        return Boolean.TRUE.equals(redis.opsForValue().setIfAbsent(key, value));
    }

    public boolean add(String key, String value, Duration ttl) {
        return Boolean.TRUE.equals(redis.opsForValue().setIfAbsent(key, value, ttl));
    }

    public void set(String key, String value) {
        redis.opsForValue().set(key, value);
    }

    public void set(String key, String value, Duration ttl) {
        redis.opsForValue().set(key, value, ttl);
    }

    public boolean exists(String key) {
        return Boolean.TRUE.equals(redis.hasKey(key));
    }

    public boolean expire(String key, Duration ttl) {
        return Boolean.TRUE.equals(redis.expire(key, ttl));
    }

    public boolean delete(String key) {
        return Boolean.TRUE.equals(redis.delete(key));
    }
}
