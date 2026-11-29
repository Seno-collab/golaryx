package com.golaryx.redis;

import java.time.Duration;
import java.util.Optional;

import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.mockito.Mock;
import org.mockito.junit.jupiter.MockitoExtension;
import org.springframework.data.redis.core.StringRedisTemplate;
import org.springframework.data.redis.core.ValueOperations;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.verifyNoMoreInteractions;
import static org.mockito.Mockito.when;

@ExtendWith(MockitoExtension.class)
class RedisStoreTests {
    private static final String KEY = "commerce:catalog:product:42:name";
    private static final Duration TTL = Duration.ofMinutes(5);

    @Mock
    private StringRedisTemplate redis;

    @Mock
    private ValueOperations<String, String> values;

    private RedisStore store;

    @BeforeEach
    void setUp() {
        when(redis.opsForValue()).thenReturn(values);
        store = new RedisStore(redis);
    }

    @Test
    void returnsCachedValueWithoutCallingLoader() {
        when(values.get(KEY)).thenReturn("cached");

        var result = store.getOrLoad(KEY, TTL, () -> {
            throw new AssertionError("Cache hit must not call the loader");
        });

        assertThat(result).contains("cached");
    }

    @Test
    void cachesLoadedValueWithTtlOnMiss() {
        when(values.setIfAbsent(KEY, "loaded", TTL)).thenReturn(true);

        assertThat(store.getOrLoad(KEY, TTL, () -> Optional.of("loaded"))).contains("loaded");
    }

    @Test
    void leavesKeyAbsentWhenLoaderReturnsEmpty() {
        assertThat(store.getOrLoad(KEY, TTL, Optional::empty)).isEmpty();

        verify(values).get(KEY);
        verifyNoMoreInteractions(values);
    }

    @Test
    void returnsValueWrittenByAnotherCallerDuringLoad() {
        when(values.get(KEY)).thenReturn(null, "other caller");
        when(values.setIfAbsent(KEY, "loaded", TTL)).thenReturn(false);

        assertThat(store.getOrLoad(KEY, TTL, () -> Optional.of("loaded"))).contains("other caller");
    }
}
