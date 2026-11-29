package com.golaryx.redis;

import org.springframework.boot.autoconfigure.AutoConfiguration;
import org.springframework.boot.autoconfigure.condition.ConditionalOnMissingBean;
import org.springframework.boot.autoconfigure.condition.ConditionalOnSingleCandidate;
import org.springframework.boot.data.redis.autoconfigure.DataRedisAutoConfiguration;
import org.springframework.context.annotation.Bean;
import org.springframework.data.redis.core.StringRedisTemplate;

@AutoConfiguration(after = DataRedisAutoConfiguration.class)
@ConditionalOnSingleCandidate(StringRedisTemplate.class)
public class RedisStoreAutoConfiguration {
    @Bean
    @ConditionalOnMissingBean
    RedisStore redisStore(StringRedisTemplate redis) {
        return new RedisStore(redis);
    }
}
