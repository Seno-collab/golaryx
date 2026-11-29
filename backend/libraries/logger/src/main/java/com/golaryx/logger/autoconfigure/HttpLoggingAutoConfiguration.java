package com.golaryx.logger.autoconfigure;

import com.golaryx.logger.http.HttpLoggingFilter;
import com.golaryx.logger.http.HttpLoggingProperties;
import jakarta.servlet.http.HttpServletRequest;
import org.springframework.boot.autoconfigure.AutoConfiguration;
import org.springframework.boot.autoconfigure.condition.ConditionalOnClass;
import org.springframework.boot.autoconfigure.condition.ConditionalOnProperty;
import org.springframework.boot.autoconfigure.condition.ConditionalOnWebApplication;
import org.springframework.boot.context.properties.EnableConfigurationProperties;
import org.springframework.boot.web.servlet.FilterRegistrationBean;
import org.springframework.context.annotation.Bean;
import org.springframework.core.Ordered;
import org.springframework.web.servlet.HandlerMapping;
import tools.jackson.databind.json.JsonMapper;

@AutoConfiguration
@ConditionalOnWebApplication(type = ConditionalOnWebApplication.Type.SERVLET)
@ConditionalOnClass({HttpServletRequest.class, HandlerMapping.class, JsonMapper.class})
@ConditionalOnProperty(prefix = "golaryx.logging.http", name = "enabled", matchIfMissing = true)
@EnableConfigurationProperties(HttpLoggingProperties.class)
public class HttpLoggingAutoConfiguration {
    @Bean
    FilterRegistrationBean<HttpLoggingFilter> golaryxHttpLoggingFilter(HttpLoggingProperties properties) {
        var registration = new FilterRegistrationBean<>(new HttpLoggingFilter(properties));
        registration.setOrder(Ordered.HIGHEST_PRECEDENCE + 10);
        return registration;
    }
}
