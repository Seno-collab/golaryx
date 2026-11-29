package com.golaryx.commerce.bootstrap;

import org.springframework.boot.SpringApplication;
import org.springframework.boot.autoconfigure.AutoConfigurationPackage;
import org.springframework.boot.autoconfigure.SpringBootApplication;

@SpringBootApplication(scanBasePackages = CommerceApplication.BASE_PACKAGE)
@AutoConfigurationPackage(basePackages = CommerceApplication.BASE_PACKAGE)
public class CommerceApplication {
    static final String BASE_PACKAGE = "com.golaryx.commerce";

    public static void main(String[] args) {
        SpringApplication.run(CommerceApplication.class, args);
    }
}
