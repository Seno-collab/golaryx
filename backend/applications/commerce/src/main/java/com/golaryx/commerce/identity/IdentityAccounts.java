package com.golaryx.commerce.identity;

import java.util.Locale;

import org.springframework.jdbc.core.simple.JdbcClient;
import org.springframework.security.core.userdetails.User;
import org.springframework.security.core.userdetails.UserDetails;
import org.springframework.security.core.userdetails.UserDetailsService;
import org.springframework.security.core.userdetails.UsernameNotFoundException;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.stereotype.Service;

@Service
class IdentityAccounts implements UserDetailsService {
    private final JdbcClient jdbc;
    private final PasswordEncoder passwordEncoder;

    IdentityAccounts(JdbcClient jdbc, PasswordEncoder passwordEncoder) {
        this.jdbc = jdbc;
        this.passwordEncoder = passwordEncoder;
    }

    String register(String email, String password) {
        String normalizedEmail = normalizeEmail(email);
        jdbc.sql("INSERT INTO identity_accounts (email, password_hash) VALUES (:email, :passwordHash)")
                .param("email", normalizedEmail)
                .param("passwordHash", passwordEncoder.encode(password))
                .update();
        return normalizedEmail;
    }

    @Override
    public UserDetails loadUserByUsername(String username) {
        String email = normalizeEmail(username);
        return jdbc.sql("SELECT email, password_hash FROM identity_accounts WHERE email = :email")
                .param("email", email)
                .query((row, rowNumber) -> User.withUsername(row.getString("email"))
                        .password(row.getString("password_hash"))
                        .roles("USER")
                        .build())
                .optional()
                .orElseThrow(() -> new UsernameNotFoundException("Account not found"));
    }

    static String normalizeEmail(String email) {
        return email.strip().toLowerCase(Locale.ROOT);
    }
}
