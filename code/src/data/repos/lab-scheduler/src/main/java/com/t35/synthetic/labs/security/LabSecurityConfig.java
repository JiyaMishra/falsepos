// team-created synthetic (T35): fictional code for testing ProofPath. Not from any real system.
package com.t35.synthetic.labs.security;

import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.security.config.Customizer;
import org.springframework.security.config.annotation.web.builders.HttpSecurity;
import org.springframework.security.web.SecurityFilterChain;

@Configuration
public class LabSecurityConfig {

    @Bean
    SecurityFilterChain labChain(HttpSecurity http) throws Exception {
        http.csrf(csrf -> csrf.ignoringRequestMatchers("/api/instruments/**", "/api/kiosk/**"))
            .authorizeHttpRequests(auth -> auth
                // Instruments authenticate with a signed token, checked by InstrumentTokenFilter.
                .requestMatchers("/api/instruments/**").permitAll()
                // Kiosks in the lab corridors are unattended terminals.
                .requestMatchers("/api/kiosk/**").permitAll()
                .requestMatchers("/api/**").authenticated()
                .anyRequest().denyAll())
            .httpBasic(Customizer.withDefaults());
        return http.build();
    }
}
