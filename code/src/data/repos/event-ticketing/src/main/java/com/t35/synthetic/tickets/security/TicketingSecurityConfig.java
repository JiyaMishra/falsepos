// team-created synthetic (T35): fictional code for testing ProofPath. Not from any real system.
package com.t35.synthetic.tickets.security;

import org.springframework.beans.factory.annotation.Value;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.security.config.Customizer;
import org.springframework.security.config.annotation.web.builders.HttpSecurity;
import org.springframework.security.web.SecurityFilterChain;

@Configuration
public class TicketingSecurityConfig {

    @Value("${tickets.preview.public}")
    private boolean publicPreview;

    @Bean
    SecurityFilterChain ticketingChain(HttpSecurity http) throws Exception {
        http.authorizeHttpRequests(auth -> {
            auth.requestMatchers("/events/**", "/organizers/**", "/account/logout").permitAll();
            if (publicPreview) {
                auth.requestMatchers("/api/preview/**").permitAll();
            }
            auth.requestMatchers("/api/**", "/checkout/**").authenticated();
            auth.anyRequest().denyAll();
        }).formLogin(Customizer.withDefaults());
        return http.build();
    }
}
