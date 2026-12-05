// team-created synthetic (T35): fictional code for testing ProofPath. Not from any real system.
package com.t35.synthetic.labs.instruments;

import org.springframework.beans.factory.annotation.Value;
import org.springframework.boot.web.servlet.FilterRegistrationBean;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;

@Configuration
public class InstrumentFilterConfig {

    @Bean
    FilterRegistrationBean<InstrumentTokenFilter> instrumentTokenFilter(
            @Value("${labs.instruments.shared-secret}") String sharedSecret) {
        FilterRegistrationBean<InstrumentTokenFilter> registration =
                new FilterRegistrationBean<>(new InstrumentTokenFilter(sharedSecret));
        registration.addUrlPatterns("/api/instruments/*");
        registration.setOrder(1);
        return registration;
    }
}
