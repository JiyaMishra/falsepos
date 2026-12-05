// team-created synthetic (T35): fictional code for testing ProofPath. Not from any real system.
package com.t35.synthetic.tickets.config;

import org.springframework.beans.factory.annotation.Value;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.web.client.RestClient;

@Configuration
public class PaymentGatewayConfig {

    @Bean
    RestClient gatewayClient(RestClient.Builder builder,
                             @Value("${tickets.gateway.base-url}") String baseUrl,
                             @Value("${tickets.gateway.secret}") String gatewaySecret) {
        return builder.baseUrl(baseUrl)
                .defaultHeaders(h -> h.setBearerAuth(gatewaySecret))
                .build();
    }
}
