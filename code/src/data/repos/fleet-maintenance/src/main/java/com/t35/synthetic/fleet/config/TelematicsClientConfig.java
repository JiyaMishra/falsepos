// team-created synthetic (T35): fictional code for testing ProofPath. Not from any real system.
package com.t35.synthetic.fleet.config;

import org.springframework.beans.factory.annotation.Value;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.web.client.RestClient;

@Configuration
public class TelematicsClientConfig {

    @Value("${fleet.telematics.api-key}")
    private String telematicsApiKey;

    @Value("${fleet.telematics.base-url:https://telematics.example.invalid}")
    private String baseUrl;

    @Bean
    RestClient telematicsClient(RestClient.Builder builder) {
        return builder.baseUrl(baseUrl)
                .defaultHeader("X-Api-Key", telematicsApiKey)
                .build();
    }
}
