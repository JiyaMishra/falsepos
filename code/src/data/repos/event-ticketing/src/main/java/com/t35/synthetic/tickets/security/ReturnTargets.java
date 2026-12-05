// team-created synthetic (T35): fictional code for testing ProofPath. Not from any real system.
package com.t35.synthetic.tickets.security;

import java.net.URI;
import java.net.URISyntaxException;
import java.util.Locale;
import java.util.Set;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.stereotype.Component;

/** Exact-host allowlist for post-logout redirects. */
@Component
public class ReturnTargets {

    private final Set<String> allowedHosts;

    public ReturnTargets(@Value("${tickets.return-hosts}") Set<String> allowedHosts) {
        this.allowedHosts = allowedHosts;
    }

    public boolean isAllowed(String target) {
        if (target == null || target.isBlank()) {
            return false;
        }
        try {
            URI uri = new URI(target);
            if (!"https".equalsIgnoreCase(uri.getScheme()) || uri.getHost() == null) {
                return false;
            }
            return allowedHosts.contains(uri.getHost().toLowerCase(Locale.ROOT));
        } catch (URISyntaxException e) {
            return false;
        }
    }
}
