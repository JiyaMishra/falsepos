// team-created synthetic (T35): fictional code for testing ProofPath. Not from any real system.
package com.t35.synthetic.fleet.security;

import com.t35.synthetic.fleet.model.WorkOrderHeader;
import org.springframework.security.access.AccessDeniedException;
import org.springframework.security.core.Authentication;
import org.springframework.security.core.GrantedAuthority;
import org.springframework.stereotype.Component;

@Component
public class WorkOrderAccessPolicy {

    public void assertCanView(Authentication auth, WorkOrderHeader header) {
        if (auth == null || !auth.isAuthenticated()) {
            throw new AccessDeniedException("not authenticated");
        }
        if (hasAuthority(auth, "ROLE_FLEET_ADMIN")) {
            return;
        }
        if (!header.depotCode().equals(depotOf(auth))) {
            throw new AccessDeniedException("work order belongs to another depot");
        }
    }

    public void assertCanEdit(Authentication auth, WorkOrderHeader header) {
        assertCanView(auth, header);
        if (!hasAuthority(auth, "ROLE_DEPOT_SUPERVISOR") && !hasAuthority(auth, "ROLE_FLEET_ADMIN")) {
            throw new AccessDeniedException("supervisor role required");
        }
    }

    /** The depot code is issued by the SSO as an authority named DEPOT_<code>. */
    public String depotOf(Authentication auth) {
        return auth.getAuthorities().stream()
                .map(GrantedAuthority::getAuthority)
                .filter(a -> a.startsWith("DEPOT_"))
                .map(a -> a.substring("DEPOT_".length()))
                .findFirst()
                .orElseThrow(() -> new AccessDeniedException("no depot assigned"));
    }

    private boolean hasAuthority(Authentication auth, String name) {
        return auth.getAuthorities().stream().anyMatch(a -> a.getAuthority().equals(name));
    }
}
