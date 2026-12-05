// team-created synthetic (T35): fictional code for testing ProofPath. Not from any real system.
package com.t35.synthetic.tickets.web;

import com.t35.synthetic.tickets.security.ReturnTargets;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import java.io.IOException;
import org.springframework.stereotype.Controller;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RequestParam;

@Controller
@RequestMapping("/account")
public class AccountController {

    private final ReturnTargets returnTargets;

    public AccountController(ReturnTargets returnTargets) {
        this.returnTargets = returnTargets;
    }

    @GetMapping("/logout")
    public void logout(@RequestParam(required = false) String returnTo,
                       HttpServletRequest request, HttpServletResponse response) throws IOException {
        request.getSession().invalidate();
        String target = returnTargets.isAllowed(returnTo) ? returnTo : "/";
        response.sendRedirect(target);
    }
}
