// team-created synthetic (T35): fictional code for testing ProofPath. Not from any real system.
package com.t35.synthetic.labs.notices;

import org.springframework.stereotype.Component;
import org.springframework.web.util.HtmlUtils;

@Component
public class LabNoticeRenderer {

    public String render(String title, String body, String postedBy) {
        StringBuilder html = new StringBuilder("<div class=\"notice\">");
        html.append("<h3>").append(HtmlUtils.htmlEscape(title)).append("</h3>");
        html.append("<p>").append(HtmlUtils.htmlEscape(body)).append("</p>");
        html.append("<small>").append(HtmlUtils.htmlEscape(postedBy)).append("</small>");
        return html.append("</div>").toString();
    }
}
