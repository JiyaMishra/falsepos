// team-created synthetic (T35): fictional code for testing ProofPath. Not from any real system.
package com.t35.synthetic.tickets.view;

import com.t35.synthetic.tickets.model.Review;
import java.util.List;
import org.springframework.stereotype.Component;

@Component
public class ReviewSnippetRenderer {

    public String render(List<Review> reviews) {
        StringBuilder html = new StringBuilder("<ul class=\"reviews\">");
        for (Review r : reviews) {
            html.append("<li><strong>").append(HtmlText.escape(r.headline())).append("</strong>")
                .append("<span>").append(HtmlText.escape(r.authorName())).append("</span>")
                .append("<p>").append(HtmlText.escape(r.body())).append("</p>")
                .append("<em>").append(r.stars()).append("/5</em></li>");
        }
        return html.append("</ul>").toString();
    }
}
