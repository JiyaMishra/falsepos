// team-created synthetic (T35): fictional code for testing ProofPath. Not from any real system.
package com.t35.synthetic.tickets.view;

import com.t35.synthetic.tickets.model.Event;
import org.springframework.stereotype.Component;

@Component
public class EventPageRenderer {

    public String render(Event event) {
        StringBuilder html = new StringBuilder("<article class=\"event\">");
        html.append("<h1>").append(HtmlText.escape(event.title())).append("</h1>");
        html.append("<p class=\"venue\">").append(event.venueName()).append("</p>");
        html.append("<time>").append(HtmlText.escape(event.startsAt())).append("</time>");
        html.append("</article>");
        return html.toString();
    }
}
