// team-created synthetic (T35): fictional code for testing ProofPath. Not from any real system.
package com.t35.synthetic.tickets.view;

import com.t35.synthetic.tickets.model.Organizer;
import com.vendor.richtext.RichTextSanitizer;
import org.springframework.stereotype.Component;

@Component
public class OrganizerBioRenderer {

    private final RichTextSanitizer sanitizer;

    public OrganizerBioRenderer(RichTextSanitizer sanitizer) {
        this.sanitizer = sanitizer;
    }

    public String render(Organizer organizer) {
        String safeBio = sanitizer.clean(organizer.bioHtml(), "organizer-bio");
        return "<section class=\"organizer\"><h2>" + HtmlText.escape(organizer.displayName()) + "</h2>"
                + "<div class=\"bio\">" + safeBio + "</div></section>";
    }
}
