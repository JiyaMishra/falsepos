// team-created synthetic (T35): fictional code for testing ProofPath. Not from any real system.
package com.t35.synthetic.tickets.web;

import com.t35.synthetic.tickets.orders.EventCatalog;
import com.t35.synthetic.tickets.view.EventPageRenderer;
import com.t35.synthetic.tickets.view.OrganizerBioRenderer;
import com.t35.synthetic.tickets.view.ReviewSnippetRenderer;
import org.springframework.http.MediaType;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.RestController;

@RestController
public class EventPageController {

    private final EventCatalog catalog;
    private final EventPageRenderer eventRenderer;
    private final ReviewSnippetRenderer reviewRenderer;
    private final OrganizerBioRenderer organizerRenderer;

    public EventPageController(EventCatalog catalog, EventPageRenderer eventRenderer,
                               ReviewSnippetRenderer reviewRenderer, OrganizerBioRenderer organizerRenderer) {
        this.catalog = catalog;
        this.eventRenderer = eventRenderer;
        this.reviewRenderer = reviewRenderer;
        this.organizerRenderer = organizerRenderer;
    }

    @GetMapping(value = "/events/{id}", produces = MediaType.TEXT_HTML_VALUE)
    public String eventPage(@PathVariable long id) {
        return eventRenderer.render(catalog.event(id)) + reviewRenderer.render(catalog.reviews(id));
    }

    @GetMapping(value = "/organizers/{id}", produces = MediaType.TEXT_HTML_VALUE)
    public String organizerPage(@PathVariable long id) {
        return organizerRenderer.render(catalog.organizer(id));
    }
}
