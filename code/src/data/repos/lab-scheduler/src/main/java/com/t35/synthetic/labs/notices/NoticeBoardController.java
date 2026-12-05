// team-created synthetic (T35): fictional code for testing ProofPath. Not from any real system.
package com.t35.synthetic.labs.notices;

import org.springframework.http.MediaType;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;

@RestController
@RequestMapping("/api/notices")
public class NoticeBoardController {

    private final LabNoticeRenderer renderer;

    public NoticeBoardController(LabNoticeRenderer renderer) {
        this.renderer = renderer;
    }

    @PostMapping(value = "/preview", produces = MediaType.TEXT_HTML_VALUE)
    public String preview(@RequestParam String title, @RequestParam String body, @RequestParam String postedBy) {
        return renderer.render(title, body, postedBy);
    }
}
