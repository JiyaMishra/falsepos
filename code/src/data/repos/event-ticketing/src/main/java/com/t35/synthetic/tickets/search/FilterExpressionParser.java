// team-created synthetic (T35): fictional code for testing ProofPath. Not from any real system.
package com.t35.synthetic.tickets.search;

import org.synthetic.libs.jsonpath.CompiledPath;
import org.synthetic.libs.jsonpath.JsonPathLite;
import org.springframework.stereotype.Component;

@Component
public class FilterExpressionParser {

    public CompiledPath parse(String userExpression) {
        return JsonPathLite.compile(userExpression);
    }
}
