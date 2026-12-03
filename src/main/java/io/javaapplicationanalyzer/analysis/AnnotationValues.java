package io.javaapplicationanalyzer.analysis;

import io.javaapplicationanalyzer.analysis.syntax.Syntax.*;
import java.util.*;

/** The shared syntax-to-annotation-value boundary, independent of frameworks. */
final class AnnotationValues {
    private AnnotationValues(){}
    static ExpressionTree argument(AnnotationTree annotation,String key){
        if(annotation==null)return null;
        for(ExpressionTree e:annotation.getArguments()){
            if(e instanceof AssignmentTree){AssignmentTree x=(AssignmentTree)e;if(x.getVariable().toString().equals(key))return x.getExpression();}
            else if(key.equals("value"))return e;
        }
        return null;
    }
    static List<? extends ExpressionTree> elements(ExpressionTree value){
        if(value==null)return Collections.emptyList();
        if(value instanceof NewArrayTree){List<? extends ExpressionTree> values=((NewArrayTree)value).getInitializers();return values==null?Collections.emptyList():values;}
        return Collections.singletonList(value);
    }
}
