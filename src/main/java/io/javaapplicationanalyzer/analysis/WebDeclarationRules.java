package io.javaapplicationanalyzer.analysis;

import io.javaapplicationanalyzer.analysis.JavaDeclarationIndex.Unit;
import io.javaapplicationanalyzer.analysis.syntax.Syntax.*;
import java.util.*;

/** Static web security declaration semantics, independent of route output and policy. */
final class WebDeclarationRules {
    private WebDeclarationRules(){}
    enum Decision { RISK, CONTROL, UNRESOLVED }
    static final String CORS="org.springframework.web.bind.annotation.CrossOrigin";
    static final String HANDLER="org.springframework.web.bind.annotation.ExceptionHandler";
    static final String RATE_LIMIT_ANNOTATION="io.github.resilience4j.ratelimiter.annotation.RateLimiter";
    static final String RATE_LIMIT_RULE="RATE_LIMIT";
    static Decision cors(AnnotationTree annotation){
        boolean known=false,unknown=false;
        for(String key:Arrays.asList("value","origins","originPatterns")){
            ExpressionTree expression=AnnotationValues.argument(annotation,key);
            if(expression==null)continue;
            List<? extends ExpressionTree> values=AnnotationValues.elements(expression);
            if(values.isEmpty()){unknown=true;continue;}
            for(ExpressionTree e:values){
                if(!(e instanceof LiteralTree)||!(((LiteralTree)e).getValue() instanceof String)){unknown=true;continue;}
                String value=(String)((LiteralTree)e).getValue();
                if(value.equals("*"))return Decision.RISK;
                if(value.trim().isEmpty()||value.contains("${")||value.contains("#{"))unknown=true;
                else known=true;
            }
        }
        // Omitted/default origins, aliases and placeholders are not proof of a restricted policy.
        return known&&!unknown?Decision.CONTROL:Decision.UNRESOLVED;
    }
    static Decision errorReturn(Unit unit,ReturnTree returned,Map<String,String> receivers){
        ExpressionTree value=returned.getExpression();
        while(value instanceof ParenthesizedTree)value=((ParenthesizedTree)value).getExpression();
        if(value==null||value instanceof LiteralTree)return Decision.CONTROL;
        if(value instanceof MethodInvocationTree){
            MethodInvocationTree call=(MethodInvocationTree)value;
            if(call.getMethodSelect() instanceof MemberSelectTree&&call.getArguments().isEmpty()){
                MemberSelectTree select=(MemberSelectTree)call.getMethodSelect();
                String type=receivers.get(select.getExpression().toString());
                if(type!=null&&Arrays.asList("Exception","RuntimeException","Throwable","java.lang.Exception","java.lang.RuntimeException","java.lang.Throwable").contains(type)&&!unit.known.contains(type)&&select.getIdentifier().equals("getMessage"))return Decision.RISK;
            }
        }
        return Decision.UNRESOLVED;
    }
}
