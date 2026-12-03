package io.javaapplicationanalyzer.analysis;

import io.javaapplicationanalyzer.analysis.JavaDeclarationIndex.Type;
import io.javaapplicationanalyzer.analysis.syntax.Syntax.*;
import java.util.*;

/** Java 호출 후보에 Spring의 소스 선언만 덧붙인다. 실제 등록, 주입, 실행은 추정하지 않는다. */
final class SpringDispatchEvidence {
    private static final String BEANS="org.springframework.beans.factory.annotation.";
    private static final String CONTEXT="org.springframework.context.annotation.";
    private static final String QUALIFIER=BEANS+"Qualifier";
    private static final String PRIMARY=CONTEXT+"Primary";
    private static final String PROFILE=CONTEXT+"Profile";
    private static final String CONDITIONAL=CONTEXT+"Conditional";
    private static final List<String> STEREOTYPES=Arrays.asList("org.springframework.stereotype.Service",
            "org.springframework.stereotype.Component","org.springframework.stereotype.Repository","org.springframework.stereotype.Controller");

    static List<String> annotationTypes(){
        return Arrays.asList(QUALIFIER,PRIMARY,PROFILE,CONDITIONAL);
    }

    enum Match { NONE, MATCHED, UNCONFIRMED }

    static final class Injection {
        final String requested,evidence;
        Injection(Type owner,AnnotationTree annotation){requested=value(annotation);evidence=owner.u.loc(annotation);}
    }

    static final class Candidate {
        final boolean stereotype,primary,conditional,qualified;
        final String beanName,qualifier;

        Candidate(Type type){
            ModifiersTree modifiers=type.c.getModifiers();
            boolean registered=false,unresolvedName=false;
            Set<String> explicitNames=new HashSet<>();
            for(String name:STEREOTYPES){
                AnnotationTree component=type.u.ann(modifiers,name);
                if(component==null)continue;
                registered=true;
                if(component.getArguments().isEmpty())continue;
                String explicit=value(component);
                if(explicit==null)unresolvedName=true;
                else if(!explicit.isEmpty())explicitNames.add(explicit);
            }
            stereotype=registered;
            beanName=!registered||unresolvedName||explicitNames.size()>1?null
                    :explicitNames.isEmpty()?defaultBeanName(type.localName):explicitNames.iterator().next();
            primary=type.u.ann(modifiers,PRIMARY)!=null;
            conditional=type.u.ann(modifiers,PROFILE)!=null||type.u.ann(modifiers,CONDITIONAL)!=null;
            AnnotationTree qualifierAnnotation=type.u.ann(modifiers,QUALIFIER);
            qualified=qualifierAnnotation!=null;
            qualifier=value(qualifierAnnotation);
        }

        Match match(Injection injection){
            if(injection==null)return Match.NONE;
            String requested=injection.requested;
            return requested!=null&&!requested.isEmpty()&&requested.equals(qualified?qualifier:beanName)
                    ?Match.MATCHED:Match.UNCONFIRMED;
        }

        /** 후보만 표시한다. 한정자 원문이나 속성값은 보고서에 노출하지 않는다. */
        String describe(Match match){
            List<String> assertions=new ArrayList<>();
            assertions.add(stereotype?"Spring stereotype 선언":"구현 선언");
            if(primary)assertions.add("@Primary 선언");
            if(qualified)assertions.add("구현 @Qualifier 선언");
            if(conditional)assertions.add("프로필·조건 선언");
            if(match==Match.MATCHED)assertions.add("주입 @Qualifier 일치 후보");
            if(match==Match.UNCONFIRMED)assertions.add("주입 @Qualifier 일치 미확인");
            assertions.add(stereotype?"실제 Bean 선택·활성 미확인":"Bean 등록 미확인");
            return String.join(" / ",assertions);
        }
    }

    private SpringDispatchEvidence(){}

    /** 한정자 선언 위치는 이미 선택된 필드와 명시적으로 초기화하는 생성자 매개변수에 한정한다. */
    static Injection injectionQualifier(ObjectLayoutIndex.Slot field){
        Type owner=field.owner;
        AnnotationTree direct=owner.u.ann(field.declaration.getModifiers(),QUALIFIER);
        if(direct!=null)return new Injection(owner,direct);
        if(field.declaration.getInitializer()!=null||!field.declaration.getModifiers().getFlags().contains(Modifier.FINAL))return null;
        List<MethodTree> constructors=owner.namedMethods("<init>");
        if(constructors.size()!=1)return null;
        MethodTree constructor=constructors.get(0);
        if(constructor.getBody()==null||constructor.getBody().getStatements().isEmpty())return null;
        // 선행 문장에 의한 재대입이나 위임을 별도 실행으로 재구성하지 않는다.
        StatementTree first=constructor.getBody().getStatements().get(0);
        if(!(first instanceof ExpressionStatementTree))return null;
        ExpressionTree expression=((ExpressionStatementTree)first).getExpression();
        if(expression.getKind()!=Tree.Kind.ASSIGNMENT)return null;
        AssignmentTree assignment=(AssignmentTree)expression;
        if(!(assignment.getVariable() instanceof MemberSelectTree))return null;
        MemberSelectTree selected=(MemberSelectTree)assignment.getVariable();
        if(!"this".equals(identifier(selected.getExpression()))||!field.name.equals(selected.getIdentifier()))return null;
        String source=identifier(assignment.getExpression());
        for(VariableTree parameter:constructor.getParameters())if(source.equals(parameter.getName())){
            AnnotationTree qualifier=owner.u.ann(parameter.getModifiers(),QUALIFIER);
            return qualifier==null?null:new Injection(owner,qualifier);
        }
        return null;
    }

    private static String defaultBeanName(String name){
        if(name.isEmpty()||name.length()>1&&Character.isUpperCase(name.charAt(0))&&Character.isUpperCase(name.charAt(1)))return name;
        return Character.toLowerCase(name.charAt(0))+name.substring(1);
    }

    static String identifier(ExpressionTree expression){
        ExpressionTree target=PathValueSemantics.unwrap(expression);
        return target instanceof IdentifierTree?((IdentifierTree)target).getName():"";
    }

    private static String value(AnnotationTree annotation){
        ExpressionTree expression=AnnotationValues.argument(annotation,"value");
        if(!(expression instanceof LiteralTree))return null;
        Object literal=((LiteralTree)expression).getValue();
        return literal instanceof String?(String)literal:null;
    }
}
