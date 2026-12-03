package io.javaapplicationanalyzer.analysis;

import io.javaapplicationanalyzer.analysis.JavaDeclarationIndex.Type;
import io.javaapplicationanalyzer.analysis.syntax.Syntax.*;
import java.util.*;

/** 생성자 후보의 공통 선언 선택. 상속 메서드 검색과 분리하고 명시 선언/암묵 기본/미해결을 구분한다. */
final class ConstructorResolver {
    enum Kind { EXPLICIT, IMPLICIT, UNRESOLVED }
    static final class Selection {
        final Kind kind;
        final Type owner;
        final MethodTree method;
        final InvocationApplicability.Binding binding;
        final Map<String,String> types;
        private Selection(Kind kind,Type owner,MethodTree method,InvocationApplicability.Binding binding,Map<String,String> types){
            this.kind=kind;this.owner=owner;this.method=method;this.binding=binding;this.types=types;
        }
        /** 암묵 생성자는 소유 타입의 원본 선언을 실행 근거로 사용한다. */
        Tree declaration(){
            return kind==Kind.IMPLICIT?owner.c:method;
        }
        Selection instantiate(Map<String,String> replacements){
            if(binding==null||replacements.isEmpty())return this;
            return new Selection(kind,owner,method,InvocationResolver.substitute(binding,replacements),InvocationResolver.substitute(types,replacements));
        }
    }
    static final Selection UNKNOWN=new Selection(Kind.UNRESOLVED,null,null,null,Collections.emptyMap());
    private ConstructorResolver(){}
    static Selection implicit(Type owner,InvocationApplicability.Binding binding,Map<String,String> types){
        return new Selection(Kind.IMPLICIT,owner,null,binding,types);
    }
    static Selection explicit(InvocationResolver.Target selected){
        return new Selection(Kind.EXPLICIT,selected.type,selected.method,selected.binding,selected.types);
    }
    /** 정적 호출 대조와 실행 모두 같은 생성 표현식 선언과 인자 변환을 선택한다. */
    static Selection creation(Type caller,NewClassTree site,Map<String,String> receivers,InvocationResolver resolver,
            String concrete,Map<String,String> variables,MethodLexicalIndex lexical){
        Type owner=concrete==null?null:resolver.uniqueType(caller,concrete);
        if(owner==null||owner.c.getKind()!=Tree.Kind.CLASS&&owner.c.getKind()!=Tree.Kind.RECORD
                ||owner.c.getModifiers().getFlags().contains(Modifier.ABSTRACT))return UNKNOWN;
        return select(owner,caller,site.getArguments(),receivers,resolver,false,TypeEnvironment.owner(owner,concrete),
                explicitTypes(resolver,caller,site.getTypeArguments(),variables),variables,lexical);
    }
    static List<String> explicitTypes(InvocationResolver resolver,Type caller,List<? extends Tree> arguments,Map<String,String> variables){
        List<String> types=new ArrayList<>(arguments.size());
        for(Tree argument:arguments)types.add(resolver.resolveType(caller,argument.toString(),variables));
        return types;
    }
    /** Use the same strict, loose and expanded-varargs phases for constructors.
     * Unsupported generic candidates are not silently discarded. */
    static Selection select(Type owner,Type caller,List<? extends ExpressionTree> operands,Map<String,String> receivers,
            InvocationResolver resolver,boolean directSuper,Map<String,String> types,List<String> explicit,
            Map<String,String> variables,MethodLexicalIndex lexical){
        if(owner==null||caller==null||!resolver.validOwner(owner,types)||explicit.contains(null))return UNKNOWN;
        List<InvocationResolver.Target> candidates=new ArrayList<>();boolean declared=false;
        for(MethodTree method:owner.methods){
            if(method.getReturnType()!=null)continue;
            declared=true;
            if(!accessible(owner,caller,method)&&!(directSuper&&method.getModifiers().getFlags().contains(Modifier.PROTECTED)))continue;
            boolean varargs=method.getParameters().stream().anyMatch(VariableTree::isVarArgs);
            if(varargs?operands.size()>=method.getParameters().size()-1:method.getParameters().size()==operands.size())candidates.add(new InvocationResolver.Target(owner,method,types));
        }
        if(!declared){
            if(!explicit.isEmpty())return UNKNOWN;
            if(!ObjectLayoutIndex.accessible(owner,caller,owner.c.getModifiers().getFlags())&&!(directSuper&&owner.c.getModifiers().getFlags().contains(Modifier.PROTECTED)))return UNKNOWN;
            if(owner.c.getKind()==Tree.Kind.RECORD){
                List<String> formals=new ArrayList<>();boolean variable=false;for(VariableTree field:owner.fields)if(field.isRecordComponent()){
                    if(field.getType()==null)return UNKNOWN;String resolved=resolver.resolveType(owner,field.getType().toString(),types);if(resolved==null)return UNKNOWN;formals.add(resolved);variable=field.isVarArgs();
                }
                InvocationApplicability.Binding binding=resolver.implicitConstructorBinding(caller,owner,operands,receivers,formals,variable,variables,lexical);
                return binding==null?UNKNOWN:implicit(owner,binding,types);
            }
            return operands.isEmpty()?implicit(owner,new InvocationApplicability.Binding(Collections.emptyList(),null),types):UNKNOWN;
        }
        InvocationResolver.Target chosen=resolver.resolveConstructors(caller,candidates,operands,receivers,explicit,variables,lexical);
        if(chosen==null)return UNKNOWN;
        InvocationApplicability.Binding binding=chosen.binding;
        return binding==null?UNKNOWN:explicit(chosen);
    }
    /** A bounded straight-line assignment plan, using declaration slots rather than display names. */
    static final class Assignment {
        final int source,parameter;
        final String field;
        private Assignment(int source,int parameter,String field){this.source=source;this.parameter=parameter;this.field=field;}
    }
    static List<Assignment> assignments(MethodTree constructor){
        if(constructor==null||constructor.getBody()==null)return null;
        Map<String,Integer> params=new HashMap<>();
        for(int i=0;i<constructor.getParameters().size();i++)if(params.put(constructor.getParameters().get(i).getName().toString(),i)!=null)return null;
        List<Assignment> out=new ArrayList<>();
        for(StatementTree statement:constructor.getBody().getStatements()){
            if(!(statement instanceof ExpressionStatementTree))return null;
            ExpressionTree expression=((ExpressionStatementTree)statement).getExpression();
            if(!(expression instanceof AssignmentTree))return null;
            AssignmentTree assignment=(AssignmentTree)expression;
            if(!(assignment.getExpression() instanceof IdentifierTree))return null;
            Integer source=params.get(((IdentifierTree)assignment.getExpression()).getName().toString());
            if(source==null)return null;
            ExpressionTree target=assignment.getVariable();
            if(target instanceof IdentifierTree){
                String name=((IdentifierTree)target).getName().toString();
                Integer parameter=params.get(name);
                out.add(new Assignment(source,parameter==null?-1:parameter,parameter==null?name:null));
            }else if(target instanceof MemberSelectTree){
                MemberSelectTree member=(MemberSelectTree)target;
                if(!(member.getExpression() instanceof IdentifierTree)||!((IdentifierTree)member.getExpression()).getName().contentEquals("this"))return null;
                out.add(new Assignment(source,-1,member.getIdentifier().toString()));
            }else return null;
        }
        return Collections.unmodifiableList(out);
    }
    /** 교차 패키지 protected와 nestmate 접근은 일반 접근 제어 증명이 없으므로 추측하지 않는다. */
    private static boolean accessible(Type owner,Type caller,MethodTree method){
        Set<Modifier> flags=method.getModifiers().getFlags();
        return ObjectLayoutIndex.accessible(owner,caller,flags);
    }
}
