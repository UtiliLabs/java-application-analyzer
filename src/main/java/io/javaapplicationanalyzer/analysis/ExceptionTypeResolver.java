package io.javaapplicationanalyzer.analysis;

import io.javaapplicationanalyzer.analysis.syntax.Syntax.*;
import io.javaapplicationanalyzer.analysis.JavaDeclarationIndex.Type;
import java.util.*;

/** 모듈별 예외 선언 및 표준 예외 계층의 독립 해석기. 대상 클래스 로딩을 하지 않는다. */
final class ExceptionTypeResolver {
    private final InvocationResolver invocations;
    private final JavaDeclarationIndex declarations;
    ExceptionTypeResolver(InvocationResolver invocations,JavaDeclarationIndex declarations){this.invocations=Objects.requireNonNull(invocations);this.declarations=Objects.requireNonNull(declarations);}
    /** 표준 예외 타입의 상속 사전. 사용자 정의 예외는 실제 선언 계층을 사용한다. */
    static final Map<String,String> STANDARD_EXCEPTIONS=PlatformTypeHierarchy.exceptionParents();
    /** 예외 심볼은 실제 모듈별 선언 객체 또는 표준 FQN이다. 동명 타입을 합치지 않는다. */
    private Object exceptionSymbol(Type owner,String syntax){
        String type=invocations.lexicalType(owner,syntax);
        // Outer.Inner는 첫 이름의 실제 어휘 범위를 먼저 해석한다.
        int dot=syntax.indexOf('.');
        if(dot>0){String first=invocations.lexicalType(owner,syntax.substring(0,dot));
            if(first.startsWith("<"))return null;
            List<Type> outer=declarations.lookup(owner.u,first);
            if(outer.size()>1)return null;
            if(outer.size()==1)type=outer.get(0).fq+syntax.substring(dot);
        }
        List<Type> local=declarations.lookup(owner.u,type);
        if(local.size()==1)return local.get(0);
        if(!local.isEmpty()||type.startsWith("<"))return null;
        if(STANDARD_EXCEPTIONS.containsKey(type))return type;
        // 명시 import가 미해결인 이름을 java.lang 타입으로 바꾸지 않는다.
        if(type.equals(syntax)&&!syntax.contains(".")&&!owner.u.imports.containsKey(syntax)
                &&STANDARD_EXCEPTIONS.containsKey("java.lang."+syntax)
                &&owner.u.wildcard.stream().noneMatch(prefix->!prefix.equals("java.lang")&&owner.u.known.contains(prefix+"."+syntax)))return "java.lang."+syntax;
        return null;
    }
    /** 상속 사슬 전체가 Throwable까지 확인되어야 한다. 순환·미확인 외부 부모는 추측하지 않는다. */
    Set<Object> exceptionLineage(Type owner,String syntax){
        Set<Object> lineage=new LinkedHashSet<>();Object symbol=exceptionSymbol(owner,syntax);
        while(symbol!=null&&lineage.size()<64&&lineage.add(symbol)){
            if(symbol instanceof String){
                if(symbol.equals("java.lang.Throwable"))return Collections.unmodifiableSet(lineage);
                symbol=STANDARD_EXCEPTIONS.get(symbol);
            }else{
                Type t=(Type)symbol;Tree parent=t.c.getExtendsClause();
                if(t.c.getKind()!=Tree.Kind.CLASS||parent==null||!t.c.getTypeParameters().isEmpty())return null;
                symbol=exceptionSymbol(t,parent.toString());
            }
        }
        return null;
    }
    Set<Object> explicitException(Type owner,ExpressionTree value){
        while(value instanceof ParenthesizedTree)value=((ParenthesizedTree)value).getExpression();
        if(value instanceof LiteralTree&&((LiteralTree)value).getValue()==null)return exceptionLineage(owner,"java.lang.NullPointerException");
        if(!(value instanceof NewClassTree)||((NewClassTree)value).getClassBody()!=null)return null;
        return exceptionLineage(owner,((NewClassTree)value).getIdentifier().toString());
    }
    /** 표준 예외 또는 부작용 없이 기본 생성자를 연결하는 소스 예외의 identity를 기록한다. */
    ExceptionOutcome pureConstruction(Type owner,NewClassTree creation){
        if(creation.getClassBody()!=null||creation.getEnclosingExpression()!=null||!creation.getTypeArguments().isEmpty())return null;
        Set<Object> lineage=exceptionLineage(owner,creation.getIdentifier().toString());
        if(lineage==null)return null;
        List<? extends ExpressionTree> args=creation.getArguments();
        for(Object symbol:lineage){
            if(!(symbol instanceof Type))break;
            Type source=(Type)symbol;
            if(!args.isEmpty()||source.localName.contains(".")&&!source.c.getModifiers().getFlags().contains(Modifier.STATIC))return null;
            for(Tree member:source.c.getMembers()){
                if(member instanceof BlockTree||member instanceof VariableTree&&((VariableTree)member).getInitializer()!=null
                        ||member instanceof MethodTree&&((MethodTree)member).getReturnType()==null)return null;
            }
        }
        if(!args.isEmpty()&&(args.size()!=1||!(args.get(0) instanceof LiteralTree)||!(((LiteralTree)args.get(0)).getValue() instanceof String)))return null;
        return ExceptionOutcome.fresh(lineage);
    }
    /** null은 미확인 타입, true/false는 확인된 예외 계층의 일치 여부이다. */
    Boolean catches(Type owner,Tree declared,ExceptionOutcome thrown){
        if(declared instanceof UnionTypeTree){boolean unknown=false;for(Tree type:((UnionTypeTree)declared).getTypeAlternatives()){
            Boolean match=catches(owner,type,thrown);if(Boolean.TRUE.equals(match))return true;if(match==null)unknown=true;
        }return unknown?null:false;}
        Set<Object> target=exceptionLineage(owner,declared.toString());if(target==null)return null;
        Object symbol=target.iterator().next();
        if("java.lang.Throwable".equals(symbol))return true;
        if(thrown.lineage!=null)return thrown.lineage.contains(symbol);
        if(thrown.upperBound==null)return null;
        Boolean match=thrown.upperBound.contains(symbol)?Boolean.TRUE:
                target.contains(thrown.upperBound.iterator().next())?null:Boolean.FALSE;
        if(!thrown.mayBeNull)return match;
        // null을 throw하면 선언 타입과 관계없이 NullPointerException이 발생한다.
        Set<Object> nullLineage=exceptionLineage(owner,"java.lang.NullPointerException");
        return nullLineage!=null&&Objects.equals(match,nullLineage.contains(symbol))?match:null;
    }
}
