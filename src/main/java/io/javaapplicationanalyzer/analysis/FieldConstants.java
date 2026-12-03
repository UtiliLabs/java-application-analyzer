package io.javaapplicationanalyzer.analysis;

import io.javaapplicationanalyzer.analysis.JavaDeclarationIndex.Type;
import io.javaapplicationanalyzer.analysis.syntax.Syntax.*;
import java.util.*;

/** 공통 값 연산으로 검증한 필드 상수. 초기화 효과나 순환 참조를 추정하지 않는다. */
final class FieldConstants {
    private final Map<Type,Map<String,ValueFacts>> values=new IdentityHashMap<>();
    Map<String,ValueFacts> of(Type owner){
        return values.computeIfAbsent(owner,t->{
            Map<String,ValueFacts> result=new LinkedHashMap<>();
            Set<String> names=new HashSet<>();
            for(VariableTree field:t.fields)if(!names.add(field.getName()))return Collections.emptyMap();
            for(VariableTree field:t.fields){
                Set<Modifier> flags=field.getModifiers().getFlags();
                boolean implicit=t.c.getKind()==Tree.Kind.INTERFACE||t.c.getKind()==Tree.Kind.ANNOTATION_TYPE;
                if(field.getType()==null||field.getInitializer()==null||!implicit&&!(flags.contains(Modifier.STATIC)&&flags.contains(Modifier.FINAL)))continue;
                ExpressionTree expression=PathValueSemantics.unwrap(field.getInitializer());
                String type=field.getType().toString();
                ValueFacts value=IntegralSemantics.constant(expression,name->result.get(name.getName()));
                if(value!=null&&IntegralSemantics.integralType(type)){
                    if(ScalarConversion.widening(value.primitiveType,type)
                            ||"int".equals(value.primitiveType)&&IntegralSemantics.within(type,value.integer)!=null)
                        result.put(field.getName(),IntegralSemantics.convert(type,value).typed(type));
                }else if(expression instanceof LiteralTree){
                    Object literal=((LiteralTree)expression).getValue();
                    if(literal instanceof Boolean&&type.equals("boolean"))result.put(field.getName(),BooleanSemantics.result((Boolean)literal));
                    else if(literal instanceof String&&standardString(t,type))
                        result.put(field.getName(),new ValueFacts(false,null,ReferenceValue.STRING,null));
                    else if(NumericSemantics.floating(type)&&literal instanceof Number&&
                            ScalarConversion.widening(ValueFacts.syntax(expression,null).primitiveType,type))
                        result.put(field.getName(),NumericSemantics.convert(type,ValueFacts.syntax(expression,null)).typed(type));
                }
            }
            return Collections.unmodifiableMap(result);
        });
    }
    static String type(ValueFacts facts){
        return facts==null?null:facts.primitiveType==null?"java.lang.String":facts.primitiveType;
    }
    private static boolean standardString(Type owner,String type){
        String resolved=owner.u.resolve(type);
        return resolved.equals("java.lang.String")||resolved.equals("String")&&!owner.u.known.contains("String");
    }
}
