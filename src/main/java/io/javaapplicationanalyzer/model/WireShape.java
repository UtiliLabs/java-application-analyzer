package io.javaapplicationanalyzer.model;

import java.math.BigDecimal;
import java.util.*;

/** 분석된 전송 타입과 선언 제약. 샘플 값 및 출력 형식과 독립된다. */
public final class WireShape {
    public enum Limit { LOWER, UPPER, SIZE, NON_EMPTY, EMAIL, TRUE, FALSE }
    public static final class Constraint {
        public final Limit kind;
        public final BigDecimal value,maximum;
        public final boolean exclusive;
        public Constraint(Limit kind,BigDecimal value,BigDecimal maximum,boolean exclusive){
            this.kind=Objects.requireNonNull(kind);this.value=value;this.maximum=maximum;this.exclusive=exclusive;
        }
    }

    public final String kind,format,unresolved;
    public final List<String> names;
    public final WireShape element;
    public final List<Constraint> constraints;
    public final boolean defaultDeclared;
    public final Object defaultValue;
    public final List<Object> options;
    public final List<String> safePatterns;

    private WireShape(String kind,String format,String unresolved,List<String> names,WireShape element,List<Constraint> constraints){
        this(kind,format,unresolved,names,element,constraints,false,null);
    }
    private WireShape(String kind,String format,String unresolved,List<String> names,WireShape element,List<Constraint> constraints,
                      boolean defaultDeclared,Object defaultValue){
        this(kind,format,unresolved,names,element,constraints,defaultDeclared,defaultValue,FrozenValues.list(names),Collections.emptyList());
    }
    private WireShape(String kind,String format,String unresolved,List<String> names,WireShape element,List<Constraint> constraints,
                      boolean defaultDeclared,Object defaultValue,List<Object> options,List<String> safePatterns){
        this.kind=kind;this.format=format;this.unresolved=unresolved;this.names=FrozenValues.list(names);this.element=element;this.constraints=FrozenValues.list(constraints);
        this.defaultDeclared=defaultDeclared;
        this.defaultValue=defaultValue;
        this.options=FrozenValues.list(options);
        this.safePatterns=FrozenValues.list(safePatterns);
    }

    public static WireShape scalar(String javaType){
        switch(javaType.replace("java.lang.","")){
            case "byte":case "short":case "int":case "Byte":case "Short":case "Integer":return simple("integer","int32");
            case "long":case "Long":return simple("integer","int64");
            case "java.math.BigInteger":return simple("integer","");
            case "java.math.BigDecimal":return simple("number","");
            case "boolean":case "Boolean":return simple("boolean","");
            case "float":case "Float":return simple("number","float");
            case "double":case "Double":return simple("number","double");
            case "String":return simple("string","");
            default:return unknown(javaType);
        }
    }
    public static WireShape binary(){return simple("string","binary");}
    private static WireShape simple(String kind,String format){return new WireShape(kind,format,"",Collections.emptyList(),null,Collections.emptyList());}
    public static WireShape unknown(String javaType){return new WireShape("","",javaType,Collections.emptyList(),null,Collections.emptyList());}
    public static WireShape enumeration(List<String> names){return new WireShape("string","","",names,null,Collections.emptyList());}
    public static WireShape array(WireShape element){return new WireShape("array","","",Collections.emptyList(),element,Collections.emptyList());}
    public static WireShape spec(String kind,String format,WireShape element,List<Constraint> limits,List<Object> options,List<String> patterns){
        return new WireShape(kind,format,"",Collections.emptyList(),element,limits,false,null,options,patterns);
    }
    public WireShape constrained(List<Constraint> limits){return limits.isEmpty()?this:new WireShape(kind,format,unresolved,names,element,limits,defaultDeclared,defaultValue,options,safePatterns);}
    public WireShape withDefault(Object value){return new WireShape(kind,format,unresolved,names,element,constraints,true,value,options,safePatterns);}
    public WireShape withPattern(String pattern){
        return new WireShape(kind,format,unresolved,names,element,constraints,defaultDeclared,defaultValue,options,Collections.singletonList(pattern));
    }
    public WireShape combine(WireShape other,WireShape combinedElement,List<Object> combinedOptions){
        List<Constraint> limits=new ArrayList<>(constraints);limits.addAll(other.constraints);
        Set<String> patterns=new LinkedHashSet<>(safePatterns);patterns.addAll(other.safePatterns);
        return new WireShape(kind.isEmpty()?other.kind:kind,other.format.isEmpty()?format:other.format,unresolved,names,
                combinedElement,limits,defaultDeclared||other.defaultDeclared,defaultDeclared?defaultValue:other.defaultValue,
                combinedOptions,new ArrayList<>(patterns));
    }
}
