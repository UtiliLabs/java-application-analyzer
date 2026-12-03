package io.javaapplicationanalyzer.analysis;

import java.util.Objects;

/** Scalar conversion boundary. A boxed payload is never an object identity.
 * Only declaration-resolved java.lang wrapper names are admitted. */
final class ScalarConversion {
    private ScalarConversion(){}
    static String primitive(String wrapper){
        if(wrapper==null)return null;
        switch(wrapper){case "java.lang.Byte":return "byte";case "java.lang.Short":return "short";case "java.lang.Character":return "char";
            case "java.lang.Integer":return "int";case "java.lang.Long":return "long";case "java.lang.Float":return "float";
            case "java.lang.Double":return "double";case "java.lang.Boolean":return "boolean";default:return null;}
    }
    static String wrapper(String type){if(type==null)return null;switch(type){case "byte":return "java.lang.Byte";case "short":return "java.lang.Short";case "char":return "java.lang.Character";case "int":return "java.lang.Integer";case "long":return "java.lang.Long";case "float":return "java.lang.Float";case "double":return "java.lang.Double";case "boolean":return "java.lang.Boolean";default:return null;}}
    static String numericPrimitive(String type){String p=primitive(type);return p==null?type:p;}
    static boolean widening(String from,String to){
        if(from==null||to==null)return false;if(from.equals(to))return true;
        switch(from){case "byte":return to.matches("short|int|long|float|double");case "short":case "char":return to.matches("int|long|float|double");case "int":return to.matches("long|float|double");case "long":return to.matches("float|double");case "float":return to.equals("double");default:return false;}
    }
    enum Unboxing { NONE, NON_NULL, NULL, UNKNOWN }
    static Unboxing unboxing(String target,String source,ValueFacts facts){
        if(!RuntimeTypeRelations.primitive(target)||primitive(source)==null&& (facts==null||facts.box==null))return Unboxing.NONE;
        if(facts==null)return Unboxing.UNKNOWN;
        if(facts.reference==ReferenceValue.NULL)return Unboxing.NULL;
        if(facts.box!=null||facts.reference==ReferenceValue.NON_NULL)return Unboxing.NON_NULL;
        return Unboxing.UNKNOWN;
    }
    static final class Box {
        final String type; final ValueFacts payload;
        Box(String type,ValueFacts payload){this.type=Objects.requireNonNull(type);this.payload=Objects.requireNonNull(payload);}
        @Override public boolean equals(Object o){return o instanceof Box&&type.equals(((Box)o).type)&&payload.equals(((Box)o).payload);}
        @Override public int hashCode(){return Objects.hash(type,payload);}
    }
    static ValueFacts box(String target,ValueFacts input){
        String primitive=primitive(target);if(primitive==null)return ValueFacts.UNKNOWN;
        if(input.reference==ReferenceValue.NULL)return ValueFacts.storedReference(input);
        if(input.box!=null)return target.equals(input.box.type)?ValueFacts.storedReference(input):ValueFacts.UNKNOWN;
        // Use only a resolved primitive type. Assignment may narrow int constants
        // to byte/short/char before boxing; require literal and in-range evidence.
        String actual=input.primitiveType;
        if(!primitive.equals(actual)&&!(input.literal&&"int".equals(actual)&&IntegralSemantics.intPromoted(primitive)&&IntegralSemantics.within(primitive,input.integer)!=null))return ValueFacts.UNKNOWN;
        ValueFacts payload=primitive.equals("boolean")?new ValueFacts(false,null,ReferenceValue.NON_NULL,input.flag).typed("boolean"):NumericSemantics.convert(primitive,input).typed(primitive);
        return new ValueFacts(false,null,ReferenceValue.NON_NULL,null,null,null,new Box(target,payload),null);
    }
    static ValueFacts unbox(String target,ValueFacts input){
        if(input.box==null)return ValueFacts.UNKNOWN;
        String actual=primitive(input.box.type);
        if("boolean".equals(target))return "boolean".equals(actual)?input.box.payload:ValueFacts.UNKNOWN;
        if(!NumericSemantics.numeric(target)||!NumericSemantics.numeric(actual))return ValueFacts.UNKNOWN;
        return NumericSemantics.convert(target,input.box.payload).typed(target);
    }
    static boolean referenceSupertype(String target,Box box){
        return "java.lang.Object".equals(target)||"java.io.Serializable".equals(target)||"java.lang.Comparable".equals(target)||"java.lang.Number".equals(target)&&!"boolean".equals(primitive(box.type))&&!"char".equals(primitive(box.type));
    }
}
