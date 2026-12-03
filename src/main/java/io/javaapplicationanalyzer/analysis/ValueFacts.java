package io.javaapplicationanalyzer.analysis;

import io.javaapplicationanalyzer.analysis.syntax.Syntax.*;

/** Scalar and reference facts at the instant an operand finishes evaluation.
 * Independent of its provenance domain; never retains literal text. */
final class ValueFacts {
    static final ValueFacts UNKNOWN=new ValueFacts(false,null,null,null);
    static final ValueFacts NULLABLE_REFERENCE=new ValueFacts(false,null,ReferenceValue.NULLABLE,null);
    final boolean literal;
    final IntegralRange integer;
    final ReferenceValue reference;
    final Boolean flag;
    final Number floating;
    final ExceptionOutcome exception;
    final ScalarConversion.Box box;
    final String primitiveType;
    ValueFacts(boolean literal,IntegralRange integer,ReferenceValue reference,Boolean flag){
        this(literal,integer,reference,flag,null);
    }
    ValueFacts(boolean literal,IntegralRange integer,ReferenceValue reference,Boolean flag,Number floating){
        this(literal,integer,reference,flag,floating,null);
    }
    ValueFacts(boolean literal,IntegralRange integer,ReferenceValue reference,Boolean flag,Number floating,ExceptionOutcome exception){
        this(literal,integer,reference,flag,floating,exception,null,flag!=null?"boolean":floating instanceof Float?"float":floating instanceof Double?"double":null);
    }
    ValueFacts(boolean literal,IntegralRange integer,ReferenceValue reference,Boolean flag,Number floating,ExceptionOutcome exception,ScalarConversion.Box box,String primitiveType){
        this.literal=literal;this.integer=integer;this.reference=reference;this.flag=flag;this.floating=floating;this.exception=exception;this.box=box;this.primitiveType=primitiveType;
    }
    ValueFacts typed(String type){return java.util.Objects.equals(type,primitiveType)?this:new ValueFacts(literal,integer,reference,flag,floating,exception,box,type);
    }
    ValueFacts withLiteral(boolean value){return literal==value?this:new ValueFacts(value,integer,reference,flag,floating,exception,box,primitiveType);}
    static ValueFacts storedReference(ValueFacts facts){return facts.reference==null?UNKNOWN:new ValueFacts(false,null,facts.reference,null,null,facts.exception,facts.box,null);
    }
    /** Persistent slot facts describe a stored value, never its source syntax. */
    static ValueFacts stored(String type,ValueFacts facts){
        if(facts==null||facts==UNKNOWN)return UNKNOWN;
        if(facts.reference==ReferenceValue.NULLABLE&&!RuntimeTypeRelations.primitive(type))return NULLABLE_REFERENCE;
        if(ScalarConversion.primitive(type)!=null)return ScalarConversion.box(type,facts);
        if(RuntimeTypeRelations.primitive(type)&&facts.box!=null)return ScalarConversion.unbox(type,facts);
        if(RuntimeTypeRelations.primitive(type)&&facts.reference==ReferenceValue.NULL)return UNKNOWN;
        if(NumericSemantics.numeric(type))return NumericSemantics.convert(type,facts).typed(type);
        if("boolean".equals(type))return facts.flag!=null||"boolean".equals(facts.primitiveType)?BooleanSemantics.result(facts.flag):UNKNOWN;
        if(RuntimeTypeRelations.primitive(type))return UNKNOWN;
        if(facts.box==null&&facts.primitiveType!=null){String wrapper=ScalarConversion.wrapper(facts.primitiveType);if(wrapper!=null){ValueFacts boxed=ScalarConversion.box(wrapper,facts);if(boxed.box!=null&&ScalarConversion.referenceSupertype(type,boxed.box))return boxed;}}
        if(facts.box!=null&&!ScalarConversion.referenceSupertype(type,facts.box))return UNKNOWN;
        return storedReference(facts);
    }
    @Override public boolean equals(Object other){
        if(this==other)return true;if(!(other instanceof ValueFacts))return false;ValueFacts x=(ValueFacts)other;
        return literal==x.literal&&java.util.Objects.equals(integer,x.integer)&&reference==x.reference&&java.util.Objects.equals(flag,x.flag)&&java.util.Objects.equals(floating,x.floating)&&java.util.Objects.equals(exception,x.exception)&&java.util.Objects.equals(box,x.box)&&java.util.Objects.equals(primitiveType,x.primitiveType);
    }
    @Override public int hashCode(){return java.util.Objects.hash(literal,integer,reference,flag,floating,exception,box,primitiveType);}
    /** Keep only facts agreed by all completed paths; a return is not a literal. */
    static ValueFacts agree(ValueFacts a,ValueFacts b){
        if(a==b&&!a.literal)return a;
        IntegralRange number=java.util.Objects.equals(a.integer,b.integer)?a.integer:null;
        ReferenceValue ref=a.reference==b.reference?a.reference:null;
        if(a.reference!=null&&b.reference!=null&&(a.reference==ReferenceValue.NULLABLE||b.reference==ReferenceValue.NULLABLE))
            ref=ReferenceValue.NULLABLE;
        Boolean flag=java.util.Objects.equals(a.flag,b.flag)?a.flag:null;
        Number floating=java.util.Objects.equals(a.floating,b.floating)?a.floating:null;
        ExceptionOutcome exception=java.util.Objects.equals(a.exception,b.exception)?a.exception:null;
        ScalarConversion.Box box=java.util.Objects.equals(a.box,b.box)?a.box:null;
        String type=java.util.Objects.equals(a.primitiveType,b.primitiveType)?a.primitiveType:null;
        return number==null&&ref==null&&flag==null&&floating==null&&exception==null&&box==null?UNKNOWN:new ValueFacts(false,number,ref,flag,floating,exception,box,type);
    }
    /** Compare evaluated operands; no second AST read or provenance dependency. */
    static boolean comparison(Tree.Kind kind){
        switch(kind){case EQUAL_TO:case NOT_EQUAL_TO:case LESS_THAN:case LESS_THAN_EQUAL:case GREATER_THAN:case GREATER_THAN_EQUAL:return true;default:return false;}
    }
    static ValueFacts comparison(Tree.Kind kind,ValueFacts a,ValueFacts b){
        Boolean result=NumericSemantics.compare(kind,a,b);
        if(result==null&&(kind==Tree.Kind.EQUAL_TO||kind==Tree.Kind.NOT_EQUAL_TO)){
            Boolean equal=null;
            if(a.flag!=null&&b.flag!=null)equal=a.flag.equals(b.flag);
            else if(ReferenceValue.knownNullness(a.reference)&&ReferenceValue.knownNullness(b.reference)
                    &&(a.reference==ReferenceValue.NULL||b.reference==ReferenceValue.NULL))equal=a.reference==b.reference;
            else if(a.exception!=null&&b.exception!=null)equal=a.exception.sameIdentity(b.exception);
            if(equal!=null)result=kind==Tree.Kind.EQUAL_TO?equal:!equal;
        }
        return BooleanSemantics.result(result);
    }
    static ValueFacts syntax(ExpressionTree site,Integer integer){
        ExpressionTree e=PathValueSemantics.unwrap(site);
        LiteralTree literal=e instanceof LiteralTree?(LiteralTree)e:null;
        if(literal!=null&&literal.getValue() instanceof Character)integer=(int)(Character)literal.getValue();
        if(literal==null&&integer==null)return UNKNOWN;
        IntegralRange range=literal!=null&&literal.getValue() instanceof Long?new IntegralRange((Long)literal.getValue(),(Long)literal.getValue()):integer==null?null:new IntegralRange(integer,integer);
        Object value=literal==null?null:literal.getValue();
        String type=value instanceof Long?"long":value instanceof Integer?"int":value instanceof Character?"char":value instanceof Boolean?"boolean":value instanceof Float?"float":value instanceof Double?"double":integer!=null?"int":null;
        return new ValueFacts(literal!=null,range,literal==null?null:ReferenceValue.literal(literal),value instanceof Boolean?(Boolean)value:null,value instanceof Float||value instanceof Double?(Number)value:null).typed(type);
    }
}
