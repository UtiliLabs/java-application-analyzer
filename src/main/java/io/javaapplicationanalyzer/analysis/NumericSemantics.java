package io.javaapplicationanalyzer.analysis;

import io.javaapplicationanalyzer.analysis.syntax.Syntax.*;
import java.util.function.Function;

/** Primitive numeric promotion and conversion. Floating values are exact IEEE
 * values (including signed zero, NaN and infinity), not integral intervals.
 * strictfp ensures the target Java 8 execution contract on older hosts. */
strictfp final class NumericSemantics {
    private NumericSemantics() {}
    static boolean floating(String type){return "float".equals(type)||"double".equals(type);}
    static boolean numeric(String type){return floating(type)||IntegralSemantics.integralType(type);}
    static boolean scalar(String type){return numeric(type)||"boolean".equals(type);}
    static boolean arithmetic(Tree.Kind kind){switch(kind){case PLUS:case MINUS:case MULTIPLY:case DIVIDE:case REMAINDER:return true;default:return false;}}

    /** 삼항식의 스칼라 타입을 양쪽 선언과 정수 상수 근거로 결정한다. */
    static String conditionalType(ConditionalExpressionTree site,String left,String right,Function<ExpressionTree,Integer> intConstant,
            java.util.function.Predicate<ExpressionTree> nonConstant){
        String a=ScalarConversion.numericPrimitive(left),b=ScalarConversion.numericPrimitive(right);
        if("boolean".equals(a)&&"boolean".equals(b))return left.equals(right)?left:"boolean";
        if(!numeric(a)||!numeric(b))return null;
        if(left.equals(right))return left;
        if(a.equals(b))return a;
        if("byte".equals(a)&&"short".equals(b)||"short".equals(a)&&"byte".equals(b))return "short";
        if("int".equals(a)&&narrowConditionalType(b))return "int".equals(left)?narrowConditional(site.getTrueExpression(),b,intConstant,nonConstant):"int";
        if("int".equals(b)&&narrowConditionalType(a))return "int".equals(right)?narrowConditional(site.getFalseExpression(),a,intConstant,nonConstant):"int";
        return promote(Tree.Kind.PLUS,a,b);
    }

    private static boolean narrowConditionalType(String type){
        return "byte".equals(type)||"short".equals(type)||"char".equals(type);
    }

    private static String narrowConditional(ExpressionTree expression,String narrow,Function<ExpressionTree,Integer> intConstant,
            java.util.function.Predicate<ExpressionTree> nonConstant){
        Integer value=intConstant.apply(expression);
        if(value!=null)return IntegralRange.bounds(narrow).contains(value)?narrow:"int";
        return nonConstant.test(expression)?"int":null;
    }

    /** 숫자 선택 문맥에서는 모든 결과식의 선언과 int 상수 근거로 승격 타입을 결정한다. */
    static String choiceType(java.util.List<String> declared,java.util.List<ExpressionTree> results,
            Function<ExpressionTree,Integer> intConstant,java.util.function.Predicate<ExpressionTree> nonConstant){
        java.util.List<String> types=new java.util.ArrayList<>(declared.size());
        for(String type:declared)types.add(ScalarConversion.numericPrimitive(type));
        if(types.contains("double"))return "double";
        if(types.contains("float"))return "float";
        if(types.contains("long"))return "long";
        String narrow=types.contains("short")?"short":types.contains("byte")?"byte":types.contains("char")?"char":null;
        if(narrow==null)return "int";
        boolean unknown=false;
        for(int i=0;i<types.size();i++){
            String type=types.get(i);
            if(type.equals(narrow)||"short".equals(narrow)&&"byte".equals(type))continue;
            if(!"int".equals(declared.get(i)))return "int";
            ExpressionTree result=results.get(i);
            Integer constant=intConstant.apply(result);
            if(constant==null){
                if(nonConstant.test(result))return "int";
                unknown=true;
            }else if(!IntegralRange.bounds(narrow).contains(constant))return "int";
        }
        return unknown?null:narrow;
    }

    static String promote(Tree.Kind kind,String left,String right){
        left=ScalarConversion.numericPrimitive(left);
        right=ScalarConversion.numericPrimitive(right);
        if(!numeric(left)||!numeric(right))return null;
        if(!floating(left)&&!floating(right))return IntegralSemantics.promote(kind,left,right);
        if(!arithmetic(kind)&&!ValueFacts.comparison(kind))return null;
        return "double".equals(left)||"double".equals(right)?"double":"float";
    }
    static String unaryType(Tree.Kind kind,String type){
        if(!IntegralSemantics.unary(kind))return null;
        type=ScalarConversion.numericPrimitive(type);
        if(floating(type))return kind==Tree.Kind.UNARY_PLUS||kind==Tree.Kind.UNARY_MINUS?type:null;
        return IntegralSemantics.promoted(type);
    }
    static String type(ExpressionTree e,Function<String,String> local,Function<ExpressionTree,String> heap,int depth){
        if(depth>24)return null;e=PathValueSemantics.unwrap(e);if(e==null)return null;
        if(e instanceof LiteralTree){Object v=((LiteralTree)e).getValue();return v instanceof Double?"double":v instanceof Float?"float":v instanceof Long?"long":v instanceof Integer?"int":v instanceof Character?"char":null;}
        if(e instanceof IdentifierTree||e instanceof ArrayAccessTree||e instanceof MemberSelectTree){String t=ScalarConversion.numericPrimitive(IntegralSemantics.targetType(e,local,heap));return numeric(t)?t:null;}
        if(e instanceof MethodInvocationTree||e instanceof ConditionalExpressionTree){String t=ScalarConversion.numericPrimitive(heap.apply(e));return numeric(t)?t:null;}
        if(e instanceof AssignmentTree){String t=IntegralSemantics.targetType(((AssignmentTree)e).getVariable(),local,heap);return numeric(t)?t:null;}
        if(e instanceof TypeCastTree){TypeCastTree cast=(TypeCastTree)e;String t=cast.getType().toString();return numeric(t)&&type(cast.getExpression(),local,heap,depth+1)!=null?t:null;}
        if(e instanceof UnaryTree&&IntegralSemantics.unary(e.getKind()))return unaryType(e.getKind(),type(((UnaryTree)e).getExpression(),local,heap,depth+1));
        if(e instanceof CompoundAssignmentTree||e instanceof UnaryTree&&IntegralSemantics.step(e.getKind())!=null)return update(e,local,heap,depth+1)?IntegralSemantics.targetType(IntegralSemantics.updateOperand(e),local,heap):null;
        if(e instanceof BinaryTree&&IntegralSemantics.binary(e.getKind())){BinaryTree b=(BinaryTree)e;return promote(e.getKind(),type(b.getLeftOperand(),local,heap,depth+1),type(b.getRightOperand(),local,heap,depth+1));}
        return null;
    }
    static boolean update(ExpressionTree site,Function<String,String> local,Function<ExpressionTree,String> heap,int depth){
        if(depth>24)return false;
        String target=IntegralSemantics.targetType(IntegralSemantics.updateOperand(site),local,heap);
        if(!numeric(target))return false;
        if(site instanceof UnaryTree)return IntegralSemantics.step(site.getKind())!=null;
        if(!(site instanceof CompoundAssignmentTree))return false;
        Tree.Kind kind=IntegralSemantics.compound(site.getKind());
        return kind!=null&&promote(kind,target,type(((CompoundAssignmentTree)site).getExpression(),local,heap,depth+1))!=null;
    }
    static boolean scalarUpdate(ExpressionTree site,Function<String,String> local,Function<ExpressionTree,String> heap){return update(site,local,heap,0)||BooleanSemantics.update(site,local,heap,0);}
    static ValueFacts floatingResult(Number value){return new ValueFacts(false,null,ReferenceValue.NON_NULL,null,value);}
    private static Number exact(ValueFacts facts){return facts.floating!=null?facts.floating:IntegralSemantics.exactLong(facts);}
    static ValueFacts convert(String type,ValueFacts facts){
        if(!numeric(type)||facts==ValueFacts.UNKNOWN)return ValueFacts.UNKNOWN;
        Number n=exact(facts);
        if(floating(type)){
            if(n==null)return ValueFacts.UNKNOWN;
            // The conversion directly from long to float avoids double rounding.
            return "float".equals(type)?floatingResult(Float.valueOf(n.floatValue())):floatingResult(Double.valueOf(n.doubleValue()));
        }
        if(facts.floating==null)return IntegralSemantics.convert(type,facts);
        double value=facts.floating.doubleValue();
        if("long".equals(type))return IntegralSemantics.resultLong((long)value);
        int i=(int)value;
        switch(type){case "byte":i=(byte)i;break;case "short":i=(short)i;break;case "char":i=(char)i;break;default:break;}
        return IntegralSemantics.result(i);
    }
    static ValueFacts calculate(Tree.Kind kind,ValueFacts left,ValueFacts right,String type){
        if(!floating(type))return IntegralSemantics.calculate(kind,left,right,type);
        Number a=exact(left),b=exact(right);if(a==null||b==null)return ValueFacts.UNKNOWN;
        if("float".equals(type)){float x=a.floatValue(),y=b.floatValue();switch(kind){case PLUS:return floatingResult(x+y);case MINUS:return floatingResult(x-y);case MULTIPLY:return floatingResult(x*y);case DIVIDE:return floatingResult(x/y);case REMAINDER:return floatingResult(x%y);default:return ValueFacts.UNKNOWN;}}
        double x=a.doubleValue(),y=b.doubleValue();switch(kind){case PLUS:return floatingResult(x+y);case MINUS:return floatingResult(x-y);case MULTIPLY:return floatingResult(x*y);case DIVIDE:return floatingResult(x/y);case REMAINDER:return floatingResult(x%y);default:return ValueFacts.UNKNOWN;}
    }
    static ValueFacts unary(Tree.Kind kind,ValueFacts facts,String type){
        if(!floating(type))return IntegralSemantics.unaryResult(kind,facts,type);
        Number a=exact(facts);if(a==null)return ValueFacts.UNKNOWN;
        if(kind!=Tree.Kind.UNARY_PLUS&&kind!=Tree.Kind.UNARY_MINUS)return ValueFacts.UNKNOWN;
        if("float".equals(type)){float x=a.floatValue();return floatingResult(kind==Tree.Kind.UNARY_MINUS?-x:x);}
        double x=a.doubleValue();return floatingResult(kind==Tree.Kind.UNARY_MINUS?-x:x);
    }
    static Boolean compare(Tree.Kind kind,ValueFacts a,ValueFacts b){
        if(a.floating==null&&b.floating==null)return IntegralRange.compare(kind,a.integer,b.integer);
        Number x=exact(a),y=exact(b);if(x==null||y==null)return null;
        boolean wide=a.floating instanceof Double||b.floating instanceof Double;
        double left=wide?x.doubleValue():x.floatValue(),right=wide?y.doubleValue():y.floatValue();
        switch(kind){case EQUAL_TO:return left==right;case NOT_EQUAL_TO:return left!=right;case LESS_THAN:return left<right;case LESS_THAN_EQUAL:return left<=right;case GREATER_THAN:return left>right;case GREATER_THAN_EQUAL:return left>=right;default:return null;}
    }
}
