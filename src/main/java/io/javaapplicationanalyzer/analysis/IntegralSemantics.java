package io.javaapplicationanalyzer.analysis;

import io.javaapplicationanalyzer.analysis.syntax.Syntax.*;
import java.util.function.Function;

/** Java primitive integral operations. Declared types determine promotion
 * and overflow width; floating point, boxing and concatenation are separate. */
final class IntegralSemantics {
    private IntegralSemantics(){}
    /** Only primitives whose arithmetic promotes to int. */
    static boolean intPromoted(String type){return "int".equals(type)||"byte".equals(type)||"short".equals(type)||"char".equals(type);}
    static boolean integralType(String type){return intPromoted(type)||"long".equals(type);}

    /** 접힌 상수값은 선언 시점 타입과 함께 보존한다. 경로에서 얻은 정수 범위는 사용하지 않는다. */
    static ValueFacts constant(ExpressionTree expression,Function<IdentifierTree,ValueFacts> constants){
        return constant(expression,constants,0,new int[]{256});
    }

    private static ValueFacts constant(ExpressionTree expression,Function<IdentifierTree,ValueFacts> constants,int depth,int[] remaining){
        if(depth>24||remaining[0]--<=0)return null;
        ExpressionTree site=PathValueSemantics.unwrap(expression);
        if(site instanceof LiteralTree){
            ValueFacts facts=ValueFacts.syntax(site,IntegralRange.intConstant(site));
            return integralType(facts.primitiveType)?facts:null;
        }
        if(site instanceof IdentifierTree)return constants.apply((IdentifierTree)site);
        if(site instanceof TypeCastTree){
            TypeCastTree cast=(TypeCastTree)site;
            String type=cast.getType().toString();
            ValueFacts value=constant(cast.getExpression(),constants,depth+1,remaining);
            return value!=null&&integralType(type)?convert(type,value).typed(type):null;
        }
        if(site instanceof UnaryTree&&unary(site.getKind())){
            ValueFacts operand=constant(((UnaryTree)site).getExpression(),constants,depth+1,remaining);
            if(operand==null)return null;
            String type=promoted(operand.primitiveType);
            return unaryResult(site.getKind(),operand,type).typed(type);
        }
        if(site instanceof BinaryTree&&binary(site.getKind())){
            BinaryTree binary=(BinaryTree)site;
            ValueFacts left=constant(binary.getLeftOperand(),constants,depth+1,remaining);
            ValueFacts right=constant(binary.getRightOperand(),constants,depth+1,remaining);
            if(left==null||right==null)return null;
            String type=promote(site.getKind(),left.primitiveType,right.primitiveType);
            ValueFacts result=calculate(site.getKind(),left,right,type);
            return exactLong(result)==null?null:result.typed(type);
        }
        return null;
    }

    /** 상수식이 될 수 없는 구문 또는 바인딩이 있는지 제한된 범위에서 확인한다. */
    static boolean nonConstant(ExpressionTree expression,java.util.function.Predicate<IdentifierTree> runtimeName){
        return nonConstant(expression,runtimeName,0,new int[]{256});
    }

    private static boolean nonConstant(ExpressionTree expression,java.util.function.Predicate<IdentifierTree> runtimeName,int depth,int[] remaining){
        if(depth>24||remaining[0]--<=0)return false;
        ExpressionTree site=PathValueSemantics.unwrap(expression);
        if(site instanceof IdentifierTree)return runtimeName.test((IdentifierTree)site);
        if(site instanceof MethodInvocationTree||site instanceof AssignmentTree||site instanceof CompoundAssignmentTree||site instanceof ArrayAccessTree)return true;
        if(site instanceof TypeCastTree)return nonConstant(((TypeCastTree)site).getExpression(),runtimeName,depth+1,remaining);
        if(site instanceof UnaryTree){
            UnaryTree unary=(UnaryTree)site;
            return step(site.getKind())!=null||nonConstant(unary.getExpression(),runtimeName,depth+1,remaining);
        }
        if(site instanceof BinaryTree){
            BinaryTree binary=(BinaryTree)site;
            return nonConstant(binary.getLeftOperand(),runtimeName,depth+1,remaining)
                    ||nonConstant(binary.getRightOperand(),runtimeName,depth+1,remaining);
        }
        return false;
    }

    static IntegralRange within(String type,IntegralRange range){
        if(range==null||!integralType(type))return null;
        if("long".equals(type))return range;
        long lo="byte".equals(type)?Byte.MIN_VALUE:"short".equals(type)?Short.MIN_VALUE:"char".equals(type)?Character.MIN_VALUE:Integer.MIN_VALUE;
        long hi="byte".equals(type)?Byte.MAX_VALUE:"short".equals(type)?Short.MAX_VALUE:"char".equals(type)?Character.MAX_VALUE:Integer.MAX_VALUE;
        return range.lower>=lo&&range.upper<=hi?range:null;
    }
    /** Explicit narrowing or compound-assignment narrowing; do not guess wrapped ranges. */
    static ValueFacts convert(String type,ValueFacts facts){
        if(!integralType(type))return ValueFacts.UNKNOWN;
        Long n=exactLong(facts);
        if(n==null)return result(within(type,facts.integer));
        switch(type){case "byte":return result((int)(byte)(long)n);case "short":return result((int)(short)(long)n);case "char":return result((int)(char)(long)n);case "int":return result((int)(long)n);default:return resultLong(n);}
    }
    /** Shared writable primitive location contract, independent of origin model. */
    static boolean scalarType(String type){return integralType(type)||"boolean".equals(type);}
    static boolean scalarUpdate(ExpressionTree site,Function<String,String> local,Function<ExpressionTree,String> heap){return update(site,local,heap)||BooleanSemantics.update(site,local,heap,0);}
    static boolean binary(Tree.Kind k){switch(k){
        case PLUS:case MINUS:case MULTIPLY:case DIVIDE:case REMAINDER:case AND:case OR:case XOR:case LEFT_SHIFT:case RIGHT_SHIFT:case UNSIGNED_RIGHT_SHIFT:return true;
        default:return false;
    }}
    static Tree.Kind compound(Tree.Kind k){switch(k){
        case PLUS_ASSIGNMENT:return Tree.Kind.PLUS;case MINUS_ASSIGNMENT:return Tree.Kind.MINUS;
        case MULTIPLY_ASSIGNMENT:return Tree.Kind.MULTIPLY;case DIVIDE_ASSIGNMENT:return Tree.Kind.DIVIDE;case REMAINDER_ASSIGNMENT:return Tree.Kind.REMAINDER;
        case AND_ASSIGNMENT:return Tree.Kind.AND;case OR_ASSIGNMENT:return Tree.Kind.OR;case XOR_ASSIGNMENT:return Tree.Kind.XOR;
        case LEFT_SHIFT_ASSIGNMENT:return Tree.Kind.LEFT_SHIFT;case RIGHT_SHIFT_ASSIGNMENT:return Tree.Kind.RIGHT_SHIFT;case UNSIGNED_RIGHT_SHIFT_ASSIGNMENT:return Tree.Kind.UNSIGNED_RIGHT_SHIFT;default:return null;
    }}
    static Integer step(Tree.Kind k){switch(k){case PREFIX_INCREMENT:case POSTFIX_INCREMENT:return 1;case PREFIX_DECREMENT:case POSTFIX_DECREMENT:return -1;default:return null;}}
    static boolean postfix(Tree.Kind k){return k==Tree.Kind.POSTFIX_INCREMENT||k==Tree.Kind.POSTFIX_DECREMENT;}
    static ExpressionTree updateOperand(ExpressionTree site){
        ExpressionTree e=site instanceof CompoundAssignmentTree?((CompoundAssignmentTree)site).getVariable():site instanceof UnaryTree&&step(site.getKind())!=null?((UnaryTree)site).getExpression():null;
        return PathValueSemantics.unwrap(e);
    }
    static String updateTarget(ExpressionTree site){ExpressionTree e=updateOperand(site);return e instanceof IdentifierTree?e.toString():null;}
    static String targetType(ExpressionTree site,Function<String,String> type,Function<ExpressionTree,String> heapType){
        ExpressionTree e=PathValueSemantics.unwrap(site);
        return e instanceof IdentifierTree?type.apply(e.toString()):e instanceof ArrayAccessTree||e instanceof MemberSelectTree?heapType.apply(e):null;
    }
    static boolean update(ExpressionTree site,Function<String,String> type){return update(site,type,e->null);}
    static boolean update(ExpressionTree site,Function<String,String> type,Function<ExpressionTree,String> heapType){return update(site,type,heapType,0);}
    private static boolean update(ExpressionTree site,Function<String,String> type,Function<ExpressionTree,String> heapType,int depth){
        if(depth>24||!integralType(targetType(updateOperand(site),type,heapType)))return false;
        return site instanceof UnaryTree||compound(site.getKind())!=null&&expressionType(((CompoundAssignmentTree)site).getExpression(),type,heapType,depth+1)!=null;
    }
    static boolean unary(Tree.Kind k){return k==Tree.Kind.UNARY_PLUS||k==Tree.Kind.UNARY_MINUS||k==Tree.Kind.BITWISE_COMPLEMENT;}
    static String promoted(String type){return "long".equals(type)?"long":intPromoted(type)?"int":null;}
    static String promote(Tree.Kind k,String left,String right){
        if(!integralType(left)||!integralType(right))return null;
        if(k==Tree.Kind.LEFT_SHIFT||k==Tree.Kind.RIGHT_SHIFT||k==Tree.Kind.UNSIGNED_RIGHT_SHIFT)return promoted(left);
        return "long".equals(left)||"long".equals(right)?"long":"int";
    }
    /** The type of the evaluated expression, not the range of its value. */
    static String expressionType(ExpressionTree e,Function<String,String> type,Function<ExpressionTree,String> heapType,int depth){
        if(depth>24)return null;e=PathValueSemantics.unwrap(e);
        if(e==null)return null;
        if(e instanceof LiteralTree){Object n=((LiteralTree)e).getValue();return n instanceof Long?"long":n instanceof Integer?"int":n instanceof Character?"char":null;}
        if(e instanceof IdentifierTree||e instanceof ArrayAccessTree||e instanceof MemberSelectTree){String t=targetType(e,type,heapType);return integralType(t)?t:null;}
        if(e instanceof AssignmentTree){String t=targetType(((AssignmentTree)e).getVariable(),type,heapType);return integralType(t)?t:null;}
        if(e instanceof TypeCastTree){TypeCastTree cast=(TypeCastTree)e;String t=cast.getType().toString();return integralType(t)&&expressionType(cast.getExpression(),type,heapType,depth+1)!=null?t:null;}
        if(e instanceof UnaryTree&&unary(e.getKind()))return promoted(expressionType(((UnaryTree)e).getExpression(),type,heapType,depth+1));
        if(e instanceof CompoundAssignmentTree||e instanceof UnaryTree&&step(e.getKind())!=null)return update(e,type,heapType,depth+1)?targetType(updateOperand(e),type,heapType):null;
        if(e instanceof BinaryTree&&binary(e.getKind())){BinaryTree b=(BinaryTree)e;return promote(e.getKind(),expressionType(b.getLeftOperand(),type,heapType,depth+1),expressionType(b.getRightOperand(),type,heapType,depth+1));}
        return null;
    }
    static Long exactLong(ValueFacts facts){IntegralRange r=facts.integer;return r!=null&&r.lower==r.upper?r.lower:null;}
    static ValueFacts resultLong(Long value){return result(value==null?null:new IntegralRange(value,value)).typed("long");}
    static Integer exact(ValueFacts facts){IntegralRange r=facts.integer;return r!=null&&r.lower==r.upper&&r.lower>=Integer.MIN_VALUE&&r.upper<=Integer.MAX_VALUE?(int)r.lower:null;}
    static ValueFacts result(Integer value){return new ValueFacts(false,value==null?null:new IntegralRange(value,value),ReferenceValue.NON_NULL,null).typed("int");}
    static ValueFacts result(IntegralRange range){return new ValueFacts(false,range,ReferenceValue.NON_NULL,null).typed("int");}
    static ValueFacts calculate(Tree.Kind k,ValueFacts left,ValueFacts right,String type){
        if("long".equals(type))return resultLong(applyLong(k,exactLong(left),exactLong(right)));
        // A long shift distance is narrowed to its low five bits for an int left operand.
        if(k==Tree.Kind.LEFT_SHIFT||k==Tree.Kind.RIGHT_SHIFT||k==Tree.Kind.UNSIGNED_RIGHT_SHIFT){Long distance=exactLong(right);return result(apply(k,exact(left),distance==null?null:(int)(long)distance));}
        return calculate(k,left,right);
    }
    static ValueFacts calculate(Tree.Kind k,ValueFacts left,ValueFacts right){
        Integer a=exact(left),b=exact(right);
        if(a!=null&&b!=null)return result(apply(k,a,b));
        if(left.integer!=null&&b!=null&&(k==Tree.Kind.PLUS||k==Tree.Kind.MINUS&&b!=Integer.MIN_VALUE))return result(left.integer.shiftInt(k==Tree.Kind.PLUS?b:-b));
        if(right.integer!=null&&a!=null&&k==Tree.Kind.PLUS)return result(right.integer.shiftInt(a));
        return result((Integer)null);
    }
    static Integer apply(Tree.Kind k,Integer a,Integer b){if(a==null||b==null)return null;switch(k){
        case PLUS:return a+b;case MINUS:return a-b;case MULTIPLY:return a*b;case DIVIDE:return b==0?null:a/b;case REMAINDER:return b==0?null:a%b;
        case AND:return a&b;case OR:return a|b;case XOR:return a^b;case LEFT_SHIFT:return a<<b;case RIGHT_SHIFT:return a>>b;case UNSIGNED_RIGHT_SHIFT:return a>>>b;default:return null;
    }}
    static Long applyLong(Tree.Kind k,Long a,Long b){if(a==null||b==null)return null;switch(k){
        case PLUS:return a+b;case MINUS:return a-b;case MULTIPLY:return a*b;case DIVIDE:return b==0?null:a/b;case REMAINDER:return b==0?null:a%b;
        case AND:return a&b;case OR:return a|b;case XOR:return a^b;case LEFT_SHIFT:return a<<b;case RIGHT_SHIFT:return a>>b;case UNSIGNED_RIGHT_SHIFT:return a>>>b;default:return null;
    }}
    static ValueFacts unaryResult(Tree.Kind k,ValueFacts facts,String type){
        if(!"long".equals(type))return result(apply(k,exact(facts)));
        Long a=exactLong(facts);if(a==null)return resultLong(null);
        switch(k){case UNARY_PLUS:return resultLong(a);case UNARY_MINUS:return resultLong(-a);case BITWISE_COMPLEMENT:return resultLong(~a);default:return resultLong(null);}
    }
    static Integer apply(Tree.Kind k,Integer a){if(a==null)return null;switch(k){case UNARY_PLUS:return a;case UNARY_MINUS:return -a;case BITWISE_COMPLEMENT:return ~a;default:return null;}}
}
