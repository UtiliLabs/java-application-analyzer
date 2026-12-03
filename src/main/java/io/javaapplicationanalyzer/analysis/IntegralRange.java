package io.javaapplicationanalyzer.analysis;

import io.javaapplicationanalyzer.analysis.syntax.Syntax.*;
import java.util.*;

/** 반복 변수의 보수적 정수 범위. 전체 정수 해석이 아니라 가능한 비교 결과만 판단한다. */
final class IntegralRange {
    final long lower, upper;
    private final Set<Long> excluded;
    IntegralRange(long lower,long upper){this(lower,upper,Collections.emptySet());}
    private IntegralRange(long lower,long upper,Set<Long> excluded){this.lower=lower;this.upper=upper;this.excluded=excluded;}
    boolean contains(long value){return lower<=value&&value<=upper&&!excluded.contains(value);}
    @Override public boolean equals(Object o){return o instanceof IntegralRange&&lower==((IntegralRange)o).lower&&upper==((IntegralRange)o).upper&&excluded.equals(((IntegralRange)o).excluded);}
    @Override public int hashCode(){return Objects.hash(lower,upper,excluded);}
    static IntegralRange bounds(String type){
        switch(Objects.toString(type,"")){case "byte":return new IntegralRange(Byte.MIN_VALUE,Byte.MAX_VALUE);case "short":return new IntegralRange(Short.MIN_VALUE,Short.MAX_VALUE);case "char":return new IntegralRange(Character.MIN_VALUE,Character.MAX_VALUE);case "int":return new IntegralRange(Integer.MIN_VALUE,Integer.MAX_VALUE);case "long":return new IntegralRange(Long.MIN_VALUE,Long.MAX_VALUE);default:return null;}
    }
    private static IntegralRange normalized(long lo,long hi,Set<Long> excluded){
        if(lo>hi)return null;
        while(excluded.contains(lo)){if(lo==hi)return null;lo++;}
        while(excluded.contains(hi)){if(lo==hi)return null;hi--;}
        Set<Long> interior=new HashSet<>();for(long x:excluded)if(lo<x&&x<hi)interior.add(x);
        return new IntegralRange(lo,hi,interior.isEmpty()?Collections.emptySet():Collections.unmodifiableSet(interior));
    }
    IntegralRange intersect(IntegralRange other){
        if(other==null)return this;
        Set<Long> denied=new HashSet<>(excluded);denied.addAll(other.excluded);
        return normalized(Math.max(lower,other.lower),Math.min(upper,other.upper),denied);
    }
    /** Apply a comparison against one known scalar, including a non-contiguous != range. */
    IntegralRange constrain(Tree.Kind kind,long constant,boolean truth){
        if(!truth)switch(kind){case EQUAL_TO:kind=Tree.Kind.NOT_EQUAL_TO;break;case NOT_EQUAL_TO:kind=Tree.Kind.EQUAL_TO;break;case LESS_THAN:kind=Tree.Kind.GREATER_THAN_EQUAL;break;case LESS_THAN_EQUAL:kind=Tree.Kind.GREATER_THAN;break;case GREATER_THAN:kind=Tree.Kind.LESS_THAN_EQUAL;break;case GREATER_THAN_EQUAL:kind=Tree.Kind.LESS_THAN;break;default:return this;}
        switch(kind){
            case EQUAL_TO:return contains(constant)?new IntegralRange(constant,constant):null;
            case NOT_EQUAL_TO:if(!contains(constant))return this;Set<Long> denied=new HashSet<>(excluded);denied.add(constant);return normalized(lower,upper,denied);
            case LESS_THAN:return constant==Long.MIN_VALUE?null:normalized(lower,Math.min(upper,constant-1),excluded);
            case LESS_THAN_EQUAL:return normalized(lower,Math.min(upper,constant),excluded);
            case GREATER_THAN:return constant==Long.MAX_VALUE?null:normalized(Math.max(lower,constant+1),upper,excluded);
            case GREATER_THAN_EQUAL:return normalized(Math.max(lower,constant),upper,excluded);
            default:return this;
        }
    }
    static Tree.Kind reverse(Tree.Kind kind){switch(kind){case LESS_THAN:return Tree.Kind.GREATER_THAN;case LESS_THAN_EQUAL:return Tree.Kind.GREATER_THAN_EQUAL;case GREATER_THAN:return Tree.Kind.LESS_THAN;case GREATER_THAN_EQUAL:return Tree.Kind.LESS_THAN_EQUAL;default:return kind;}}
    static IntegralRange operand(ExpressionTree e,Map<String,IntegralRange> facts){
        if(e instanceof ParenthesizedTree)return operand(((ParenthesizedTree)e).getExpression(),facts);
        if(e instanceof IdentifierTree)return facts.get(e.toString());
        if(e instanceof UnaryTree&&(e.getKind()==Tree.Kind.UNARY_PLUS||e.getKind()==Tree.Kind.UNARY_MINUS)){
            // Only syntactic signed literals here: never infer the width of an arbitrary operand.
            ExpressionTree child=((UnaryTree)e).getExpression();
            while(child instanceof ParenthesizedTree)child=((ParenthesizedTree)child).getExpression();
            if(!(child instanceof LiteralTree))return null;
            Object n=((LiteralTree)child).getValue();
            if(n instanceof Integer){int v=(Integer)n;long x=e.getKind()==Tree.Kind.UNARY_MINUS?-v:v;return new IntegralRange(x,x);}
            if(n instanceof Long){long v=(Long)n,x=e.getKind()==Tree.Kind.UNARY_MINUS?-v:v;return new IntegralRange(x,x);}
            return null;
        }
        if(e instanceof LiteralTree){Object n=((LiteralTree)e).getValue();if(n instanceof Character){long x=(Character)n;return new IntegralRange(x,x);}if(n instanceof Integer||n instanceof Long){long x=((Number)n).longValue();return new IntegralRange(x,x);}}
        return null;
    }
    static Integer intConstant(ExpressionTree tree){
        while(tree instanceof ParenthesizedTree)tree=((ParenthesizedTree)tree).getExpression();
        ExpressionTree literal=tree instanceof UnaryTree?((UnaryTree)tree).getExpression():tree;
        while(literal instanceof ParenthesizedTree)literal=((ParenthesizedTree)literal).getExpression();
        if(!(literal instanceof LiteralTree)||!(((LiteralTree)literal).getValue() instanceof Integer))return null;
        IntegralRange v=operand(tree,Collections.emptyMap());return v==null?null:(int)v.lower;
    }
    /** Only a literal int step; overflow is not interpreted as a mathematical progression. */
    static Integer delta(ExpressionTree expression,String name){
        if(expression instanceof UnaryTree){UnaryTree u=(UnaryTree)expression;if(!(u.getExpression() instanceof IdentifierTree)||!u.getExpression().toString().equals(name))return null;
            switch(u.getKind()){case PREFIX_INCREMENT:case POSTFIX_INCREMENT:return 1;case PREFIX_DECREMENT:case POSTFIX_DECREMENT:return -1;default:return null;}}
        if(expression instanceof CompoundAssignmentTree){CompoundAssignmentTree a=(CompoundAssignmentTree)expression;if(!(a.getVariable() instanceof IdentifierTree)||!a.getVariable().toString().equals(name))return null;
            Integer v=intConstant(a.getExpression());if(v==null)return null;int n=v;if(a.getKind()==Tree.Kind.PLUS_ASSIGNMENT)return n;if(a.getKind()==Tree.Kind.MINUS_ASSIGNMENT&&n!=Integer.MIN_VALUE)return -n;}
        return null;
    }
    IntegralRange shiftInt(int step){if(lower<Integer.MIN_VALUE||upper>Integer.MAX_VALUE)return null;long lo=lower+step,hi=upper+step;if(lo<Integer.MIN_VALUE||hi>Integer.MAX_VALUE)return null;Set<Long> denied=new HashSet<>();for(long x:excluded)denied.add(x+step);return normalized(lo,hi,denied);}
    static Boolean value(ExpressionTree e,Map<String,IntegralRange> facts,int depth){
        if(e==null||depth>16)return null;
        if(e instanceof ParenthesizedTree)return value(((ParenthesizedTree)e).getExpression(),facts,depth+1);
        if(e.getKind()==Tree.Kind.LOGICAL_COMPLEMENT){Boolean v=value(((UnaryTree)e).getExpression(),facts,depth+1);return v==null?null:!v;}
        if(!(e instanceof BinaryTree))return null;BinaryTree b=(BinaryTree)e;
        if(e.getKind()==Tree.Kind.CONDITIONAL_AND||e.getKind()==Tree.Kind.CONDITIONAL_OR){
            Boolean l=value(b.getLeftOperand(),facts,depth+1),r=value(b.getRightOperand(),facts,depth+1);
            if(e.getKind()==Tree.Kind.CONDITIONAL_AND){if(Boolean.FALSE.equals(l)||Boolean.FALSE.equals(r))return false;if(Boolean.TRUE.equals(l)&&Boolean.TRUE.equals(r))return true;}
            else {if(Boolean.TRUE.equals(l)||Boolean.TRUE.equals(r))return true;if(Boolean.FALSE.equals(l)&&Boolean.FALSE.equals(r))return false;}return null;
        }
        IntegralRange a=operand(b.getLeftOperand(),facts),c=operand(b.getRightOperand(),facts);if(a==null||c==null)return null;
        return compare(e.getKind(),a,c);
    }
    static Boolean compare(Tree.Kind kind,IntegralRange a,IntegralRange c){
        if(a==null||c==null)return null;
        switch(kind){
            case LESS_THAN:return a.upper<c.lower?Boolean.TRUE:a.lower>=c.upper?Boolean.FALSE:null;
            case LESS_THAN_EQUAL:return a.upper<=c.lower?Boolean.TRUE:a.lower>c.upper?Boolean.FALSE:null;
            case GREATER_THAN:return c.upper<a.lower?Boolean.TRUE:c.lower>=a.upper?Boolean.FALSE:null;
            case GREATER_THAN_EQUAL:return c.upper<=a.lower?Boolean.TRUE:c.lower>a.upper?Boolean.FALSE:null;
            case EQUAL_TO:case NOT_EQUAL_TO:
                Boolean equal=a.upper<c.lower||c.upper<a.lower||a.lower==a.upper&&!c.contains(a.lower)||c.lower==c.upper&&!a.contains(c.lower)?Boolean.FALSE:a.lower==a.upper&&c.lower==c.upper&&a.lower==c.lower?Boolean.TRUE:null;
                return equal==null?null:kind==Tree.Kind.EQUAL_TO?equal:!equal;
            default:return null;
        }
    }
}
