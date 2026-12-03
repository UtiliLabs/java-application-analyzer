package io.javaapplicationanalyzer.analysis;

import io.javaapplicationanalyzer.analysis.syntax.Syntax.*;
import java.util.*;

/** Shared finite boolean semantics: one bit per assignment. Compile each
 * supported expression once per query instead of interpreting it 64 times. */
final class BooleanSemantics {
    private BooleanSemantics(){}
    static final int MAX_VARIABLES=6;
    private static final long[] MASKS={0xAAAAAAAAAAAAAAAAL,0xCCCCCCCCCCCCCCCCL,0xF0F0F0F0F0F0F0F0L,0xFF00FF00FF00FF00L,0xFFFF0000FFFF0000L,0xFFFFFFFF00000000L};
    static long variableMask(int index){return MASKS[index];}
    static long universe(int size){return -1L >>> (64-(1<<size));}
    /** 선언이 확인된 기본형 boolean의 값 연산. 박싱된 Boolean은 추정하지 않는다. */
    static boolean eager(Tree.Kind kind){return kind==Tree.Kind.AND||kind==Tree.Kind.OR||kind==Tree.Kind.XOR;}
    static boolean expression(ExpressionTree site,java.util.function.Function<String,String> local,java.util.function.Function<ExpressionTree,String> heap,int depth){
        if(depth>24)return false;ExpressionTree e=PathValueSemantics.unwrap(site);
        if(e instanceof LiteralTree)return ((LiteralTree)e).getValue() instanceof Boolean;
        if(e instanceof IdentifierTree||e instanceof MemberSelectTree||e instanceof ArrayAccessTree)return "boolean".equals(IntegralSemantics.targetType(e,local,heap));
        if(e instanceof AssignmentTree)return "boolean".equals(IntegralSemantics.targetType(((AssignmentTree)e).getVariable(),local,heap));
        if(e instanceof CompoundAssignmentTree)return update(e,local,heap,depth+1);
        if(e instanceof UnaryTree&&e.getKind()==Tree.Kind.LOGICAL_COMPLEMENT)return expression(((UnaryTree)e).getExpression(),local,heap,depth+1);
        if(e instanceof BinaryTree){
            BinaryTree b=(BinaryTree)e;Tree.Kind k=e.getKind();
            if(ValueFacts.comparison(k))return true;
            return (eager(k)||k==Tree.Kind.CONDITIONAL_AND||k==Tree.Kind.CONDITIONAL_OR)&&expression(b.getLeftOperand(),local,heap,depth+1)&&expression(b.getRightOperand(),local,heap,depth+1);
        }
        return false;
    }
    static boolean update(ExpressionTree site,java.util.function.Function<String,String> local,java.util.function.Function<ExpressionTree,String> heap,int depth){
        if(depth>24||!(site instanceof CompoundAssignmentTree))return false;
        Tree.Kind k=IntegralSemantics.compound(site.getKind());
        return eager(k)&&"boolean".equals(IntegralSemantics.targetType(IntegralSemantics.updateOperand(site),local,heap))&&expression(((CompoundAssignmentTree)site).getExpression(),local,heap,depth+1);
    }
    static ValueFacts result(Boolean value){return new ValueFacts(false,null,ReferenceValue.NON_NULL,value).typed("boolean");}
    /** Both operands have already been evaluated. Unknown is not false. */
    static ValueFacts calculate(Tree.Kind kind,ValueFacts a,ValueFacts b){
        Boolean l=a.flag,r=b.flag;
        if(kind==Tree.Kind.AND||kind==Tree.Kind.CONDITIONAL_AND){if(Boolean.FALSE.equals(l)||Boolean.FALSE.equals(r))return result(false);}
        if(kind==Tree.Kind.OR||kind==Tree.Kind.CONDITIONAL_OR){if(Boolean.TRUE.equals(l)||Boolean.TRUE.equals(r))return result(true);}
        if(l==null||r==null)return result(null);
        switch(kind){case AND:case CONDITIONAL_AND:return result(l&r);case OR:case CONDITIONAL_OR:return result(l|r);case XOR:return result(l^r);default:return result(null);}
    }
    /** 이름과 논리 부정만 저장한다. 실제 요청값이나 조건식 리터럴 전문을 보고서에 복사하지 않는다. */
    static final class FlagRef {
        final String name;final boolean inverted;
        FlagRef(String name,boolean inverted){this.name=name;this.inverted=inverted;}
    }
    /** 괄호와 논리 부정을 제거하여 직접 참조를 식별한다. */
    static FlagRef flagRef(ExpressionTree e){
        boolean inverted=false;
        for(int i=0;e!=null&&i<24;i++){
            if(e instanceof ParenthesizedTree)e=((ParenthesizedTree)e).getExpression();
            else if(e.getKind()==Tree.Kind.LOGICAL_COMPLEMENT){inverted=!inverted;e=((UnaryTree)e).getExpression();}
            else return e instanceof IdentifierTree?new FlagRef(((IdentifierTree)e).getName(),inverted):null;
        }
        return null;
    }
    /** 논리 연산에서 참조를 직접 쓰면 단락 평가 순서에 따라 언박싱해야 한다. */
    static boolean readsBoxedBoolean(ExpressionTree site,java.util.function.Predicate<String> boxed,int depth){
        if(site==null||depth>16)return false;
        site=PathValueSemantics.unwrap(site);
        FlagRef flag=flagRef(site);
        if(flag!=null)return boxed.test(flag.name);
        if(!(site instanceof BinaryTree))return false;
        BinaryTree binary=(BinaryTree)site;
        Tree.Kind kind=binary.getKind();
        if(kind==Tree.Kind.CONDITIONAL_AND||kind==Tree.Kind.CONDITIONAL_OR)
            return readsBoxedBoolean(binary.getLeftOperand(),boxed,depth+1)||readsBoxedBoolean(binary.getRightOperand(),boxed,depth+1);
        if(kind==Tree.Kind.EQUAL_TO||kind==Tree.Kind.NOT_EQUAL_TO){
            if(booleanConstant(binary.getLeftOperand())!=null)return readsBoxedBoolean(binary.getRightOperand(),boxed,depth+1);
            if(booleanConstant(binary.getRightOperand())!=null)return readsBoxedBoolean(binary.getLeftOperand(),boxed,depth+1);
        }
        return false;
    }
    /** 쓰기 없는 기본형 boolean의 작은 순수 논리식을 정확한 진리표로 확인한다. */
    static boolean booleanFormula(ExpressionTree e,Set<String> stable,Set<String> names,int depth){
        if(e==null||depth>16)return false;
        if(e instanceof IdentifierTree){String name=((IdentifierTree)e).getName();if(!stable.contains(name))return false;names.add(name);return names.size()<=MAX_VARIABLES;}
        if(e instanceof LiteralTree)return ((LiteralTree)e).getValue() instanceof Boolean;
        if(e instanceof ParenthesizedTree)return booleanFormula(((ParenthesizedTree)e).getExpression(),stable,names,depth+1);
        if(e.getKind()==Tree.Kind.LOGICAL_COMPLEMENT)return booleanFormula(((UnaryTree)e).getExpression(),stable,names,depth+1);
        if(e instanceof BinaryTree&&(e.getKind()==Tree.Kind.CONDITIONAL_AND||e.getKind()==Tree.Kind.CONDITIONAL_OR)){BinaryTree b=(BinaryTree)e;return booleanFormula(b.getLeftOperand(),stable,names,depth+1)&&booleanFormula(b.getRightOperand(),stable,names,depth+1);}return false;
    }
    /** 기존 상수 평가와 경로별 boolean 사실을 결합한다. 단락 평가 순서를 유지한다. */
    static Boolean booleanValue(ExpressionTree e,Map<String,Boolean> known,int depth){
        if(e==null||depth>16)return null;
        if(e instanceof IdentifierTree)return known.get(((IdentifierTree)e).getName());
        if(e instanceof ParenthesizedTree)return booleanValue(((ParenthesizedTree)e).getExpression(),known,depth+1);
        if(e.getKind()==Tree.Kind.LOGICAL_COMPLEMENT){Boolean v=booleanValue(((UnaryTree)e).getExpression(),known,depth+1);return v==null?null:!v;}
        if(e instanceof BinaryTree&&(e.getKind()==Tree.Kind.CONDITIONAL_AND||e.getKind()==Tree.Kind.CONDITIONAL_OR)){
            BinaryTree b=(BinaryTree)e;Boolean left=booleanValue(b.getLeftOperand(),known,depth+1);
            if(left==null)return null;
            if(e.getKind()==Tree.Kind.CONDITIONAL_AND&&!left||e.getKind()==Tree.Kind.CONDITIONAL_OR&&left)return left;
            return booleanValue(b.getRightOperand(),known,depth+1);
        }
        if(e instanceof LiteralTree){Object value=((LiteralTree)e).getValue();return value instanceof Boolean?(Boolean)value:null;}
        return null;
    }
    /** 리터럴·논리 부정·왼쪽 단락 평가로 확정되는 조건만 계산한다. 대상 코드는 실행하지 않는다. */
    static Boolean booleanConstant(ExpressionTree expr){return booleanValue(expr,Collections.emptyMap(),0);}

    /** null indicates unsupported, not a false expression. */
    static Long mask(ExpressionTree e,List<String> names,int depth){
        if(e==null||depth>16)return null;
        if(e instanceof IdentifierTree){int i=names.indexOf(((IdentifierTree)e).getName());return i<0?null:variableMask(i);}
        if(e instanceof LiteralTree){Object v=((LiteralTree)e).getValue();return v instanceof Boolean?((Boolean)v?-1L:0L):null;}
        if(e instanceof ParenthesizedTree)return mask(((ParenthesizedTree)e).getExpression(),names,depth+1);
        if(e.getKind()==Tree.Kind.LOGICAL_COMPLEMENT){Long m=mask(((UnaryTree)e).getExpression(),names,depth+1);return m==null?null:~m;}
        if(e instanceof BinaryTree&&(e.getKind()==Tree.Kind.CONDITIONAL_AND||e.getKind()==Tree.Kind.CONDITIONAL_OR)){
            BinaryTree b=(BinaryTree)e;Long l=mask(b.getLeftOperand(),names,depth+1);if(l==null)return null;Long r=mask(b.getRightOperand(),names,depth+1);if(r==null)return null;return e.getKind()==Tree.Kind.CONDITIONAL_AND?l&r:l|r;
        }
        return null;
    }
    /** A partial truth table: bits known true and bits known false are
     * disjoint. Unsupported leaves retain both possibilities. */
    static final class TruthMask {
        final long yes,no;
        TruthMask(long yes,long no){this.yes=yes;this.no=no;}
    }
    static TruthMask partialMask(ExpressionTree e,List<String> names,java.util.function.Function<ExpressionTree,Boolean> leaf,int depth){
        if(e==null||depth>16)return new TruthMask(0,0);
        if(e instanceof ParenthesizedTree)return partialMask(((ParenthesizedTree)e).getExpression(),names,leaf,depth+1);
        if(e.getKind()==Tree.Kind.LOGICAL_COMPLEMENT){TruthMask m=partialMask(((UnaryTree)e).getExpression(),names,leaf,depth+1);return new TruthMask(m.no,m.yes);}
        if(e instanceof BinaryTree&&(e.getKind()==Tree.Kind.CONDITIONAL_AND||e.getKind()==Tree.Kind.CONDITIONAL_OR)){
            BinaryTree b=(BinaryTree)e;TruthMask l=partialMask(b.getLeftOperand(),names,leaf,depth+1),r=partialMask(b.getRightOperand(),names,leaf,depth+1);
            return e.getKind()==Tree.Kind.CONDITIONAL_AND?new TruthMask(l.yes&r.yes,l.no|r.no):new TruthMask(l.yes|r.yes,l.no&r.no);
        }
        if(e instanceof IdentifierTree){int i=names.indexOf(((IdentifierTree)e).getName());if(i>=0){long m=variableMask(i);return new TruthMask(m,~m);}}
        Boolean value=leaf.apply(e);return value==null?new TruthMask(0,0):value?new TruthMask(-1L,0):new TruthMask(0,-1L);
    }
    private static BooleanPathDomain localDomain(ExpressionTree e,Set<String> stable,Map<String,Boolean> known){
        Set<String> names=new HashSet<>();return booleanFormula(e,stable,names,0)?BooleanPathDomain.create(names,known):null;
    }
    static Boolean conditionValue(ExpressionTree e,Set<String> stable,Map<String,Boolean> known,BooleanPathDomain domain){
        if(domain!=null&&domain.empty())return null;
        Boolean fixed=booleanValue(e,known,0);if(fixed!=null)return fixed;
        if(domain!=null)return domain.value(e);
        // A method can exceed the finite domain while a local formula remains small.
        BooleanPathDomain local=localDomain(e,stable,known);return local==null?null:local.value(e);
    }
    static void constrainBoolean(ExpressionTree e,boolean truth,Set<String> stable,Map<String,Boolean> facts,int depth){
        BooleanPathDomain local=localDomain(e,stable,facts);if(local!=null)local.restrict(e,truth).commonInto(facts);
    }
    /** 호출·대입·증감이 없는 조건만 지원한다. 조건 리터럴의 실제 값은 출력하지 않는다. */
    static boolean pureCondition(ExpressionTree expr,int nesting){
        if(expr==null||nesting>16)return false;if(expr instanceof IdentifierTree||expr instanceof LiteralTree)return true;
        if(expr instanceof ParenthesizedTree)return pureCondition(((ParenthesizedTree)expr).getExpression(),nesting+1);
        if(expr.getKind()==Tree.Kind.UNARY_PLUS||expr.getKind()==Tree.Kind.UNARY_MINUS)return IntegralRange.operand(expr,Collections.emptyMap())!=null;
        if(expr.getKind()==Tree.Kind.LOGICAL_COMPLEMENT)return pureCondition(((UnaryTree)expr).getExpression(),nesting+1);
        if(expr instanceof BinaryTree&&Arrays.asList(Tree.Kind.CONDITIONAL_AND,Tree.Kind.CONDITIONAL_OR,Tree.Kind.EQUAL_TO,Tree.Kind.NOT_EQUAL_TO,Tree.Kind.LESS_THAN,Tree.Kind.LESS_THAN_EQUAL,Tree.Kind.GREATER_THAN,Tree.Kind.GREATER_THAN_EQUAL).contains(expr.getKind())){BinaryTree b=(BinaryTree)expr;return pureCondition(b.getLeftOperand(),nesting+1)&&pureCondition(b.getRightOperand(),nesting+1);}return false;
    }
}
