package io.javaapplicationanalyzer.analysis;

import io.javaapplicationanalyzer.analysis.syntax.Syntax.*;
import io.javaapplicationanalyzer.analysis.ReferenceValue.Nullness;
import java.util.*;
import java.util.function.UnaryOperator;

/** Common value facts and path constraints. No framework, policy, or report dependency. */
final class PathValueSemantics {
    private PathValueSemantics(){}
    static <V> ReferenceValue referenceFact(ExpressionTree expression,FlowPath<V> path){
        while(expression instanceof ParenthesizedTree)expression=((ParenthesizedTree)expression).getExpression();
        if(expression instanceof LiteralTree)return ReferenceValue.literal((LiteralTree)expression);
        if(expression instanceof IdentifierTree){String name=((IdentifierTree)expression).getName();ReferenceValue fact=path.locals.contains(name)?path.referenceFacts.get(name):null;if(fact!=null)return fact;V o=path.locals.contains(name)?path.values.get(name):null;if(path.valueDomain.allocation(o))return ReferenceValue.NON_NULL;}
        return null;
    }
    static <V> Nullness nullness(ExpressionTree expression,FlowPath<V> path){
        ReferenceValue fact=referenceFact(expression,path);return fact==null?null:fact.nullness;
    }
    static <V> void refineReference(FlowPath<V> path,String name,boolean nil){
        ReferenceValue prior=path.referenceFacts.get(name);
        if(nil&&path.runtimeTypes.containsKey(name)){path.impossible=true;return;}
        path.referenceFacts.put(name,nil?ReferenceValue.NULL:prior!=null&&prior.nullness==Nullness.NON_NULL?prior:ReferenceValue.NON_NULL);
        if(nil){
            path.values.remove(name);
            path.exceptions.remove(name);
            path.boxes.remove(name);
        }
    }
    /** Exact Java int facts only. Unknown index or dimension stays unknown. */
    static Integer exactInt(ExpressionTree expression,FlowPath<?> path){
        ExpressionTree e=unwrap(expression);Integer literal=IntegralRange.intConstant(e);if(literal!=null)return literal;
        if(path==null||!(e instanceof IdentifierTree))return null;
        String name=((IdentifierTree)e).getName();if(!path.locals.contains(name)||!IntegralSemantics.intPromoted(path.receivers.get(name)))return null;
        IntegralRange number=path.numbers.get(name);
        return number!=null&&number.lower==number.upper&&number.lower>=Integer.MIN_VALUE&&number.upper<=Integer.MAX_VALUE?(int)number.lower:null;
    }
    /** Capture evaluated operand facts before the next argument may change bindings. */
    static ValueFacts captureFacts(ExpressionTree site,FlowPath<?> path,Set<String> stable,Map<ConditionalExpressionTree,ExpressionTree> selections){
        ExpressionTree e=unwrap(site);
        for(int depth=0;e instanceof ConditionalExpressionTree;depth++){
            if(depth>=24)return ValueFacts.UNKNOWN;
            ConditionalExpressionTree choice=(ConditionalExpressionTree)e;
            ExpressionTree chosen=selections.get(choice);
            if(chosen==null){Boolean truth=path==null?BooleanSemantics.booleanConstant(choice.getCondition()):condition(choice.getCondition(),path,stable);
                if(truth==null||!InvocationFlow.safePrefix(choice.getTrueExpression())||!InvocationFlow.safePrefix(choice.getFalseExpression()))return ValueFacts.UNKNOWN;
                chosen=truth?choice.getTrueExpression():choice.getFalseExpression();}
            e=unwrap(chosen);
        }
        if(e instanceof AssignmentTree){ExpressionTree target=unwrap(((AssignmentTree)e).getVariable());if(!(target instanceof IdentifierTree)||path==null||!path.locals.contains(target.toString()))return ValueFacts.UNKNOWN;e=target;}
        ValueFacts syntax=ValueFacts.syntax(e,exactInt(e,path));
        if(path==null||e instanceof LiteralTree)return syntax;
        IntegralRange number=syntax.integer;
        if(number==null&&e instanceof IdentifierTree&&path.locals.contains(e.toString())&&IntegralSemantics.integralType(path.receivers.get(e.toString())))number=path.numbers.get(e.toString());
        Number floating=e instanceof IdentifierTree&&path.locals.contains(e.toString())&&NumericSemantics.floating(path.receivers.get(e.toString()))?path.floating.get(e.toString()):null;
        ExceptionOutcome exception=e instanceof IdentifierTree&&path.locals.contains(e.toString())?path.exceptions.get(e.toString()):null;
        ScalarConversion.Box box=e instanceof IdentifierTree&&path.locals.contains(e.toString())?path.boxes.get(e.toString()):null;
        String type=e instanceof IdentifierTree&&path.locals.contains(e.toString())?path.receivers.get(e.toString()):syntax.primitiveType;
        ReferenceValue reference=referenceFact(e,path);
        Boolean flag=e instanceof IdentifierTree&&IntegralSemantics.integralType(path.receivers.get(e.toString()))?null:condition(e,path,stable);
        return number==null&&reference==null&&flag==null&&floating==null&&exception==null&&box==null&&!syntax.literal?ValueFacts.UNKNOWN:new ValueFacts(syntax.literal,number,reference,flag,floating,exception,box,RuntimeTypeRelations.primitive(type)?type:null);
    }
    static ExpressionTree unwrap(ExpressionTree e){while(e instanceof ParenthesizedTree)e=((ParenthesizedTree)e).getExpression();return e;}
    static ExpressionTree nullableReference(ExpressionTree expression){
        ExpressionTree e=unwrap(expression);
        if(!(e instanceof BinaryTree)||(e.getKind()!=Tree.Kind.EQUAL_TO&&e.getKind()!=Tree.Kind.NOT_EQUAL_TO))return null;
        BinaryTree b=(BinaryTree)e;ExpressionTree l=unwrap(b.getLeftOperand()),r=unwrap(b.getRightOperand());
        return l.getKind()==Tree.Kind.NULL_LITERAL?r:r.getKind()==Tree.Kind.NULL_LITERAL?l:null;
    }
    static <V> Boolean referenceCondition(ExpressionTree expression,FlowPath<V> path){
        ExpressionTree ref=nullableReference(expression);if(ref==null)return null;
        Nullness fact=nullness(ref,path);return fact==null?null:(fact==Nullness.NULL)==(unwrap(expression).getKind()==Tree.Kind.EQUAL_TO);
    }
    /** 선언 타입은 지역 슬롯의 수명과 함께 유지한다. 이후 대입에서 런타임 타입으로 바꾸지 않는다. */
    static void declareLocal(FlowPath<?> path,String name,String receiverType){
        path.locals.add(name);
        path.receivers.put(name,receiverType);
    }

    /** 실제 평가 패킷에서 지역 슬롯의 사실과 원천을 교체한다. 원천 보존 정책만 값 도메인에 위임한다. */
    static <V> V storeLocal(FlowPath<V> path,String name,String scalarType,EvaluatedValue<V> packet,UnaryOperator<V> retainOrigin){
        if(!path.locals.contains(name))throw new IllegalArgumentException("local binding required");
        storeFacts(path,name,scalarType,packet);
        path.values.remove(name);
        V retained=packet.origin==null?null:retainOrigin.apply(packet.origin);
        if(retained!=null)path.values.put(name,retained);
        return retained;
    }
    /** 평가가 끝난 패킷과 선언 타입을 사용해 기존 지역 바인딩의 사실을 교체한다. */
    static <V> void storeFacts(FlowPath<V> path,String name,String type,EvaluatedValue<V> value){
        path.forgetBindingFacts(name);
        if(!path.locals.contains(name))return;
        ValueFacts facts=ValueFacts.stored(type,value.facts);
        if(facts.box!=null)path.boxes.put(name,facts.box);
        if(!RuntimeTypeRelations.primitive(type)&&facts.exception!=null)path.exceptions.put(name,facts.exception);
        ReferenceValue reference=facts.reference==null&&path.valueDomain.allocation(value.origin)?ReferenceValue.NON_NULL:facts.reference;
        if(reference!=null)path.referenceFacts.put(name,reference);
        if("boolean".equals(type)&&facts.flag!=null)path.booleans.put(name,facts.flag);
        IntegralRange n=facts.integer;
        n=IntegralSemantics.within(type,n);if(n!=null)path.numbers.put(name,n);
        if(NumericSemantics.floating(type)&&facts.floating!=null)path.floating.put(name,facts.floating);
    }
    /** Combined finite boolean, numeric and reference domain. The mask has
     * separate definitely-true/false bits; unknown leaves never prove either. */
    static <V> Boolean condition(ExpressionTree e,FlowPath<V> path,Set<String> stable){
        if(!BooleanSemantics.pureCondition(e,0)||!path.feasible())return null;
        Boolean fixed=BooleanSemantics.conditionValue(e,stable,path.booleans,path.domain);if(fixed!=null)return fixed;
        BooleanPathDomain domain=path.domain;
        if(domain==null)domain=BooleanPathDomain.create(Collections.emptySet(),Collections.emptyMap());
        return domain.value(e,leaf->leafValue(leaf,path,stable));
    }
    private static <V> Boolean leafValue(ExpressionTree e,FlowPath<V> path,Set<String> stable){
        Boolean b=BooleanSemantics.conditionValue(e,stable,path.booleans,null);
        if(b!=null)return b;
        b=IntegralRange.value(e,path.numbers,0);if(b!=null)return b;
        if(e instanceof BinaryTree&&ValueFacts.comparison(e.getKind())){BinaryTree test=(BinaryTree)e;
            ValueFacts left=scalarLeaf(test.getLeftOperand(),path),right=scalarLeaf(test.getRightOperand(),path);
            if(left.floating!=null||right.floating!=null){Boolean exact=NumericSemantics.compare(e.getKind(),left,right);if(exact!=null)return exact;}
        }
        return referenceCondition(e,path);
    }
    private static ValueFacts scalarLeaf(ExpressionTree expression,FlowPath<?> path){
        ExpressionTree e=unwrap(expression);if(e instanceof IdentifierTree&&path.locals.contains(e.toString()))return new ValueFacts(false,path.numbers.get(e.toString()),null,null,path.floating.get(e.toString()));
        return ValueFacts.syntax(e,IntegralRange.intConstant(e));
    }
    static <V> void restrict(FlowPath<V> path,ExpressionTree expression,boolean truth,Set<String> stable){
        if(!BooleanSemantics.pureCondition(expression,0))return;
        Boolean known=condition(expression,path,stable);
        if(known!=null&&known!=truth){path.impossible=true;return;}
        if(path.domain!=null){path.domain=path.domain.restrict(expression,truth,leaf->leafValue(leaf,path,stable));path.domain.commonInto(path.booleans);}
        else BooleanSemantics.constrainBoolean(expression,truth,stable,path.booleans,0);
        boolean projected=refine(path,expression,truth,stable);
        if(known==null&&!projected)path.guardUnproven=true;
    }
    /** Record only bounded, independently representable restrictions. Complex
     * relations can remain unknown without inventing a caller predicate. */
    private static <V> boolean refine(FlowPath<V> path,ExpressionTree expression,boolean truth,Set<String> stable){
        ExpressionTree test=unwrap(expression);
        if(test.getKind()==Tree.Kind.LOGICAL_COMPLEMENT)return refine(path,((UnaryTree)test).getExpression(),!truth,stable);
        if(test instanceof BinaryTree&&(test.getKind()==Tree.Kind.CONDITIONAL_AND&&truth||test.getKind()==Tree.Kind.CONDITIONAL_OR&&!truth)){
            BinaryTree b=(BinaryTree)test;boolean left=refine(path,b.getLeftOperand(),truth,stable);boolean right=refine(path,b.getRightOperand(),truth,stable);return left&&right;
        }
        BooleanSemantics.FlagRef flag=BooleanSemantics.flagRef(test);
        if(flag!=null&&stable.contains(flag.name)&&path.locals.contains(flag.name)){
            path.restrict(flag.name,truth^flag.inverted);return path.stableInputs.contains(flag.name);
        }
        if(test instanceof LiteralTree)return BooleanSemantics.booleanConstant(test)!=null;
        ExpressionTree ref=nullableReference(test);
        if(ref instanceof IdentifierTree&&path.locals.contains(ref.toString())){
            refineReference(path,ref.toString(),truth==(test.getKind()==Tree.Kind.EQUAL_TO));return path.stableInputs.contains(ref.toString());
        }
        if(test instanceof BinaryTree&&ValueFacts.comparison(test.getKind())){
            BinaryTree b=(BinaryTree)test;ExpressionTree left=unwrap(b.getLeftOperand()),right=unwrap(b.getRightOperand());
            IntegralRange constant=IntegralRange.operand(right,path.numbers);Tree.Kind kind=test.getKind();
            if(!(left instanceof IdentifierTree)||constant==null||constant.lower!=constant.upper){constant=IntegralRange.operand(left,path.numbers);left=right;kind=IntegralRange.reverse(kind);}
            if(left instanceof IdentifierTree&&constant!=null&&constant.lower==constant.upper&&path.locals.contains(left.toString())){
                String name=left.toString();IntegralRange prior=path.numbers.get(name);if(prior==null)prior=IntegralRange.bounds(path.receivers.get(name));
                if(prior!=null){IntegralRange next=prior.constrain(kind,constant.lower,truth);if(next==null)path.impossible=true;else path.numbers.put(name,next);return path.stableInputs.contains(name);}
            }
        }
        // Export a full stable-input truth relation, even when it does not
        // imply an individual flag (e.g. !(a && b)).
        Set<String> names=new HashSet<>();
        return path.domain!=null&&BooleanSemantics.booleanFormula(test,stable,names,0)&&path.stableInputs.containsAll(names);
    }
}
