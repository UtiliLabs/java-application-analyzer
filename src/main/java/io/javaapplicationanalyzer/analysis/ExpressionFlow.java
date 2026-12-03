package io.javaapplicationanalyzer.analysis;

import io.javaapplicationanalyzer.analysis.syntax.Syntax.*;
import java.util.*;
import java.util.concurrent.CancellationException;

/** Shared path-sensitive expression scheduler. Owns ordering, short-circuit
 * and conditional edges independently of heap, origins, framework and reports. */
final class ExpressionFlow<P,V> {
    static final class BranchValue<P,V> {
        final P path; final V origin; final ValueFacts facts;
        BranchValue(P path,V origin){this(path,origin,null);}
        BranchValue(P path,V origin,ValueFacts facts){this.path=Objects.requireNonNull(path);this.origin=origin;this.facts=facts;}
    }
    static final class ConditionPath<P> {
        final P path; final boolean truth;
        ConditionPath(P path,boolean truth){this.path=Objects.requireNonNull(path);this.truth=truth;}
    }
    interface Domain<P,V> {
        void bind(P path);
        boolean feasible(P path);
        boolean terminal(P path);
        boolean limited();
        boolean allow(int nesting,boolean condition);
        P stop(P path,String label,boolean budget);
        P fork(P path,String label);
        P unresolvedComparison(P path,ExpressionTree expression,String label);
        String location(Tree tree);
        List<ConditionPath<P>> pure(ExpressionTree e,P path,String label);
        Boolean booleanConstant(ExpressionTree expression);
        boolean effectFreeCondition(ExpressionTree expression);
        default boolean evaluatedBoolean(ExpressionTree expression,P path){return false;}
        List<ConditionPath<P>> conditionLeaf(ExpressionTree e,P path,int nesting,String label);
        List<BranchValue<P,V>> switchValue(ExpressionTree expression,P path,int nesting);
        List<BranchValue<P,V>> convertSwitchCondition(SwitchExpressionTree expression,BranchValue<P,V> selected);
        ExpressionTree wrappedBody(ExpressionTree expression,P path);
        V wrap(ExpressionTree expression,P path,V origin);
        List<BranchValue<P,V>> invocation(MethodInvocationTree call,P path,int nesting);
        List<BranchValue<P,V>> atom(ExpressionTree expression,P path,int nesting);
        String conditionalType(ConditionalExpressionTree site,P path);
        List<BranchValue<P,V>> convertConditionalArm(ExpressionTree arm,String type,BranchValue<P,V> selected);
        void enterConditional(P input,P branch,ExpressionTree condition,boolean truth);
        void leaveConditional(P input,P branch);
    }
    private final Domain<P,V> domain;
    ExpressionFlow(Domain<P,V> domain){this.domain=Objects.requireNonNull(domain);}
    private static ExpressionTree unwrap(ExpressionTree e){while(e instanceof ParenthesizedTree)e=((ParenthesizedTree)e).getExpression();return e;}
    private static boolean branching(ExpressionTree e){return e instanceof ConditionalExpressionTree||e instanceof SwitchExpressionTree;}
    private static void cancellation(){if(Thread.currentThread().isInterrupted())throw new CancellationException();}
    private List<BranchValue<P,V>> stopped(P path,boolean budget){return Collections.singletonList(new BranchValue<>(domain.stop(path,null,budget),null));}
    List<BranchValue<P,V>> value(ExpressionTree expression,P path,int nesting){
        cancellation();domain.bind(path);
        if(!domain.feasible(path))return Collections.emptyList();
        if(domain.terminal(path))return Collections.singletonList(new BranchValue<>(path,null));
        if(domain.limited())return stopped(path,false);
        ExpressionTree unwrapped=unwrap(expression);
        if(unwrapped instanceof SwitchExpressionTree)return domain.switchValue(unwrapped,path,nesting);
        if(unwrapped instanceof ConditionalExpressionTree){
            if(!domain.allow(nesting,false))return stopped(path,true);
            ConditionalExpressionTree choice=(ConditionalExpressionTree)unwrapped;
            String type=domain.conditionalType(choice,path);
            List<BranchValue<P,V>> out=new ArrayList<>();
            for(ConditionPath<P> condition:conditions(choice.getCondition(),path,nesting,"TERNARY "+domain.location(choice))){
                P branch=condition.path;
                if(domain.terminal(branch)){out.add(new BranchValue<>(branch,null));continue;}
                domain.enterConditional(path,branch,choice.getCondition(),condition.truth);
                ExpressionTree arm=condition.truth?choice.getTrueExpression():choice.getFalseExpression();
                for(BranchValue<P,V> selected:value(arm,branch,nesting+1)){
                    // 타입은 두 팔에서 결정하며 실제 변환은 평가한 팔에만 적용한다.
                    List<BranchValue<P,V>> converted=type==null||domain.terminal(selected.path)?
                            Collections.singletonList(selected):domain.convertConditionalArm(arm,type,selected);
                    for(BranchValue<P,V> exit:converted){
                        domain.leaveConditional(path,exit.path);
                        out.add(exit);
                    }
                }
            }
            return out;
        }
        ExpressionTree body=domain.wrappedBody(unwrapped,path);
        if(branching(unwrap(body))){
            List<BranchValue<P,V>> wrapped=new ArrayList<>();
            for(BranchValue<P,V> candidate:value(body,path,nesting+1)){
                domain.bind(candidate.path);
                V result=domain.terminal(candidate.path)?null:domain.wrap(unwrapped,candidate.path,candidate.origin);
                wrapped.add(new BranchValue<>(candidate.path,result));
            }
            return wrapped;
        }
        if(unwrapped instanceof MethodInvocationTree){List<BranchValue<P,V>> invocation=domain.invocation((MethodInvocationTree)unwrapped,path,nesting);if(invocation!=null)return invocation;}
        return domain.atom(expression,path,nesting);
    }
    List<ConditionPath<P>> conditions(ExpressionTree e,P path,int nesting,String label){
        cancellation();
        if(!domain.feasible(path))return Collections.emptyList();
        if(domain.terminal(path))return Collections.singletonList(new ConditionPath<>(path,false));
        if(e==null||domain.limited()||!domain.allow(nesting,true))return Collections.singletonList(new ConditionPath<>(domain.stop(path,label+" LIMIT",true),false));
        List<ConditionPath<P>> pure=domain.pure(e,path,label);if(pure!=null)return pure;
        if(e instanceof ParenthesizedTree)return conditions(((ParenthesizedTree)e).getExpression(),path,nesting+1,label);
        Tree.Kind kind=e.getKind();
        if(kind==Tree.Kind.LOGICAL_COMPLEMENT){List<ConditionPath<P>> out=new ArrayList<>();for(ConditionPath<P> c:conditions(((UnaryTree)e).getExpression(),path,nesting+1,label))out.add(new ConditionPath<>(c.path,!c.truth));return out;}
        if(e instanceof BinaryTree&&(kind==Tree.Kind.CONDITIONAL_AND||kind==Tree.Kind.CONDITIONAL_OR)){
            BinaryTree b=(BinaryTree)e;boolean and=kind==Tree.Kind.CONDITIONAL_AND;List<ConditionPath<P>> out=new ArrayList<>();
            for(ConditionPath<P> left:conditions(b.getLeftOperand(),path,nesting+1,label+" LEFT")){
                if(domain.terminal(left.path)||left.truth!=and)out.add(left);else out.addAll(conditions(b.getRightOperand(),left.path,nesting+1,label+" RIGHT"));
            }return out;
        }
        if(e instanceof BinaryTree&&(kind==Tree.Kind.EQUAL_TO||kind==Tree.Kind.NOT_EQUAL_TO)){
            BinaryTree b=(BinaryTree)e;Boolean left=domain.booleanConstant(b.getLeftOperand()),right=domain.booleanConstant(b.getRightOperand());boolean useLeft=left!=null&&domain.effectFreeCondition(b.getLeftOperand());
            if(useLeft||right!=null&&domain.effectFreeCondition(b.getRightOperand())){
                boolean constant=useLeft?left:right;boolean invert=constant==(kind==Tree.Kind.NOT_EQUAL_TO);List<ConditionPath<P>> out=new ArrayList<>();
                for(ConditionPath<P> c:conditions(useLeft?b.getRightOperand():b.getLeftOperand(),path,nesting+1,label))out.add(new ConditionPath<>(c.path,c.truth^invert));return out;
            }
        }
        if(e instanceof ConditionalExpressionTree){ConditionalExpressionTree choice=(ConditionalExpressionTree)e;List<ConditionPath<P>> out=new ArrayList<>();
            for(ConditionPath<P> c:conditions(choice.getCondition(),path,nesting+1,label+" SELECT")){if(domain.terminal(c.path))out.add(c);else out.addAll(conditions(c.truth?choice.getTrueExpression():choice.getFalseExpression(),c.path,nesting+1,label+" VALUE"));}return out;
        }
        if(e instanceof SwitchExpressionTree){
            List<ConditionPath<P>> out=new ArrayList<>();
            for(BranchValue<P,V> value:domain.switchValue(e,path,nesting)){
                if(domain.terminal(value.path)){out.add(new ConditionPath<>(value.path,false));continue;}
                for(BranchValue<P,V> converted:domain.convertSwitchCondition((SwitchExpressionTree)e,value)){
                    if(domain.terminal(converted.path))out.add(new ConditionPath<>(converted.path,false));
                    else if(converted.facts==null||converted.facts.flag==null)
                        out.add(new ConditionPath<>(domain.unresolvedComparison(converted.path,e,label),false));
                    else {
                        boolean truth=converted.facts.flag;
                        out.add(new ConditionPath<>(domain.fork(converted.path,label+(truth?" TRUE":" FALSE")),truth));
                    }
                }
            }
            return out;
        }
        // Non-pure comparison leaves must consume the actual operand packets.
        // Keep the pre-existing conservative stop when no result is proved.
        if((e instanceof BinaryTree&&ValueFacts.comparison(kind))||domain.evaluatedBoolean(e,path)){
            List<ConditionPath<P>> out=new ArrayList<>();
            for(BranchValue<P,V> result:domain.atom(e,domain.fork(path,label+" COMPARE"),nesting)){
                if(domain.terminal(result.path))out.add(new ConditionPath<>(result.path,false));
                else if(result.facts!=null&&result.facts.flag!=null){
                    out.add(new ConditionPath<>(domain.fork(result.path,result.facts.flag?"TRUE":"FALSE"),result.facts.flag));
                }else out.add(new ConditionPath<>(domain.unresolvedComparison(result.path,e,label),false));
            }
            return out;
        }
        return domain.conditionLeaf(e,path,nesting,label);
    }
}
