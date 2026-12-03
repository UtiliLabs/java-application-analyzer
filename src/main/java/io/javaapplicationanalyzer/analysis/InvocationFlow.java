package io.javaapplicationanalyzer.analysis;

import io.javaapplicationanalyzer.analysis.syntax.Syntax.*;
import io.javaapplicationanalyzer.analysis.ExpressionFlow.BranchValue;
import io.javaapplicationanalyzer.analysis.BooleanSemantics.FlagRef;
import static io.javaapplicationanalyzer.analysis.BooleanSemantics.*;
import java.util.*;

/** Shared bounded invocation/expression branch scheduler. It owns safe
 * preselection, correlation, branch budgets and restoration; the semantic
 * adapter supplies declarations and already existing domain operations.
 * No business, evidence or output types are consumed by this scheduler. */
final class InvocationFlow<V> {
    interface Domain<V> {
        Set<String> primitiveFlags();
        Set<String> stableFlags();
        Map<ConditionalExpressionTree,ExpressionTree> selections();
        String location(Tree site);
        boolean limited();
        boolean spend();
        void limit();
        void bind(FlowPath<V> path);
        ExpressionTree wrappedBody(ExpressionTree expression,FlowPath<V> path);
        boolean supportedConstruction(NewClassTree creation);
        BitSet branchArguments(MethodInvocationTree call,FlowPath<V> path);
        V evaluateAtomic(ExpressionTree expression,FlowPath<V> path);
        default EvaluatedValue<V> evaluatePacket(ExpressionTree expression,FlowPath<V> path){return new EvaluatedValue<>(evaluateAtomic(expression,path),ValueFacts.UNKNOWN);}
        default List<BranchValue<FlowPath<V>,V>> evaluateBranches(ExpressionTree expression,FlowPath<V> path){
            EvaluatedValue<V> value=evaluatePacket(expression,path);
            return Collections.singletonList(new BranchValue<>(path,value.origin,value.facts));
        }
    }
    private final Domain<V> domain;
    InvocationFlow(Domain<V> domain){this.domain=Objects.requireNonNull(domain);}
    private static final class Choice {
        final ConditionalExpressionTree site;final int position;final FlagRef flag;
        Choice(ConditionalExpressionTree site,int position,FlagRef flag){this.site=site;this.position=position;this.flag=flag;}
    }
    private static final class Decision {
        final FlagRef flag;final String label;
        Decision(FlagRef flag,String label){this.flag=flag;this.label=label;}
    }
    private static final class Plan {Decision decision;int nodes;}
    private static ExpressionTree unwrap(ExpressionTree e){while(e instanceof ParenthesizedTree)e=((ParenthesizedTree)e).getExpression();return e;}
    /** Only arguments that cannot change the value of a later guard may be
     * skipped while choosing a branch. This is not a general purity proof. */
    static boolean safePrefix(ExpressionTree e){
        e=unwrap(e);
        return e instanceof IdentifierTree||e instanceof LiteralTree||e instanceof MemberSelectTree&&((MemberSelectTree)e).getIdentifier().contentEquals("class");
    }
    private static boolean directReceiver(ExpressionTree selector){
        if(selector instanceof IdentifierTree)return true;
        if(!(selector instanceof MemberSelectTree))return false;
        ExpressionTree receiver=((MemberSelectTree)selector).getExpression();
        if(receiver instanceof IdentifierTree)return true;
        if(!(receiver instanceof MemberSelectTree))return false;
        ExpressionTree qualifier=((MemberSelectTree)receiver).getExpression();return qualifier instanceof IdentifierTree&&((IdentifierTree)qualifier).getName().equals("this");
    }
    /** null means no safe direct plan: the common atomic scheduler still
     * processes the expression and records unresolved effects when needed. */
    List<BranchValue<FlowPath<V>,V>> direct(MethodInvocationTree call,FlowPath<V> path,int nesting){
        if(!directReceiver(call.getMethodSelect()))return null;
        List<Choice> choices=new ArrayList<>();boolean prefixSafe=true;
        Set<String> primitive=null;
        for(int i=0;i<call.getArguments().size();i++){
            ExpressionTree value=unwrap(call.getArguments().get(i));
            if(!(value instanceof ConditionalExpressionTree)){prefixSafe&=safePrefix(value);continue;}
            ConditionalExpressionTree choice=(ConditionalExpressionTree)value;
            if(!pureCondition(choice.getCondition(),0))return null;
            Boolean fixed=booleanConstant(choice.getCondition());
            if(fixed!=null){prefixSafe&=safePrefix(fixed?choice.getTrueExpression():choice.getFalseExpression());continue;}
            if(!prefixSafe)return null;
            FlagRef ref=flagRef(choice.getCondition());
            if(primitive==null)primitive=domain.primitiveFlags();
            // boxed Boolean은 언박싱 예외가 가능하므로 실제 피연산자 평가 시점에 분기한다.
            if(ref!=null&&!primitive.contains(ref.name))return null;
            if(ref==null&&!safeCompoundGuard(choice.getCondition(),primitive,path,0))return null;
            choices.add(new Choice(choice,i+1,ref));
            prefixSafe&=safePrefix(choice.getTrueExpression())&&safePrefix(choice.getFalseExpression());
        }
        if(choices.isEmpty())return null;
        List<BranchValue<FlowPath<V>,V>> out=new ArrayList<>();
        expand(call,path,nesting,choices,0,new HashMap<>(path.booleans),domain.stableFlags(),out);return out;
    }
    /** 인자 재배치가 가능한 조건은 기본형 플래그와 증명된 비교식으로 제한한다. */
    private boolean safeCompoundGuard(ExpressionTree expression,Set<String> primitive,FlowPath<V> path,int depth){
        if(depth>16)return false;
        ExpressionTree site=unwrap(expression);
        FlagRef flag=flagRef(site);
        if(flag!=null)return primitive.contains(flag.name);
        if(site instanceof LiteralTree)return booleanConstant(site)!=null;
        if(site.getKind()==Tree.Kind.LOGICAL_COMPLEMENT)
            return safeCompoundGuard(((UnaryTree)site).getExpression(),primitive,path,depth+1);
        if(site instanceof BinaryTree){
            BinaryTree binary=(BinaryTree)site;
            if(site.getKind()==Tree.Kind.CONDITIONAL_AND||site.getKind()==Tree.Kind.CONDITIONAL_OR)
                return safeCompoundGuard(binary.getLeftOperand(),primitive,path,depth+1)&&safeCompoundGuard(binary.getRightOperand(),primitive,path,depth+1);
        }
        return PathValueSemantics.condition(site,path,domain.stableFlags())!=null;
    }
    private BranchValue<FlowPath<V>,V> stop(FlowPath<V> path){domain.limit();path.abort();return new BranchValue<>(path,null);}
    private void expand(MethodInvocationTree call,FlowPath<V> path,int nesting,List<Choice> choices,int index,Map<String,Boolean> known,Set<String> stable,List<BranchValue<FlowPath<V>,V>> out){
        if(Thread.currentThread().isInterrupted())throw new java.util.concurrent.CancellationException();
        if(domain.limited()||index<choices.size()&&(nesting+index>=16||!domain.spend())){out.add(stop(path));return;}
        if(index==choices.size()){out.addAll(evaluate(call,path,nesting+index));return;}
        Choice choice=choices.get(index);FlagRef ref=choice.flag;Boolean fixed=ref==null?null:known.get(ref.name);
        Boolean pureFixed=PathValueSemantics.condition(choice.site.getCondition(),path,stable);
        for(boolean truth:new boolean[]{true,false}){
            boolean base=ref!=null&&(truth^ref.inverted);
            if(fixed!=null&&fixed!=base||pureFixed!=null&&pureFixed!=truth)continue;
            FlowPath<V> branch=path.fork("TERNARY ARG "+domain.location(choice.site)+(choices.size()>1?" #"+choice.position:"")+(truth?" TRUE":" FALSE"));
            PathValueSemantics.restrict(branch,choice.site.getCondition(),truth,stable);
            if(ref!=null){
                known.put(ref.name,base);
                if(stable.contains(ref.name))branch.restrict(ref.name,base);
            }
            Map<ConditionalExpressionTree,ExpressionTree> selected=domain.selections();
            ExpressionTree previous=selected.put(choice.site,truth?choice.site.getTrueExpression():choice.site.getFalseExpression());
            try{if(branch.feasible())expand(call,branch,nesting,choices,index+1,known,stable,out);}
            finally{
                if(previous==null)selected.remove(choice.site);else selected.put(choice.site,previous);
                if(ref!=null){if(fixed==null)known.remove(ref.name);else known.put(ref.name,fixed);}
            }
            if(domain.limited()){FlowPath<V> unresolved=path.fork("TERNARY ARG 미해결");unresolved.abort();out.add(new BranchValue<>(unresolved,null));return;}
        }
    }
    /** Walk in evaluation order; do not schedule unsupported or effectful
     * guards ahead of their original evaluation. */
    private boolean plan(ExpressionTree e,FlowPath<V> path,Set<String> stable,Plan plan,int nesting){
        if(e==null)return true;
        if(nesting>24||++plan.nodes>256)return false;
        if(e instanceof IdentifierTree||e instanceof LiteralTree)return true;
        if(e instanceof ParenthesizedTree)return plan(((ParenthesizedTree)e).getExpression(),path,stable,plan,nesting+1);
        if(e instanceof MemberSelectTree)return plan(((MemberSelectTree)e).getExpression(),path,stable,plan,nesting+1);
        if(e instanceof ArrayAccessTree){ArrayAccessTree access=(ArrayAccessTree)e;return integerLiteral(access.getIndex())&&plan(access.getExpression(),path,stable,plan,nesting+1);}
        if(e.getKind()==Tree.Kind.LOGICAL_COMPLEMENT)return flagRef(e)!=null||booleanConstant(e)!=null;
        if(e instanceof ConditionalExpressionTree){
            ConditionalExpressionTree choice=(ConditionalExpressionTree)e;ExpressionTree selected=domain.selections().get(choice);
            if(selected!=null)return plan(selected,path,stable,plan,nesting+1);
            if(!pureCondition(choice.getCondition(),0))return false;
            Boolean fixed=PathValueSemantics.condition(choice.getCondition(),path,stable);
            if(fixed!=null)return plan(fixed?choice.getTrueExpression():choice.getFalseExpression(),path,stable,plan,nesting+1);
            FlagRef ref=flagRef(choice.getCondition());if(ref==null||!stable.contains(ref.name))return false;
            if(plan.decision==null)plan.decision=new Decision(ref,"TERNARY NESTED "+domain.location(choice));
            return plan(choice.getTrueExpression(),path,stable,plan,nesting+1)&&plan(choice.getFalseExpression(),path,stable,plan,nesting+1);
        }
        ExpressionTree body=domain.wrappedBody(e,path);if(body!=null)return plan(body,path,stable,plan,nesting+1);
        if(e instanceof BinaryTree&&e.getKind()==Tree.Kind.PLUS){BinaryTree b=(BinaryTree)e;return (stringLiteral(b.getLeftOperand())||stringLiteral(b.getRightOperand()))&&plan(b.getLeftOperand(),path,stable,plan,nesting+1)&&plan(b.getRightOperand(),path,stable,plan,nesting+1);}
        if(e instanceof NewClassTree){NewClassTree creation=(NewClassTree)e;return creation.getClassBody()==null&&creation.getEnclosingExpression()==null&&domain.supportedConstruction(creation)&&operands(creation.getArguments(),path,stable,plan,nesting);}
        if(!(e instanceof MethodInvocationTree))return false;
        MethodInvocationTree call=(MethodInvocationTree)e;
        if(call.getMethodSelect() instanceof MemberSelectTree){
            ExpressionTree receiver=((MemberSelectTree)call.getMethodSelect()).getExpression();
            if(!(receiver instanceof IdentifierTree||receiver instanceof MemberSelectTree||receiver instanceof MethodInvocationTree||receiver instanceof ParenthesizedTree||receiver instanceof ArrayAccessTree)||!plan(receiver,path,stable,plan,nesting+1))return false;
        }else if(!(call.getMethodSelect() instanceof IdentifierTree))return false;
        if(!operands(call.getArguments(),path,stable,plan,nesting))return false;
        if(plan.decision==null){
            BitSet flags=domain.branchArguments(call,path);
            for(int i=flags.nextSetBit(0);i>=0&&i<call.getArguments().size();i=flags.nextSetBit(i+1)){
                FlagRef ref=flagRef(call.getArguments().get(i));
                if(ref!=null&&stable.contains(ref.name)&&!path.booleans.containsKey(ref.name)){plan.decision=new Decision(ref,"CALL BOOL "+domain.location(call)+" #"+(i+1));break;}
            }
        }
        return true;
    }
    private static boolean integerLiteral(ExpressionTree e){e=unwrap(e);return e instanceof LiteralTree&&((LiteralTree)e).getValue() instanceof Integer;}
    private static boolean stringLiteral(ExpressionTree e){return e instanceof LiteralTree&&((LiteralTree)e).getValue() instanceof String;}
    private boolean operands(List<? extends ExpressionTree> values,FlowPath<V> path,Set<String> stable,Plan plan,int nesting){for(ExpressionTree e:values)if(!plan(e,path,stable,plan,nesting+1))return false;return true;}
    List<BranchValue<FlowPath<V>,V>> evaluate(ExpressionTree e,FlowPath<V> path,int nesting){
        if(Thread.currentThread().isInterrupted())throw new java.util.concurrent.CancellationException();
        domain.bind(path);
        if(path.terminal())return Collections.singletonList(new BranchValue<>(path,null));
        if(domain.limited()||nesting>16)return Collections.singletonList(stop(path));
        Set<String> stable=domain.stableFlags();Plan plan=new Plan();
        if(stable.stream().anyMatch(flag->!path.booleans.containsKey(flag))&&plan(e,path,stable,plan,0)&&plan.decision!=null){
            if(!domain.spend())return Collections.singletonList(stop(path));
            Decision decision=plan.decision;List<BranchValue<FlowPath<V>,V>> out=new ArrayList<>();
            for(boolean truth:new boolean[]{true,false}){
                FlowPath<V> branch=path.fork(decision.label+(truth?" TRUE":" FALSE"));branch.restrict(decision.flag.name,truth^decision.flag.inverted);
                if(!branch.feasible())continue;
                out.addAll(evaluate(e,branch,nesting+1));
                if(domain.limited()){path.abort();out.add(new BranchValue<>(path,null));break;}
            }
            return out;
        }
        List<BranchValue<FlowPath<V>,V>> values=domain.evaluateBranches(e,path);
        if(domain.limited()){path.abort();return Collections.singletonList(new BranchValue<>(path,null));}
        return values;
    }
}
