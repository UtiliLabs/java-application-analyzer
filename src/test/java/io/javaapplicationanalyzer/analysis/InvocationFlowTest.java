package io.javaapplicationanalyzer.analysis;

import io.javaapplicationanalyzer.analysis.syntax.ParserAdapter;
import io.javaapplicationanalyzer.analysis.syntax.Syntax.*;
import io.javaapplicationanalyzer.analysis.ExpressionFlow.BranchValue;
import java.util.*;

/** Independent scheduler tests without frameworks, report rows, or symbol resolution. */
public final class InvocationFlowTest {
    private static int checks;
    private static void check(boolean value,String message){if(!value)throw new AssertionError(message);checks++;}
    private static ExpressionTree parse(String expression)throws Exception{
        ClassTree type=(ClassTree)ParserAdapter.parse("class T { Object f(){return "+expression+";} }").getTypeDecls().get(0);
        return ((ReturnTree)((MethodTree)type.getMembers().get(0)).getBody().getStatements().get(0)).getExpression();
    }
    private static final class Domain implements InvocationFlow.Domain<DataOrigin> {
        final Set<String> primitive=new HashSet<>(Arrays.asList("a","b")),stable=new HashSet<>(primitive);
        final Map<ConditionalExpressionTree,ExpressionTree> selected=new IdentityHashMap<>();
        final List<List<String>> evaluations=new ArrayList<>();final List<Map<String,Boolean>> facts=new ArrayList<>();
        int remaining=1000;boolean limited,calleeFlag;
        public Set<String> primitiveFlags(){return primitive;}
        public Set<String> stableFlags(){return stable;}
        public Map<ConditionalExpressionTree,ExpressionTree> selections(){return selected;}
        public String location(Tree site){return "site";}
        public boolean limited(){return limited;}
        public boolean spend(){return remaining-->0;}
        public void limit(){limited=true;}
        public void bind(FlowPath<DataOrigin> path){}
        public ExpressionTree wrappedBody(ExpressionTree e,FlowPath<DataOrigin> path){return null;}
        public boolean supportedConstruction(NewClassTree creation){return true;}
        public BitSet branchArguments(MethodInvocationTree call,FlowPath<DataOrigin> path){BitSet b=new BitSet();if(calleeFlag)b.set(0);return b;}
        public DataOrigin evaluateAtomic(ExpressionTree e,FlowPath<DataOrigin> path){List<String> values=new ArrayList<>();
            if(e instanceof MethodInvocationTree)for(ExpressionTree value:((MethodInvocationTree)e).getArguments()){
                if(value instanceof ConditionalExpressionTree){ExpressionTree chosen=selected.get(value);values.add(chosen==null?"unselected":chosen.toString());}else values.add(value.toString());}
            evaluations.add(values);facts.add(new HashMap<>(path.booleans));return null;}
    }
    private static FlowPath<DataOrigin> path(Domain domain){FlowPath<DataOrigin> path=OriginValueAdapter.path(Collections.emptyMap(),Collections.emptyMap(),"");path.domain=BooleanPathDomain.create(domain.stable,path.booleans);return path;}
    public static void main(String[] args)throws Exception{
        Domain d=new Domain();InvocationFlow<DataOrigin> flow=new InvocationFlow<>(d);FlowPath<DataOrigin> parent=path(d);
        List<BranchValue<FlowPath<DataOrigin>,DataOrigin>> result=flow.direct((MethodInvocationTree)parse("f(a?x:y,!a?z:w)"),parent,0);
        check(result.size()==2,"same guard gives two branches, not four");
        check(d.evaluations.equals(Arrays.asList(Arrays.asList("x","w"),Arrays.asList("y","z"))),"inverted guard correlated");
        check(d.selected.isEmpty(),"temporary selections restored");check(parent.booleans.isEmpty(),"parent facts unchanged");
        d=new Domain();flow=new InvocationFlow<>(d);result=flow.direct((MethodInvocationTree)parse("f(a&&!a?x:y)"),path(d),0);
        check(result.size()==1&&d.evaluations.get(0).equals(Collections.singletonList("y")),"contradictory compound guard pruned");
        d=new Domain();flow=new InvocationFlow<>(d);result=flow.direct((MethodInvocationTree)parse("f(a||!a?x:y)"),path(d),0);
        check(result.size()==1&&d.evaluations.get(0).equals(Collections.singletonList("x")),"tautological compound guard pruned");
        d=new Domain();flow=new InvocationFlow<>(d);check(flow.direct((MethodInvocationTree)parse("f(g(),a?x:y)"),path(d),0)==null&&d.evaluations.isEmpty(),"effectful prefix cannot be preselected");
        check(flow.direct((MethodInvocationTree)parse("g().f(a?x:y)"),path(d),0)==null,"effectful receiver cannot be preselected");
        check(flow.direct((MethodInvocationTree)parse("f(g()?x:y)"),path(d),0)==null,"effectful guard cannot be preselected");
        d=new Domain();d.remaining=1;flow=new InvocationFlow<>(d);result=flow.direct((MethodInvocationTree)parse("f(a?x:y,b?z:w)"),path(d),0);
        check(d.limited&&result.stream().allMatch(v->v.path.stopped()),"budget exhaustion keeps only aborted paths");check(d.selected.isEmpty(),"budget exhaustion restores selection");
        d=new Domain();d.calleeFlag=true;flow=new InvocationFlow<>(d);result=flow.evaluate(parse("f(a)"),path(d),0);
        check(result.size()==2&&d.facts.get(0).get("a")&&!d.facts.get(1).get("a"),"callee branch parameter schedules two values");
        d=new Domain();d.calleeFlag=true;flow=new InvocationFlow<>(d);result=flow.evaluate(parse("f(a)"),path(d).fork("test"),17);
        check(d.limited&&result.get(0).path.stopped()&&d.evaluations.isEmpty(),"nesting limit cannot execute atomic call");
        d=new Domain();flow=new InvocationFlow<>(d);FlowPath<DataOrigin> aborted=path(d);aborted.abort();result=flow.evaluate(parse("f(a)"),aborted,0);
        check(result.size()==1&&d.evaluations.isEmpty(),"aborted path not evaluated");
        d=new Domain();flow=new InvocationFlow<>(d);FlowPath<DataOrigin> mixed=path(d);mixed.locals.add("n");mixed.numbers.put("n",new IntegralRange(2,2));
        result=flow.direct((MethodInvocationTree)parse("f(n!=2?x:y)"),mixed,0);
        check(result.size()==1&&d.evaluations.get(0).equals(Collections.singletonList("y")),"invocation uses common numeric fact");
        d=new Domain();flow=new InvocationFlow<>(d);mixed=path(d);mixed.locals.add("n");mixed.numbers.put("n",new IntegralRange(2,2));
        result=flow.direct((MethodInvocationTree)parse("f(a&&n==2?x:y)"),mixed,0);
        check(result.size()==2&&d.facts.get(0).get("a")&&!d.facts.get(1).get("a"),"invocation uses mixed mask restriction");
        System.out.println("Common invocation flow checks: "+checks+" passed");
    }
}
