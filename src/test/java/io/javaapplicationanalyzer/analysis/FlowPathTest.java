package io.javaapplicationanalyzer.analysis;

import io.javaapplicationanalyzer.analysis.syntax.ParserAdapter;
import io.javaapplicationanalyzer.analysis.syntax.Syntax.*;
import java.util.*;

/** Shared path and lexical region invariants independent of any framework. */
public final class FlowPathTest {
    private static int checks;
    private static void check(boolean condition,String message){if(!condition)throw new AssertionError(message);checks++;}
    private static DataOrigin scalar(String name){return new DataOrigin(name,"String",DataOrigin.Protection.ORIGINAL,Collections.emptyList());}
    private static void scopes(){
        DataOrigin old=scalar("old"),changed=scalar("changed"),outer=new DataOrigin("LOCAL","Box",DataOrigin.Protection.UNKNOWN,Collections.emptyList(),null,false,null,Collections.singletonMap("field",old),null);
        Map<String,DataOrigin> roots=new LinkedHashMap<>();roots.put("slot",outer);roots.put("alias",outer);roots.put("other",old);
        FlowPath<DataOrigin> entry=OriginValueAdapter.path(roots,Collections.singletonMap("slot","Box"),"");
        entry.referenceFacts.put("slot",ReferenceValue.NON_NULL);entry.numbers.put("counter",new IntegralRange(3,3));
        entry.receivers.put("counter","int");entry.locals.add("counter");
        FlowPath.ScopeFrame<DataOrigin> frame=new FlowPath.ScopeFrame<>(entry,Arrays.asList("slot","counter","temporary"),Collections.emptySet());
        FlowPath<DataOrigin> left=entry.fork("LEFT"),right=entry.fork("RIGHT");
        check(left.values.versionStamp()==entry.values.versionStamp(),"entry heap shared");
        left.values.put("slot",changed);left.receivers.put("slot","String");left.locals.add("slot");left.referenceFacts.put("slot",ReferenceValue.STRING);
        left.values.put("temporary",old);left.locals.add("temporary");left.receivers.put("temporary","String");
        left.values.put("other",changed);left.numbers.put("counter",new IntegralRange(8,8));
        check(left.values.write(Collections.singletonList(new IdentityHeap.Write<>(outer.identity,"field",changed))),"alias write");
        Object version=left.values.versionStamp();left.completion=FlowCompletion.aborted();
        frame.leave(left);frame.leave(right);
        check(left.values.get("slot")==left.values.get("alias"),"restore root identity");
        check(left.values.get("slot").localFields.get("field")==changed,"scope exit retains write");
        check(left.values.versionStamp()==version,"scope exit does not republish allocation graph");
        check(right.values.get("slot").localFields.get("field")==old,"sibling isolation");
        check(entry.values.get("slot").localFields.get("field")==old,"entry isolation");
        check(left.values.get("other")==changed,"outer assignment retained");
        check(!left.values.containsKey("temporary")&&!left.locals.contains("temporary")&&!left.receivers.containsKey("temporary"),"local dies");
        check(!left.locals.contains("slot")&&"Box".equals(left.receivers.get("slot")),"outer field binding restored");
        check(left.referenceFacts.get("slot")==ReferenceValue.NON_NULL,"reference fact restored");
        check(new IntegralRange(3,3).equals(left.numbers.get("counter"))&&left.locals.contains("counter"),"scalar fact restored");
        check(left.completion==FlowCompletion.<DataOrigin>aborted(),"scope exit preserves abrupt completion");
        FlowPath<DataOrigin> invalid=entry.fork("INVALID");invalid.values.remove("slot");invalid.values.invalidate(Collections.singleton(outer.identity));frame.leave(invalid);
        check(!invalid.values.containsKey("slot")&&!invalid.values.containsKey("alias"),"scope exit cannot resurrect invalidated allocation");
    }
    private static void patterns()throws Exception{
        ClassTree c=(ClassTree)ParserAdapter.parse("class T{void f(Object o){if(!(o instanceof String p))return;{String x=p;}}}").getTypeDecls().get(0);
        MethodTree m=(MethodTree)c.getMembers().get(0);MethodControlPlan control=new MethodShape(m).control;
        List<StatementTree> body=m.getBody().getStatements();MethodControlPlan.ScopePlan plan=control.scopePlan(body);
        TypePatternTree[] pattern={null};new TreeScanner<Void,Void>(){@Override public Void scan(Tree n,Void v){if(n instanceof TypePatternTree)pattern[0]=(TypePatternTree)n;return super.scan(n,v);}}.scan(m.getBody(),null);
        check(pattern[0]!=null&&plan.patterns.contains("p"),"pattern declaration collected in method plan");
        check(plan==control.scopePlan(new ArrayList<>(body)),"scope and graph cached as one plan");
        check(control.sequence(body)==plan.graph,"execution consumes same compiled graph");
        BlockTree nested=(BlockTree)body.get(1);MethodControlPlan.ScopePlan nestedPlan=control.scopePlan(nested.getStatements());
        check(nestedPlan.declarations.equals(Collections.singleton("x")),"direct declaration lifetime");
        FlowPath<DataOrigin> outer=OriginValueAdapter.path(Collections.singletonMap("p",scalar("field")),Collections.singletonMap("p","String"),"");
        DataOrigin original=outer.values.get("p");FlowPath.ScopeFrame<DataOrigin> frame=new FlowPath.ScopeFrame<>(outer,plan.declarations,plan.patterns);
        FlowPath<DataOrigin> branch=outer.fork("TRUE");branch.patternBindings.put("p",pattern[0]);branch.locals.add("p");branch.values.put("p",scalar("pattern"));
        branch.referenceFacts.put("p",ReferenceValue.STRING);frame.leave(branch);
        check(branch.values.get("p")==original&&!branch.patternBindings.containsKey("p")&&!branch.locals.contains("p"),"new pattern binding cannot escape region");
        check(!branch.referenceFacts.containsKey("p"),"pattern reference fact restored");
        FlowPath<DataOrigin> prior=outer.fork("PRIOR");prior.patternBindings.put("p",pattern[0]);prior.locals.add("p");
        FlowPath.ScopeFrame<DataOrigin> nestedFrame=new FlowPath.ScopeFrame<>(prior,nestedPlan.declarations,nestedPlan.patterns);
        DataOrigin assignment=scalar("outer assignment");prior.values.put("p",assignment);nestedFrame.leave(prior);
        check(prior.values.get("p")==assignment&&prior.patternBindings.get("p")==pattern[0],"outer pattern assignment retained");
    }
    private static void unsupported(){
        ControlFlowExecutor<Integer,Integer> executor=new ControlFlowExecutor<>();
        ControlFlowExecutor.Plan<Integer> plan=new ControlFlowExecutor.Plan<>(Arrays.asList(1,2),op->op==1?ControlFlowExecutor.Edges.structured(ControlFlowExecutor.Kind.TRY):ControlFlowExecutor.Edges.transfer());
        int[] leaf={0},unresolved={0};
        List<Integer> result=executor.executeGraph(plan,Collections.singletonList(0),p->p<0,p->true,new ControlFlowExecutor.GraphTransfer<Integer,Integer>(){
            public void prepare(Integer op,Integer path){}
            public List<Integer> apply(Integer op,Integer path){leaf[0]++;return Collections.singletonList(path+op);}
            public List<ControlFlowExecutor.Choice<Integer>> choose(Integer op,Integer path){throw new AssertionError();}
            public List<Integer> scope(ControlFlowExecutor.Region<Integer> region,Integer path){throw new AssertionError();}
            public void finishBranch(Integer op,Integer input,List<Integer> exits){}
            public List<Integer> structured(ControlFlowExecutor.Kind kind,Integer op,Integer path){return null;}
            public List<Integer> unsupported(Integer op,Integer path){unresolved[0]++;return Collections.singletonList(-1);}
        });
        check(result.equals(Collections.singletonList(-1))&&leaf[0]==0&&unresolved[0]==1,"unresolved region cannot fall back to leaf or successor");
    }
    private static void statementPlans()throws Exception{
        ClassTree c=(ClassTree)ParserAdapter.parse("class T{Object field; String f(boolean flag){String x=null;x=\"v\";this.field=x;x.trim();int n=0;n++;outer:while(flag){break outer;}if(flag)return x;return switch(n){default->{yield x;}};}void g(){throw new IllegalStateException();}void h(){synchronized(this){}}}").getTypeDecls().get(0);
        MethodTree m=(MethodTree)c.getMembers().get(1);MethodControlPlan control=new MethodShape(m).control;
        List<StatementTree> body=m.getBody().getStatements();
        check(control.leaf(body.get(0)).kind==StatementFlow.Kind.DECLARE,"compiled declaration");
        check(control.leaf(body.get(0))==control.leaf(body.get(0)),"leaf operation reuses identity plan");
        check(control.leaf(body.get(1)).kind==StatementFlow.Kind.ASSIGN&&!control.leaf(body.get(1)).heapWrite(),"local assignment");
        StatementFlow.Plan write=control.leaf(body.get(2));
        check(write.kind==StatementFlow.Kind.HEAP_ASSIGN&&write.heapWrite()&&write.assignmentTarget instanceof MemberSelectTree,"heap assignment");
        check(write.value instanceof AssignmentTree,"assignment operand bound at compile time");
        check(control.leaf(body.get(3)).kind==StatementFlow.Kind.INVOKE,"invocation operation");
        check(control.leaf(body.get(5)).kind==StatementFlow.Kind.SCALAR_UPDATE,"scalar update operation");
        LabeledStatementTree label=(LabeledStatementTree)body.get(6);WhileLoopTree loop=(WhileLoopTree)label.getStatement();
        StatementTree jump=((BlockTree)loop.getStatement()).getStatements().get(0);
        StatementFlow.Plan jumpPlan=control.leaf(jump);
        check(jumpPlan.kind==StatementFlow.Kind.BREAK&&jumpPlan.jumpTarget==label,"compiled jump target identity");
        ReturnTree conditionalReturn=(ReturnTree)((IfTree)body.get(7)).getThenStatement();
        check(control.leaf(conditionalReturn).kind==StatementFlow.Kind.RETURN,"return operation");
        ReturnTree returnSwitch=(ReturnTree)body.get(8);SwitchExpressionTree sw=(SwitchExpressionTree)returnSwitch.getExpression();
        StatementTree yield=((BlockTree)sw.getCases().get(0).getBody()).getStatements().get(0);
        check(control.leaf(yield).kind==StatementFlow.Kind.YIELD&&control.leaf(yield).value instanceof IdentifierTree,"yield operation");
        MethodTree g=(MethodTree)c.getMembers().get(2);StatementTree thrown=g.getBody().getStatements().get(0);
        check(new MethodShape(g).control.leaf(thrown).kind==StatementFlow.Kind.THROW,"throw operation");
        MethodTree h=(MethodTree)c.getMembers().get(3);
        check(new MethodShape(h).control.leaf(h.getBody().getStatements().get(0)).kind==StatementFlow.Kind.UNSUPPORTED,"unsupported operation explicitly typed");
    }
    public static void main(String[] args)throws Exception{scopes();patterns();unsupported();statementPlans();System.out.println("Common flow path checks: "+checks+" passed");}
}
