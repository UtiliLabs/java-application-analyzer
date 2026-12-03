package io.javaapplicationanalyzer.analysis;

import io.javaapplicationanalyzer.analysis.syntax.ParserAdapter;
import io.javaapplicationanalyzer.analysis.syntax.Syntax.*;
import java.util.*;

/** The common executor owns statement switch routing, independently of origins. */
public final class SwitchRegionExecutorTest {
    private static int checks;
    private static void check(boolean value,String message){if(!value)throw new AssertionError(message);checks++;}
    private static final class Path {
        int executed; FlowCompletion<Object> completion=FlowCompletion.normal();
    }
    private static final class Domain implements ControlFlowExecutor.SwitchTransfer<StatementTree,Path,Object>{
        final StatementTree target,foreign; int scopes,leaves; boolean breakHere,breakOutside;
        Domain(StatementTree target,StatementTree foreign){this.target=target;this.foreign=foreign;}
        public FlowCompletion<Object> completion(Path p){return p.completion;}
        public void completion(Path p,FlowCompletion<Object> c){p.completion=c;}
        public List<Path> scope(ControlFlowExecutor.Region<StatementTree> body,Path p){
            scopes++;p.executed+=body.statements.size();
            if(breakHere)p.completion=FlowCompletion.jump(FlowCompletion.Kind.BREAK,target);
            if(breakOutside)p.completion=FlowCompletion.jump(FlowCompletion.Kind.BREAK,foreign);
            return Collections.singletonList(p);
        }
        public void leave(Path input,Path exit){leaves++;}
    }
    public static void main(String[] args)throws Exception{
        CompilationUnitTree parsed=ParserAdapter.parse("class T {void f(int n){switch(n){case 1:n++; case 2:n--;break; default:n=3;} switch(n){case 1 -> {n++;} default -> n--; } switch(n){case 1:int x=1; default:n=3;} }}");
        MethodTree method=(MethodTree)((ClassTree)parsed.getTypeDecls().get(0)).getMembers().get(0);
        List<? extends StatementTree> statements=method.getBody().getStatements();
        SwitchTree colon=(SwitchTree)statements.get(0),rule=(SwitchTree)statements.get(1),unsupported=(SwitchTree)statements.get(2);
        MethodControlPlan plan=new MethodControlPlan();for(StatementTree s:statements){boolean entered=plan.enter(s);plan.exit(s,entered);}
        ControlFlowExecutor.SwitchRegion<StatementTree> r=plan.switchRegion(colon);
        check(r!=null&&!r.rules,"colon structure");check(r.entry(0).statements.size()==3,"fall-through to abrupt group");
        check(r.entry(1).statements.size()==2,"second label entry");check(r.entry(2).statements.size()==1,"default entry");
        ControlFlowExecutor.SwitchRegion<StatementTree> arrow=plan.switchRegion(rule);
        check(arrow!=null&&arrow.rules,"rule structure");check(arrow.entry(0).statements.size()==1&&arrow.entry(1).statements.size()==1,"rules do not fall through");
        check(plan.switchRegion(unsupported)==null,"unproved cross-label initialization rejected before effects");
        ControlFlowExecutor<StatementTree,Path> engine=new ControlFlowExecutor<>();Path p=new Path();Domain d=new Domain(colon,rule);d.breakHere=true;
        List<Path> out=engine.executeSwitch(colon,r,p,Collections.singletonList(new ControlFlowExecutor.CaseChoice<>(0,p)),d);
        check(out.size()==1&&p.executed==3&&!p.completion.terminal(),"own break consumed");check(d.scopes==1&&d.leaves==1,"scope entered and left once");
        p=new Path();d=new Domain(colon,rule);d.breakOutside=true;
        out=engine.executeSwitch(colon,r,p,Collections.singletonList(new ControlFlowExecutor.CaseChoice<>(1,p)),d);
        check(out.get(0).completion.reaches(FlowCompletion.Kind.BREAK,rule),"foreign break preserved");
        Path unmatched=new Path(),aborted=new Path();aborted.completion=FlowCompletion.aborted();d=new Domain(colon,rule);
        out=engine.executeSwitch(colon,r,unmatched,Arrays.asList(new ControlFlowExecutor.CaseChoice<>(-1,unmatched),new ControlFlowExecutor.CaseChoice<>(0,aborted)),d);
        check(out.size()==2&&out.get(0)==unmatched&&out.get(1)==aborted&&d.scopes==0&&d.leaves==0,"unmatched and abrupt paths do not run case body");
        check(engine.executeSwitch(colon,null,unmatched,Collections.emptyList(),d)==null,"unsupported region not executed");
        System.out.println("Switch region scheduler checks: "+checks+" passed");
    }
}
