package io.javaapplicationanalyzer.analysis;

import io.javaapplicationanalyzer.analysis.syntax.ParserAdapter;
import io.javaapplicationanalyzer.analysis.syntax.Syntax.*;
import java.util.*;

/** Test the actual common loop scheduler without privacy or report state. */
public final class LoopRegionExecutorTest {
    private static int checks;
    private static void check(boolean value,String message){if(!value)throw new AssertionError(message);checks++;}
    private static final class Path {
        int value;FlowCompletion<Object> completion=FlowCompletion.normal();
        Path(int value){this.value=value;}
        Path copy(){Path p=new Path(value);p.completion=completion;return p;}
    }
    private static final class Domain implements ControlFlowExecutor.LoopTransfer<Path,Object>{
        final StatementTree loop,foreign;
        int heads,conditions,bodies,updates,limits,cycles;boolean repeat,unresolved,deny;
        int breakAt=-1,continueAt=-1,foreignAt=-1;
        Domain(StatementTree loop,StatementTree foreign){this.loop=loop;this.foreign=foreign;}
        public FlowCompletion<Object> completion(Path p){return p.completion;}
        public void completion(Path p,FlowCompletion<Object> c){p.completion=c;}
        public boolean feasible(Path p){return true;}
        public boolean allowHead(Path p){heads++;return !deny;}
        public void limit(Path p){limits++;p.completion=FlowCompletion.aborted();}
        public boolean equivalent(Path l,Path r){return l.value==r.value;}
        public Path snapshot(Path p){return p.copy();}
        public boolean unresolvedCycle(Path p){return unresolved;}
        public void cycle(Path p){cycles++;p.completion=FlowCompletion.aborted();}
        public Path first(Path p){return p.copy();}
        public Path exact(Path p,int i){check(p.value==i,"update must execute before next exact head");return p.copy();}
        public List<ControlFlowExecutor.Choice<Path>> choose(Path p){conditions++;return Collections.singletonList(new ControlFlowExecutor.Choice<>(p.copy(),repeat||p.value<3));}
        public boolean prepareBody(Path p){return true;}
        public List<Path> body(Path p){bodies++;if(p.value==breakAt)p.completion=FlowCompletion.jump(FlowCompletion.Kind.BREAK,loop);else if(p.value==continueAt)p.completion=FlowCompletion.jump(FlowCompletion.Kind.CONTINUE,loop);else if(p.value==foreignAt)p.completion=FlowCompletion.jump(FlowCompletion.Kind.BREAK,foreign);return Collections.singletonList(p);}
        public List<Path> update(Path p,boolean exact){updates++;if(!repeat)p.value++;return Collections.singletonList(p);}
    }
    public static void main(String[] args)throws Exception{
        CompilationUnitTree parsed=ParserAdapter.parse("class Test {void f(){while(true){} while(true){}}}");
        ClassTree cls=(ClassTree)parsed.getTypeDecls().get(0);MethodTree method=(MethodTree)cls.getMembers().get(0);
        StatementTree loop=method.getBody().getStatements().get(0),foreign=method.getBody().getStatements().get(1);
        ControlFlowExecutor<StatementTree,Path> engine=new ControlFlowExecutor<>();
        Domain exact=new Domain(loop,foreign);exact.continueAt=1;
        List<Path> out=engine.executeLoop(loop,new Path(0),false,3,4,exact);
        check(out.size()==1&&out.get(0).value==3&&!out.get(0).completion.terminal(),"exact normal exit");
        check(exact.bodies==3&&exact.updates==3&&exact.conditions==0,"continue reaches update exactly once");
        Domain breaking=new Domain(loop,foreign);breaking.breakAt=1;
        out=engine.executeLoop(loop,new Path(0),false,3,4,breaking);
        check(out.size()==1&&out.get(0).value==1&&!out.get(0).completion.terminal(),"break only its own region");
        check(breaking.bodies==2&&breaking.updates==1,"break bypasses update");
        Domain foreignBreak=new Domain(loop,foreign);foreignBreak.foreignAt=0;
        out=engine.executeLoop(loop,new Path(0),false,3,4,foreignBreak);
        check(out.get(0).completion.reaches(FlowCompletion.Kind.BREAK,foreign)&&foreignBreak.updates==0,"foreign break passes outward");
        Domain fixed=new Domain(loop,foreign);
        out=engine.executeLoop(loop,new Path(0),false,-1,4,fixed);
        check(out.size()==1&&out.get(0).value==3&&!out.get(0).completion.terminal(),"fixed point normal exit");
        check(fixed.conditions==4&&fixed.bodies==3&&fixed.updates==3,"one condition evaluation per head");
        Domain doFirst=new Domain(loop,foreign);
        out=engine.executeLoop(loop,new Path(0),true,-1,4,doFirst);
        check(out.size()==1&&out.get(0).value==3&&doFirst.bodies==3&&doFirst.updates==3&&doFirst.conditions==3,"do executes body before condition");
        Domain cycle=new Domain(loop,foreign);cycle.repeat=true;cycle.unresolved=true;
        out=engine.executeLoop(loop,new Path(0),false,-1,1,cycle);
        check(out.size()==1&&out.get(0).completion.kind==FlowCompletion.Kind.ABORTED,"unresolved cycle preserved");
        check(cycle.cycles==1&&cycle.limits==0&&cycle.conditions==1,"repeat recognized before full-state limit");
        Domain capacity=new Domain(loop,foreign);
        out=engine.executeLoop(loop,new Path(0),false,-1,1,capacity);
        check(out.size()==1&&out.get(0).completion.kind==FlowCompletion.Kind.ABORTED&&capacity.limits==1,"new head over capacity stops explicitly");
        Domain budget=new Domain(loop,foreign);budget.deny=true;
        out=engine.executeLoop(loop,new Path(0),false,2,4,budget);
        check(out.size()==1&&out.get(0).completion.kind==FlowCompletion.Kind.ABORTED&&budget.heads==1&&budget.bodies==0,"exact loop respects shared budget");
        System.out.println("Loop region scheduler checks: "+checks+" passed");
    }
}
