package io.javaapplicationanalyzer.analysis;

import java.util.*;

/** 원천 모델과 무관하게 자원 제어 순서와 예외 우선순위를 검증한다. */
public final class ResourceFlowTest {
    private static int checks;
    private static void check(boolean ok,String message){if(!ok)throw new AssertionError(message);checks++;}
    private static final class Path {
        final List<String> events;
        FlowCompletion<String> completion=FlowCompletion.normal();
        Path(){events=new ArrayList<>();}
        Path(Path source){events=new ArrayList<>(source.events);completion=source.completion;}
    }
    private static final ResourceFlow.Transfer<String,Path,String> TRANSFER=new ResourceFlow.Transfer<String,Path,String>(){
        public FlowCompletion<String> completion(Path p){return p.completion;}
        public void completion(Path p,FlowCompletion<String> value){p.completion=value;}
        public List<ResourceFlow.Acquisition<Path,String>> acquire(String site,Path p){
            p.events.add("acquire:"+site);
            if(site.equals("fail")){p.completion=FlowCompletion.thrown(Collections.singleton("init"));return Collections.singletonList(new ResourceFlow.Acquisition<>(p,null));}
            if(site.equals("split")){
                Path branch=new Path(p);
                return Arrays.asList(new ResourceFlow.Acquisition<>(p,packet("left")),new ResourceFlow.Acquisition<>(branch,packet("right")));
            }
            return Collections.singletonList(new ResourceFlow.Acquisition<>(p,site.equals("null")?new EvaluatedValue<>(null,new ValueFacts(false,null,ReferenceValue.NULL,null)):packet(site)));
        }
        public List<Path> close(EvaluatedValue<String> resource,Path p){
            p.events.add("close:"+resource.origin);
            if(resource.origin.startsWith("throw"))p.completion=FlowCompletion.thrownPacket(ExceptionOutcome.fresh(Collections.singleton(resource.origin)));
            else if(resource.origin.equals("unknown"))p.completion=FlowCompletion.aborted();
            return Collections.singletonList(p);
        }
        public void leaveResources(Path p){p.events.add("leave");}
    };
    private static EvaluatedValue<String> packet(String v){return new EvaluatedValue<>(v,new ValueFacts(false,null,ReferenceValue.NON_NULL,null));}
    private static List<Path> run(List<String> sites,FlowCompletion<String> body){return ResourceFlow.execute(sites,new Path(),p->{p.events.add("body");p.completion=body;return Collections.singletonList(p);},TRANSFER);}
    private static Path only(List<Path> paths){check(paths.size()==1,"single exit");return paths.get(0);}
    private static void events(Path p,String... expected){check(p.events.equals(Arrays.asList(expected)),"events: "+p.events);}
    public static void main(String[] args){
        Path normal=only(run(Arrays.asList("a","null","b"),FlowCompletion.normal()));
        events(normal,"acquire:a","acquire:null","acquire:b","body","close:b","close:a","leave");
        check(normal.completion.kind==FlowCompletion.Kind.NORMAL,"normal exit");
        Path init=only(run(Arrays.asList("throwA","fail","later"),FlowCompletion.normal()));
        events(init,"acquire:throwA","acquire:fail","close:throwA","leave");
        check(init.completion.exceptionLineage.equals(Collections.singleton("init")),"initializer exception remains primary");
        Path reverse=only(run(Arrays.asList("throwA","throwB"),FlowCompletion.normal()));
        events(reverse,"acquire:throwA","acquire:throwB","body","close:throwB","close:throwA","leave");
        check(reverse.completion.exceptionLineage.equals(Collections.singleton("throwB")),"first reverse close failure remains primary");
        FlowCompletion<String> primary=FlowCompletion.thrownPacket(ExceptionOutcome.fresh(Collections.singleton("body")));
        Path thrown=only(run(Arrays.asList("throwA","b"),primary));
        check(thrown.completion.exception.identity==primary.exception.identity&&thrown.completion.exceptionLineage.equals(primary.exceptionLineage),"body exception identity and type preserved");
        check(thrown.completion.exception.secondaryComplete&&thrown.completion.exception.secondary.size()==1
                &&thrown.completion.exception.secondary.get(0).lineage.equals(Collections.singleton("throwA")),"close failure is suppressed on the primary exception");
        Path unresolved=only(run(Arrays.asList("a","unknown"),primary));
        check(unresolved.completion.kind==FlowCompletion.Kind.ABORTED,"unresolved close never certifies normal/throw");
        events(unresolved,"acquire:a","acquire:unknown","body","close:unknown","leave");
        List<Path> split=run(Arrays.asList("a","split","b"),FlowCompletion.normal());
        check(split.size()==2,"resource acquisition branches retained");
        events(split.get(0),"acquire:a","acquire:split","acquire:b","body","close:b","close:left","close:a","leave");
        events(split.get(1),"acquire:a","acquire:split","acquire:b","body","close:b","close:right","close:a","leave");
        System.out.println("Common resource flow checks: "+checks+" passed");
    }
}
