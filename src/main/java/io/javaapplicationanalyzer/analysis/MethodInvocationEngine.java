package io.javaapplicationanalyzer.analysis;

import io.javaapplicationanalyzer.analysis.syntax.Syntax.*;
import io.javaapplicationanalyzer.analysis.MethodExecutionEngine.Evidence;
import java.util.*;

/** 공통 메서드 호출 실행 계약. 호출 수명, 상태 초기화, 예산, 캐시,
 * 종료 효과 및 분석 완료 증명을 한 경로에서 관리한다. */
final class MethodInvocationEngine {
    private MethodInvocationEngine() {}
    interface Domain<V> {
        Map<String,String> declaredTypes();
        String receiverType();
        default Map<String,String> typeBindings(){return Collections.emptyMap();}
        default Map<String,String> receiverFields(){return Collections.emptyMap();}
        default boolean closedStaticInitialization(){return false;}
        default boolean tracksDomainEffects(){return false;}
        default void exited(FlowPath<V> path){}
        MethodExecutionEngine<V> engine();
        void limit();
        void cycle();
        void observe(Evidence evidence);
        void unavailable(Evidence reason);
        void returned(FlowPath<V> path);
        void reused(boolean writes);
        void differingReturns();
        Collection<V> children(V value);
    }
    static <V> CallEffects.Outcome<V> execute(MethodTree method,String key,MethodShape plan,Map<String,V> supplied,
            CallInputFacts inputs,ExecutionContext<V> state,int depth,boolean summarize,int maxDepth,int maxPaths,
            FlowPath.ValueDomain<V> values,Domain<V> domain){
        if(state.limited||depth>maxDepth||state.steps>=maxPaths){
            domain.limit();if(method.getBody()!=null)domain.unavailable(Evidence.LIMIT);return CallEffects.Outcome.unknown();
        }
        if(method.getBody()==null)return CallEffects.Outcome.unknown();
        ExecutionContext<V>.Frame frame=state.enter(callKey(key,method,inputs));
        if(frame==null){domain.unavailable(Evidence.UNRESOLVED);state.markIncomplete();domain.cycle();return CallEffects.Outcome.unknown();}
        Evidence evidence=Evidence.UNRESOLVED;
        boolean visited=false;
        try {
            boolean closedInputs=plan.closedInputs&&domain.closedStaticInitialization();
            boolean requiresReturn=method.getReturnType()!=null&&!"void".equals(method.getReturnType().toString());
            boolean receiverBound=supplied.get("this")!=null;
            summarize=summarize&&(!plan.receiverRequired||receiverBound);
            CallEffects.Shape shape=summarize?plan.effect:CallEffects.Shape.UNKNOWN;
            if(summarize&&receiverBound&&shape==CallEffects.Shape.UNKNOWN){
                shape=plan.effect(method,domain.receiverFields());
            }
            if(summarize&&shape==CallEffects.Shape.UNKNOWN&&domain.tracksDomainEffects())shape=CallEffects.Shape.TRACKED_WRITE;
            state.trackEffects=shape==CallEffects.Shape.TRACKED_WRITE;
            long previousUnresolved=state.unresolvedEffects;
            int startSteps=state.steps;
            long beforeIncomplete=state.incompleteEpoch;
            IdentityHeap<V>.Roots entry=summarize?values.heap().roots(supplied):null;
            // 재사용 가능한 요약은 경로별 부가 진단·할당·호출이 없는 실행 결과다. 조건 표시 문구는 키에서 제외한다.
            ExactCallCache.Key<V> cacheKey=summarize&&depth>0&&supplied instanceof IdentityHeap.Roots&&plan.replayable&&!domain.tracksDomainEffects()&&domain.typeBindings().isEmpty()&&(frame.previousPath==null||frame.previousPath.domainEffect==null&&frame.previousPath.assertionModes.isEmpty()&&!frame.previousPath.uncertainReachability)
                    ?new ExactCallCache.Key<>(method,state.conditionTarget,entry.versionStamp(),depth,supplied,inputs,state.active):null;
            if(cacheKey!=null){
                ExactCallCache.Summary<V,CallEffects.Mutation<V>> cached=state.callCache.get(cacheKey);
                if(cached!=null&&cached.steps<=maxPaths-state.steps){
                    state.steps+=cached.steps;evidence=Evidence.BOUNDED;visited=true;domain.reused(!cached.effects.isEmpty());
                    if(closedInputs&&(!requiresReturn||cached.result!=null||!ValueFacts.UNKNOWN.equals(cached.returnFacts)))evidence=Evidence.PROVEN;
                    return new CallEffects.Outcome<>(cached.result,new CallEffects.Summary<>(true,cached.booleanResult,cached.effects,null,cached.returnFacts));
                }
            }
            FlowPath<V> initial=new FlowPath<>(values,supplied,domain.declaredTypes(),frame.previousCondition);
            initial.initializeFrame(method,plan,domain.typeBindings(),inputs,receiverBound?domain.receiverType():null,frame.previousPath);
            state.execution=domain.engine();
            visited=true;
            List<FlowPath<V>> paths=state.execution.run(method.getBody().getStatements(),Collections.singletonList(initial),0);
            MethodExecutionEngine.ExitEvidence exits=MethodExecutionEngine.exits(paths,requiresReturn);
            if(!exits.pathsComplete)state.markIncomplete();
            for(FlowPath<V> path:paths)if(path.feasible()){
                domain.exited(path);
                if(path.returned())domain.returned(path);
            }
            boolean incomplete=state.limited||state.flowIncomplete||state.unresolvedEffects!=previousUnresolved;
            if(state.limited){evidence=Evidence.LIMIT;return CallEffects.Outcome.unknown();}
            CallEffects.Outcome<V> outcome=values.effects().summarize(paths,method.getParameters(),inputs,shape,incomplete,entry);
            CallEffects.Summary<V> effects=outcome.effects;
            V agreed=outcome.result;
            if(outcome.alternatives.isEmpty()&&agreed==null&&paths.size()>1&&paths.stream().anyMatch(path->path.completion.value!=null))domain.differingReturns();
            evidence=exits.evidence(incomplete,false);
            if(cacheKey!=null&&evidence==Evidence.BOUNDED&&effects.complete&&effects.domainEffect==null&&effects.transfer.isEmpty()&&effects.exception==null
                    &&effects.returnFacts.exception==null&&effects.assertionModes.isEmpty()&&beforeIncomplete==state.incompleteEpoch
                    &&cacheable(supplied.values(),agreed,effects.mutations,domain)){
                state.callCache.save(cacheKey,new ExactCallCache.Summary<>(agreed,effects.booleanResult,state.steps-startSteps,effects.mutations,effects.returnFacts));
            }
            if(evidence==Evidence.BOUNDED&&closedInputs&&effects.complete&&effects.exception==null
                    &&(!requiresReturn||agreed!=null||!ValueFacts.UNKNOWN.equals(effects.returnFacts)))evidence=Evidence.PROVEN;
            return outcome;
        } catch(java.util.concurrent.CancellationException cancelled){
            throw cancelled;
        } catch(MethodLexicalIndex.Limit limit){
            evidence=Evidence.LIMIT;
            throw limit;
        } catch(RuntimeException|StackOverflowError error){
            evidence=Evidence.ERROR;
            throw error;
        } finally {
            try{if(visited)domain.observe(evidence);else domain.unavailable(evidence);}
            finally{frame.close();}
        }
    }

    /** 값이 확정된 정수 인자가 바뀌는 재귀는 공통 호출 예산 안에서 실행한다. 같은 상태가 반복되면 순환으로 종료한다. */
    private static String callKey(String declaration,MethodTree method,CallInputFacts inputs){
        StringBuilder key=null;
        for(VariableTree parameter:method.getParameters()){
            IntegralRange range=inputs.numbers.get(parameter.getName());
            if(range==null||range.lower!=range.upper)continue;
            if(key==null)key=new StringBuilder(declaration).append('\n');
            key.append(parameter.getName()).append('=').append(range.lower).append(';');
        }
        return key==null?declaration:key.toString();
    }
    /** 새로운 객체를 캐시에서 재사용하면 할당 identity가 섞이므로 입력 그래프의 참조만 캐시한다. */
    private static <V> boolean cacheable(Collection<V> inputs,V result,List<CallEffects.Mutation<V>> mutations,Domain<V> domain){
        Set<V> required=Collections.newSetFromMap(new IdentityHashMap<V,Boolean>());
        if(result!=null)required.add(result);
        for(CallEffects.Mutation<V> write:mutations)if(write.value!=null)required.add(write.value);
        if(required.isEmpty())return true;
        // 결과와 쓰기별로 같은 입력 그래프를 다시 순회하지 않는다.
        Set<V> seen=Collections.newSetFromMap(new IdentityHashMap<V,Boolean>());
        Deque<V> pending=new ArrayDeque<>();
        for(V value:inputs)if(value!=null&&seen.add(value))pending.add(value);
        while(!pending.isEmpty()){
            if(Thread.currentThread().isInterrupted())throw new java.util.concurrent.CancellationException();
            V value=pending.removeFirst();
            if(required.remove(value)&&required.isEmpty())return true;
            if(seen.size()>4096)return false;
            for(V child:domain.children(value))if(child!=null&&seen.add(child)){
                if(seen.size()>4096)return false;
                pending.addLast(child);
            }
        }
        return false;
    }
}
