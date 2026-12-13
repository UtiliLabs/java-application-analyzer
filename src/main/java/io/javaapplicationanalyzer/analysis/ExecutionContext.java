package io.javaapplicationanalyzer.analysis;

import io.javaapplicationanalyzer.analysis.syntax.Syntax.*;
import io.javaapplicationanalyzer.analysis.CallEffects.Mutation;
import java.util.*;

/** 진입점별 공유 실행 상태. 보고서·업무 원천 타입 없이 호출 스택,
 * 예산, 경로 바인딩 및 효과 추적의 수명을 관리한다. */
class ExecutionContext<V> {
    MethodExecutionEngine<V> execution;
    final ExactCallCache<V,Mutation<V>> callCache=new ExactCallCache<>(128);
    final ExpressionInvalidation.Plans invalidationPlans=new ExpressionInvalidation.Plans();
    final Set<String> active=new HashSet<>();
    final Map<ConditionalExpressionTree,ExpressionTree> selectedArguments=new IdentityHashMap<>();
    final Map<NewArrayTree,String> arrayTypes=new IdentityHashMap<>();
    final Map<NewClassTree,String> collectionTypes=new IdentityHashMap<>();
    int steps;
    long unresolvedEffects,incompleteEpoch;
    void markIncomplete(){pathsIncomplete=true;markUncertain();}
    /** 정상·예외 후속 상태를 모두 유지해도 호출 효과나 조건 상관관계는 미확정일 수 있다. */
    void markUncertain(){flowIncomplete=true;incompleteEpoch++;}
    boolean limited,flowIncomplete,pathsIncomplete,trackEffects;
    String condition="";
    Map<String,Boolean> booleans=Collections.emptyMap();
    BooleanPathDomain domain;
    FlowPath<V> currentPath;
    MethodInvocationTree conditionTarget;

    /** 호출자의 경로와 실행기를 어떤 정상/예외 종료에서도 복원한다. */
    final class Frame implements AutoCloseable {
        final String key,previousCondition=condition;
        final Map<String,Boolean> previousFlags=booleans;
        final BooleanPathDomain previousDomain=domain;
        final FlowPath<V> previousPath=currentPath;
        final boolean previousTracking=trackEffects,previousIncomplete=flowIncomplete;
        final MethodExecutionEngine<V> previousExecution=execution;
        private boolean closed;
        Frame(String key){this.key=key;flowIncomplete=false;}
        @Override public void close(){
            if(closed)throw new IllegalStateException("call frame already closed");
            closed=true;condition=previousCondition;booleans=previousFlags;domain=previousDomain;
            currentPath=previousPath;trackEffects=previousTracking;execution=previousExecution;flowIncomplete|=previousIncomplete;
            if(!active.remove(key))throw new IllegalStateException("missing active call");
        }
    }
    Frame enter(String key){return active.add(key)?new Frame(key):null;}
    void bind(FlowPath<V> path){
        condition=path.condition;booleans=path.booleans;domain=path.domain;currentPath=path;
        if(path.values.failed()){path.abort();onInvalidHeap();}
    }
    protected void onInvalidHeap(){}
    void unknownEffect(){unresolvedEffects++;if(trackEffects&&currentPath!=null)currentPath.effectsUnknown=true;}
    /** Generic unsupported-expression transfer. Heap alias invalidation is
     * delegated to the value domain; the execution state owns binding lifetimes. */
    void invalidateExpression(ExpressionTree expression,Map<String,V> values,
                              java.util.function.Predicate<V> immutable,
                              java.util.function.Predicate<V> allocation,
                              java.util.function.BiPredicate<V,V> related){
        unknownEffect();
        ExpressionInvalidation plan=invalidationPlans.get(expression);
        if(currentPath!=null){
            if(plan.clearsAll)currentPath.forgetAllBindingFacts();
            else currentPath.forgetAssignedFacts(plan.assigned);
        }
        if(plan.clearsAll||plan.unknownCall){
            List<V> mutable=new ArrayList<>();Set<String> removed=new HashSet<>();
            for(Map.Entry<String,V> entry:values.entrySet())if(entry.getValue()!=null&&!immutable.test(entry.getValue())){mutable.add(entry.getValue());if(plan.clearsAll||!retainsIdentity(values,entry.getValue()))removed.add(entry.getKey());}
            Set<String> before=new HashSet<>(values.keySet());
            for(String name:removed)values.remove(name);
            invalidateHeap(values,mutable);
            before.removeAll(values.keySet());
            if(currentPath!=null)for(String name:before)currentPath.runtimeTypes.remove(name);
            if(plan.clearsAll){values.clear();return;}
        }else{
            Set<V> escaped=Collections.newSetFromMap(new IdentityHashMap<V,Boolean>());
            for(Map.Entry<String,V> entry:values.entrySet())if(entry.getValue()!=null&&allocation.test(entry.getValue())&&plan.references.contains(entry.getKey()))escaped.add(entry.getValue());
            if(!escaped.isEmpty()){
                invalidateEscaped(values,escaped,immutable,related);
            }
        }
        for(String name:plan.assigned)values.remove(name);
    }
    /** 무확정 외부 효과의 별칭 제거는 공통 경로와 Heap에서 수행한다.
     * 호출은 지역 변수 자체를 대입할 수 없으므로 이미 증명된 스칼라 값과
     * 지역 참조의 null 여부는 변경하지 않는다. 객체 슬롯 근거만 폐기한다. */
    void invalidateEscaped(Map<String,V> values,Collection<V> escaped,
                           java.util.function.Predicate<V> immutable,
                           java.util.function.BiPredicate<V,V> related){
        Set<String> before=new HashSet<>(values.keySet());
        if(values instanceof IdentityHeap.Roots){
            invalidateHeap(values,escaped);
        }else{
            // Heap을 사용하지 않는 입력 맵에는 할당 그래프가 없으므로 도메인의 별칭 판단을 적용한다.
            values.entrySet().removeIf(entry->entry.getValue()!=null&&!immutable.test(entry.getValue())
                    &&escaped.stream().anyMatch(origin->related.test(origin,entry.getValue())));
        }
        before.removeAll(values.keySet());
        if(currentPath!=null)for(String name:before)currentPath.runtimeTypes.remove(name);
    }
    private boolean retainsIdentity(Map<String,V> values,V value){return values instanceof IdentityHeap.Roots&&((IdentityHeap<V>.Roots)values).retainsIdentity(value);}
    void invalidateHeap(Map<String,V> values,Collection<V> escaped){
        if(values instanceof IdentityHeap.Roots)((IdentityHeap<V>.Roots)values).havocValues(escaped);
    }
    void mutation(V object,String member,V value,ValueFacts facts){
        if(!trackEffects||currentPath==null)return;
        if(currentPath.mutations.size()>=128){currentPath.effectsUnknown=true;return;}
        currentPath.mutations.add(new Mutation<>(object,member,value,facts));
    }
    /** Commit an evaluated slot packet to the active heap and record the same
     * mutation for caller effects. The product adapter never writes raw slots. */
    boolean writeSlot(Map<String,V> values,V object,String member,V value,ValueFacts facts){
        if(!(values instanceof IdentityHeap.Roots)){unknownEffect();return false;}
        IdentityHeap<V>.Roots roots=(IdentityHeap<V>.Roots)values;
        if(!roots.writeValue(object,member,value,facts,write->mutation(roots.descriptor(write.id),write.slot,write.value,write.facts))){
            unknownEffect();return false;
        }
        return true;
    }
    /** Resolve a captured allocation against the current version, even when
     * the caller has no named root for it. Never reuse an invalidated view. */
    V currentAllocation(Map<String,V> values,V object){
        if(!(values instanceof IdentityHeap.Roots)){unknownEffect();return null;}
        return ((IdentityHeap<V>.Roots)values).currentAllocation(object);
    }
    /** 완결된 호출 요약만 원자적으로 게시하며, 쓰기 근거는 공통 실행 상태에 기록한다. */
    boolean publish(CallEffects<V> effects,Map<String,V> values,CallEffects.Summary<V> summary){
        if(!summary.complete||!CallEffects.compatibleModes(currentPath,summary))return false;
        if(summary.mutations.isEmpty()&&summary.transfer.isEmpty()){
            publishPathEffects(summary);
            return true;
        }
        if(!(values instanceof IdentityHeap.Roots))return false;
        IdentityHeap<V>.Roots roots=(IdentityHeap<V>.Roots)values;
        if(!effects.apply(summary,roots))return false;
        publishPathEffects(summary);
        for(Mutation<V> write:summary.mutations)mutation(write.object,write.member,write.value,write.facts);
        return true;
    }
    private void publishPathEffects(CallEffects.Summary<V> summary){
        if(currentPath==null)return;
        currentPath.assertionModes.putAll(summary.assertionModes);
        if(summary.domainEffect!=null)currentPath.domainEffect=summary.domainEffect;
    }
    /** 단일 종료 요약의 Heap, 조건 결과, 예외 및 반환 패킷을 같은 호출 경계에서 적용한다. */
    EvaluatedValue<V> publishInvocation(CallEffects<V> effects,MethodInvocationTree site,Map<String,V> values,
                                        CallEffects.Outcome<V> outcome,String conditionType){
        boolean applied=publish(effects,values,outcome.effects);
        if(applied)confirmCall(site,conditionType,outcome.effects.booleanResult);
        if(!applied)return null;
        if(propagateException(outcome.effects))return EvaluatedValue.unknown();
        return new EvaluatedValue<>(currentReturn(values,outcome.result),outcome.effects.returnFacts);
    }
    enum CallScope { EXACT, CORRELATED, UNCORRELATED }
    enum CallIssue { ALTERNATIVE_VALUE, UNRESUMED_ALTERNATIVES, MERGED_VALUE, MERGED_EFFECT }
    interface CallExitTransfer<V> {
        boolean resume(List<CallEffects.Outcome<V>> alternatives,String conditionType,boolean uncorrelated);
        void diagnostic(CallIssue issue);
    }
    /** 단일 및 다중 종료의 게시 순서와 완료 기준을 값 모델과 독립적으로 적용한다. */
    EvaluatedValue<V> completeInvocation(CallEffects<V> effects,MethodInvocationTree site,Map<String,V> values,
            CallEffects.Outcome<V> outcome,List<CallEffects.Outcome<V>> alternatives,String returnType,
            CallScope scope,boolean conditionReceiver,CallExitTransfer<V> transfer){
        boolean dynamic=scope!=CallScope.EXACT;
        String conditionType=conditionTarget==site&&conditionReceiver&&"boolean".equals(ScalarConversion.numericPrimitive(returnType))?returnType:null;
        boolean expectsValue=!"void".equals(returnType);
        if(transfer.resume(alternatives,conditionType,scope==CallScope.UNCORRELATED)){
            if(expectsValue&&alternatives.stream().anyMatch(exit->missingReturn(exit.effects,exit.result)))
                incompleteCall(transfer,CallIssue.ALTERNATIVE_VALUE);
            return EvaluatedValue.unknown();
        }
        if(!dynamic&&!alternatives.isEmpty())incompleteCall(transfer,CallIssue.UNRESUMED_ALTERNATIVES);
        EvaluatedValue<V> result=publishInvocation(effects,site,values,outcome,conditionType);
        if(dynamic){
            if(result==null)incompleteCall(transfer,CallIssue.MERGED_EFFECT);
            else if(expectsValue&&outcome.effects.exception==null&&!SlotExecution.known(result))
                incompleteCall(transfer,CallIssue.MERGED_VALUE);
        }
        return result;
    }
    private boolean missingReturn(CallEffects.Summary<V> summary,V value){
        return summary.exception==null&&value==null&&ValueFacts.UNKNOWN.equals(summary.returnFacts);
    }
    private void incompleteCall(CallExitTransfer<V> transfer,CallIssue issue){
        markIncomplete();
        transfer.diagnostic(issue);
    }
    /** 호출자가 사용할 수 있는 최신 Heap 버전에서 반환 별칭의 원천을 읽는다. */
    private V currentReturn(Map<String,V> values,V result){
        if(result==null||!(values instanceof IdentityHeap.Roots))return result;
        return ((IdentityHeap<V>.Roots)values).current(result);
    }
    /** 공통 호출 스케줄러의 결과: 미처리/중단/재개를 구분한다. */
    static final class Continuation<V> {
        final boolean handled;
        final List<ExpressionFlow.BranchValue<FlowPath<V>,V>> exits;
        Continuation(boolean handled,List<ExpressionFlow.BranchValue<FlowPath<V>,V>> exits){this.handled=handled;this.exits=exits;}
    }
    Continuation<V> continueCall(CallEffects<V> effects,MethodInvocationTree site,List<CallEffects.Outcome<V>> alternatives,
                                 String conditionType,int maxSteps,String label,Runnable onLimit,int directFormals,List<ArgumentBinding> bindings){
        Continuation<V> continuation=continueExits(effects,alternatives,maxSteps,label,onLimit,site.getArguments(),directFormals,bindings);
        if(conditionType!=null)for(ExpressionFlow.BranchValue<FlowPath<V>,V> branch:continuation.exits){
            branch.path.evaluatedConditionCall=site;
            branch.path.evaluatedConditionType=conditionType;
            branch.path.evaluatedConditionValue=branch.facts.flag;
        }
        return continuation;
    }
    private Continuation<V> continueExits(CallEffects<V> effects,List<CallEffects.Outcome<V>> alternatives,
                                         int maxSteps,String label,Runnable onLimit,List<? extends ExpressionTree> arguments,
                                         int directFormals,List<ArgumentBinding> bindings){
        if(alternatives.isEmpty()||currentPath==null)return new Continuation<>(false,Collections.emptyList());
        if(alternatives.size()>maxSteps-steps){onLimit.run();currentPath.abort();return new Continuation<>(true,Collections.emptyList());}
        List<ExpressionFlow.BranchValue<FlowPath<V>,V>> exits=effects.continueExits(currentPath,alternatives,trackEffects,label,arguments,directFormals,bindings);
        if(exits.isEmpty())return new Continuation<>(false,Collections.emptyList());
        steps+=exits.size();
        return new Continuation<>(true,exits);
    }
    /** 컴파일러가 추가한 인자 없는 close 호출에도 일반 호출의 효과와 경로 예산을 적용한다. */
    List<FlowPath<V>> resumeResourceClose(CallEffects<V> effects,CallEffects.Outcome<V> outcome,int maxSteps,String label,Runnable onLimit){
        Continuation<V> alternatives=continueExits(effects,outcome.alternatives,maxSteps,label,onLimit,
                Collections.emptyList(),0,Collections.emptyList());
        if(alternatives.handled){
            if(alternatives.exits.isEmpty())return Collections.singletonList(currentPath);
            List<FlowPath<V>> paths=new ArrayList<>(alternatives.exits.size());
            for(ExpressionFlow.BranchValue<FlowPath<V>,V> branch:alternatives.exits)paths.add(branch.path);
            return paths;
        }
        if(!publish(effects,currentPath.values,outcome.effects))return null;
        propagateException(outcome.effects);
        return Collections.singletonList(currentPath);
    }
    /** 이미 실행한 피연산자의 효과를 공유하고 정상/예외 후속 상태를 격리한다.
     * 분기 조건의 상관관계가 증명되지 않은 경우 완료 증거로 사용하지 않는다. */
    List<ExpressionFlow.BranchValue<FlowPath<V>,V>> continueImplicitFault(EvaluatedValue<V> normal,Set<Object> lineage,int maxSteps,String label,Runnable onLimit){
        return continueImplicitFault(normal,lineage,maxSteps,label,onLimit,null);
    }
    /** A direct, unchanged binding permits an exact null/non-null partition.
     * Never project a receiver snapshot after side-effecting arguments. */
    List<ExpressionFlow.BranchValue<FlowPath<V>,V>> continueImplicitFault(EvaluatedValue<V> normal,Set<Object> lineage,int maxSteps,String label,Runnable onLimit,ExpressionTree nullOperand){
        return continueConstrainedFault(normal,lineage,maxSteps,label,onLimit,FaultConstraint.reference(nullOperand));
    }
    List<ExpressionFlow.BranchValue<FlowPath<V>,V>> continueConstrainedFault(EvaluatedValue<V> normal,Set<Object> lineage,int maxSteps,String label,Runnable onLimit,FaultConstraint constraint){
        if(currentPath==null)return null;
        FaultConstraint.Partition<V> partition=constraint==null?null:constraint.split(currentPath,label);
        if(partition==null){
            FlowPath<V> success=currentPath.fork(label+" NORMAL"),failure=currentPath.fork(label+" THROW");
            success.guardUnproven=true;failure.guardUnproven=true;markUncertain();
            partition=new FaultConstraint.Partition<>(Collections.singletonList(success),Collections.singletonList(failure));
        }
        int count=(int)(partition.normal.stream().filter(FlowPath::feasible).count()+partition.failed.stream().filter(FlowPath::feasible).count());
        if(count==0){currentPath.abort();markIncomplete();return Collections.emptyList();}
        if(count>maxSteps-steps){onLimit.run();currentPath.abort();return Collections.emptyList();}
        List<ExpressionFlow.BranchValue<FlowPath<V>,V>> exits=new ArrayList<>(count);
        for(FlowPath<V> success:partition.normal)if(success.feasible())exits.add(new ExpressionFlow.BranchValue<>(success,normal.origin,normal.facts));
        for(FlowPath<V> failure:partition.failed){if(!failure.feasible())continue;failure.completion=FlowCompletion.thrown(lineage);exits.add(new ExpressionFlow.BranchValue<>(failure,null,ValueFacts.UNKNOWN));}
        steps+=count;return exits;
    }

    /** Unmodelled external execution is not an aborted Java instruction. Preserve
     * both successor kinds after invalidating the escaped mutable state. */
    List<ExpressionFlow.BranchValue<FlowPath<V>,V>> continueUnknownEffect(EvaluatedValue<V> normal,int maxSteps,String label,Runnable onLimit){
        markUncertain();
        unknownEffect();
        if(currentPath!=null)invalidateHeap(currentPath.values,Collections.emptyList());
        return continueConstrainedFault(normal,null,maxSteps,label,onLimit,null);
    }

    /** null 비교의 두 결과는 모두 정상 종료이며, 관측 슬롯만 경로별로 정제한다. */
    List<ExpressionFlow.BranchValue<FlowPath<V>,V>> compareNull(FaultConstraint reference,boolean equality,
            int maxSteps,String label,Runnable onLimit){
        FaultConstraint.Partition<V> partition=reference.splitReference(currentPath,label+" NON_NULL",label+" NULL");
        if(partition==null)return null;
        List<ExpressionFlow.BranchValue<FlowPath<V>,V>> exits=new ArrayList<>(2);
        for(FlowPath<V> path:partition.normal)
            if(path.feasible())exits.add(new ExpressionFlow.BranchValue<>(path,null,BooleanSemantics.result(!equality)));
        for(FlowPath<V> path:partition.failed)
            if(path.feasible())exits.add(new ExpressionFlow.BranchValue<>(path,null,BooleanSemantics.result(equality)));
        if(exits.size()>maxSteps-steps){
            onLimit.run();currentPath.abort();return Collections.emptyList();
        }
        steps+=exits.size();
        return exits;
    }

    /** Boolean 분기의 정상 값과 언박싱 예외를 같은 읽기에서 분리한다. */
    List<ExpressionFlow.ConditionPath<FlowPath<V>>> boxedCondition(FlowPath<V> input,BooleanSemantics.FlagRef flag,
                                                                       Set<Object> nullType,int maxSteps,String label,Runnable onLimit){
        ReferenceValue reference=input.referenceFacts.get(flag.name);
        ScalarConversion.Box box=input.boxes.get(flag.name);
        Boolean value=box==null?null:box.payload.flag;
        boolean mayThrow=!ReferenceValue.knownNullness(reference)&&box==null||reference==ReferenceValue.NULL;
        boolean mayContinue=reference!=ReferenceValue.NULL;
        int count=(mayThrow?1:0)+(mayContinue?(value==null?2:1):0);
        if(count-1>maxSteps-steps){
            onLimit.run();input.abort();return Collections.singletonList(new ExpressionFlow.ConditionPath<>(input,false));
        }
        steps+=count-1;
        List<ExpressionFlow.ConditionPath<FlowPath<V>>> paths=new ArrayList<>(count);
        if(mayContinue)for(boolean truth:new boolean[]{true,false}){
            boolean payload=truth^flag.inverted;
            if(value!=null&&value!=payload)continue;
            FlowPath<V> branch=input.fork(label+(truth?" TRUE":" FALSE"));
            PathValueSemantics.refineReference(branch,flag.name,false);
            branch.boxes.put(flag.name,new ScalarConversion.Box("java.lang.Boolean",BooleanSemantics.result(payload)));
            // 호출자에게 박싱된 payload 제약을 보낼 수 없는 경우 분기 요약은 보류한다.
            branch.guardUnproven|=value==null;
            paths.add(new ExpressionFlow.ConditionPath<>(branch,truth));
        }
        if(mayThrow){
            FlowPath<V> failure=input.fork(label+" UNBOX NULL");
            PathValueSemantics.refineReference(failure,flag.name,true);
            failure.completion=FlowCompletion.thrown(nullType);
            if(failure.feasible())paths.add(new ExpressionFlow.ConditionPath<>(failure,false));
        }
        return paths;
    }

    /** 검증된 직접 접근과 호출 요약이 같은 완료 관측을 사용한다. */
    void confirmCall(MethodInvocationTree call,String conditionType,Boolean result){
        if(currentPath==null)return;
        if(trackEffects)currentPath.verifiedCalls++;
        if(conditionType!=null){
            currentPath.evaluatedConditionCall=call;
            currentPath.evaluatedConditionType=conditionType;
            currentPath.evaluatedConditionValue=result;
        }
    }
    private boolean propagateException(CallEffects.Summary<V> effects){
        if(effects.exception==null||currentPath==null)return false;
        currentPath.completion=FlowCompletion.thrownPacket(effects.exception);return true;
    }
}
