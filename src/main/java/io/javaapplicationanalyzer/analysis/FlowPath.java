package io.javaapplicationanalyzer.analysis;

import io.javaapplicationanalyzer.analysis.syntax.Syntax.*;
import io.javaapplicationanalyzer.analysis.CallEffects.Mutation;
import java.util.*;

/** Common path domain: roots, reference/scalar facts, lexical lifetimes,
 * effects and completion. No framework or report dependency. */
final class FlowPath<V> {
    interface ValueDomain<V> {
        IdentityHeap<V> heap();
        CallEffects<V> effects();
        boolean equivalent(V left,V right);
        boolean allocation(V value);
    }
    final ValueDomain<V> valueDomain;
    // 불변 도메인 효과는 분기와 프레임 종료의 다른 상태와 함께 전달한다.
    Object domainEffect;
    final IdentityHeap<V>.Roots values; final Map<String,String> receivers; final Set<String> locals=new HashSet<>(); final String condition; final Map<String,Boolean> booleans=new HashMap<>();
    final Map<String,IntegralRange> numbers=new HashMap<>();
    final Map<String,Number> floating=new HashMap<>();
    final Map<String,ExceptionOutcome> exceptions=new HashMap<>();
    final Map<String,ScalarConversion.Box> boxes=new HashMap<>();
    final List<Mutation<V>> mutations=new ArrayList<>();boolean effectsUnknown;int verifiedCalls;
    final Map<String,TypePatternTree> patternBindings=new HashMap<>();
    final Map<String,ReferenceValue> referenceFacts=new HashMap<>();
    final Map<String,Object> runtimeTypes=new HashMap<>();
    // A revision changes on writes/rebindings, not refinements of facts.
    // Forked paths retain the exact evaluation-time revision token.
    private final Map<String,Object> bindingRevisions=new HashMap<>();
    Object bindingRevision(String name){return bindingRevisions.get(name);}
    void rebind(String name){bindingRevisions.put(name,new Object());}
    /** Unknown writes invalidate evaluation-time tokens as well as value facts.
     * A delayed fault constraint must not be applied to a subsequently assigned binding. */
    void forgetBindingFacts(String name){
        rebind(name);numbers.remove(name);referenceFacts.remove(name);booleans.remove(name);
        floating.remove(name);exceptions.remove(name);boxes.remove(name);runtimeTypes.remove(name);
    }
    void forgetAllBindingFacts(){
        Set<String> names=new HashSet<>(locals);names.addAll(bindingRevisions.keySet());names.addAll(receivers.keySet());
        for(String name:names)forgetBindingFacts(name);
        // Unknown assignments also invalidate the finite formula domain.
        domain=null;
    }
    void forgetAssignedFacts(Collection<String> names){
        for(String name:names){forgetBindingFacts(name);if(stableInputs.contains(name))domain=null;}
    }
    final Map<Object,Boolean> assertionModes=new IdentityHashMap<>();
    FlowCompletion<V> completion=FlowCompletion.normal();
    MethodInvocationTree evaluatedConditionCall;Boolean evaluatedConditionValue;String evaluatedConditionType;
    BooleanPathDomain domain;
    Set<String> stableInputs=Collections.emptySet();
    Map<String,String> typeBindings=Collections.emptyMap();
    boolean guardUnproven,uncertainReachability,impossible;
    boolean feasible(){return !impossible&&(domain==null||!domain.empty());}
    void restrict(String name,boolean truth){Boolean known=booleans.get(name);if(known!=null&&known!=truth){impossible=true;return;}if(domain!=null){domain=domain.restrict(name,truth);domain.commonInto(booleans);}booleans.put(name,truth);}
    boolean legacyDirect=true; int directStep;
    boolean terminal(){return completion.terminal();}
    boolean stopped(){return completion.kind==FlowCompletion.Kind.ABORTED;}
    boolean returned(){return completion.kind==FlowCompletion.Kind.RETURN;}
    boolean thrown(){return completion.kind==FlowCompletion.Kind.THROW;}
    void abort(){completion=FlowCompletion.aborted();}
    FlowPath(ValueDomain<V> valueDomain,Map<String,V> v,Map<String,String> r,String c){this.valueDomain=Objects.requireNonNull(valueDomain);values=valueDomain.heap().roots(v);receivers=new HashMap<>(r);condition=c;}
    FlowPath<V> fork(String suffix){return copy(condition.isEmpty()?suffix:condition+" / "+suffix);}
    private FlowPath<V> copy(String label){FlowPath<V> next=new FlowPath<>(valueDomain,values,receivers,label);next.booleans.putAll(booleans);next.numbers.putAll(numbers);next.floating.putAll(floating);next.exceptions.putAll(exceptions);next.boxes.putAll(boxes);next.domain=domain;next.domainEffect=domainEffect;next.stableInputs=stableInputs;next.typeBindings=typeBindings;next.guardUnproven=guardUnproven;next.uncertainReachability=uncertainReachability;next.impossible=impossible;next.locals.addAll(locals);next.patternBindings.putAll(patternBindings);next.referenceFacts.putAll(referenceFacts);next.runtimeTypes.putAll(runtimeTypes);next.bindingRevisions.putAll(bindingRevisions);next.assertionModes.putAll(assertionModes);next.mutations.addAll(mutations);next.effectsUnknown=effectsUnknown;next.verifiedCalls=verifiedCalls;next.legacyDirect=false;next.directStep=directStep;next.completion=completion;return next;}

    /** 평가를 마친 입력으로 메서드와 생성자의 지역 프레임을 동일하게 초기화한다. */
    void initializeFrame(MethodTree method,MethodShape plan,Map<String,String> bindings,CallInputFacts inputs,
                         String receiverType,FlowPath<V> caller){
        stableInputs=plan.stableInputs;
        typeBindings=bindings;
        if(caller!=null){
            assertionModes.putAll(caller.assertionModes);
            domainEffect=caller.domainEffect;
            uncertainReachability=caller.uncertainReachability;
        }
        inputs.seed(this,plan.stableFlags);
        for(VariableTree parameter:method.getParameters()){
            String name=parameter.getName();
            locals.add(name);
            IntegralRange domain=IntegralRange.bounds(receivers.get(name));
            if(domain!=null)numbers.putIfAbsent(name,domain);
        }
        if(receiverType!=null){
            locals.add("this");
            receivers.put("this",receiverType);
            referenceFacts.put("this",ReferenceValue.NON_NULL);
        }
    }

    /** 지역 변수에 저장된 값과 참조·스칼라 사실을 함께 읽는다. */
    EvaluatedValue<V> readBinding(String name){
        String type=receivers.get(name);
        ValueFacts facts=new ValueFacts(false,numbers.get(name),referenceFacts.get(name),booleans.get(name),
                floating.get(name),exceptions.get(name),boxes.get(name),RuntimeTypeRelations.primitive(type)?type:null);
        return new EvaluatedValue<>(values.get(name),facts);
    }
    
    /** 한 개의 가능 종료는 조건 표시가 추가되어도 분기 상관관계의 재현을 요구하지 않는다. */
    List<FlowPath<V>> resumeFrames(List<FlowPath<V>> exits){
        boolean unprojectedGuard=exits.stream().filter(FlowPath::feasible).limit(2).count()>1;
        List<FlowPath<V>> restored=new ArrayList<>(exits.size());
        for(FlowPath<V> exit:exits)restored.add(resumeFrame(exit,unprojectedGuard));
        return restored;
    }

    /** 호출자의 지역 바인딩과 실제 종료의 Heap·효과를 결합한다. */
    FlowPath<V> resumeFrame(FlowPath<V> exit,boolean unprojectedGuard){
        FlowPath<V> next=copy(exit.condition);next.values.adopt(exit.values);next.domainEffect=exit.domainEffect;
        next.assertionModes.putAll(exit.assertionModes);next.mutations.addAll(exit.mutations);next.effectsUnknown|=exit.effectsUnknown;
        next.verifiedCalls+=exit.verifiedCalls;next.guardUnproven|=exit.guardUnproven||unprojectedGuard;
        next.uncertainReachability|=exit.uncertainReachability;next.impossible|=exit.impossible;next.completion=exit.completion;
        if(next.values.failed())next.abort();return next;
    }

    static <V> boolean equivalent(FlowPath<V> a,FlowPath<V> b){
        if(a.uncertainReachability!=b.uncertainReachability||!Objects.equals(a.domainEffect,b.domainEffect))return false;
        if(a.valueDomain!=b.valueDomain||a.values.failed()!=b.values.failed()||a.completion.kind!=b.completion.kind||!a.stableInputs.equals(b.stableInputs)||!a.typeBindings.equals(b.typeBindings)||a.guardUnproven!=b.guardUnproven||a.impossible!=b.impossible||!a.receivers.equals(b.receivers)||!a.locals.equals(b.locals)||!a.booleans.equals(b.booleans)||!Objects.equals(a.domain,b.domain)||!a.numbers.equals(b.numbers)||!a.floating.equals(b.floating)||!a.exceptions.equals(b.exceptions)||!a.boxes.equals(b.boxes)||!a.referenceFacts.equals(b.referenceFacts)||!a.runtimeTypes.equals(b.runtimeTypes)||!a.assertionModes.equals(b.assertionModes)||!a.patternBindings.equals(b.patternBindings)||a.effectsUnknown!=b.effectsUnknown||a.mutations.size()!=b.mutations.size()||!a.values.keySet().equals(b.values.keySet()))return false;
        for(int i=0;i<a.mutations.size();i++)if(!a.valueDomain.effects().agrees(a.mutations.get(i),b.mutations.get(i)))return false;
        for(String key:a.values.keySet())if(!a.valueDomain.equivalent(a.values.get(key),b.values.get(key)))return false;return a.values.sameSlotFacts(b.values);
    }

    /** Capture only a lexical binding, not a second copy of the entire path.
     * Rebinding resolves identity against the EXIT heap, preserving alias writes. */
    static final class Binding<V> {
        private final boolean present,local;
        private final V value;
        private final String receiver;
        private final IntegralRange number;
        private final Number decimal;
        private final ExceptionOutcome exception;
        private final ScalarConversion.Box box;
        private final Boolean flag;
        private final TypePatternTree pattern;
        private final ReferenceValue reference;
        private final Object runtimeType,revision;
        Binding(FlowPath<V> path,String name){
            present=path.values.containsKey(name);value=path.values.get(name);
            local=path.locals.contains(name);receiver=path.receivers.get(name);
            number=path.numbers.get(name);decimal=path.floating.get(name);exception=path.exceptions.get(name);box=path.boxes.get(name);flag=path.booleans.get(name);pattern=path.patternBindings.get(name);
            reference=path.referenceFacts.get(name);runtimeType=path.runtimeTypes.get(name);revision=path.bindingRevision(name);
        }
        void restore(FlowPath<V> path,String name){
            path.values.remove(name);if(present)path.values.put(name,value);
            if(local)path.locals.add(name);else path.locals.remove(name);
            restoreMap(path.receivers,name,receiver);restoreMap(path.numbers,name,number);restoreMap(path.floating,name,decimal);restoreMap(path.exceptions,name,exception);restoreMap(path.boxes,name,box);restoreMap(path.booleans,name,flag);
            restoreMap(path.patternBindings,name,pattern);restoreMap(path.referenceFacts,name,reference);restoreMap(path.runtimeTypes,name,runtimeType);restoreMap(path.bindingRevisions,name,revision);
        }
        private static <V> void restoreMap(Map<String,V> map,String name,V value){
            if(value==null)map.remove(name);else map.put(name,value);
        }
    }
    Binding<V> binding(String name){return new Binding<>(this,name); }
    /** Shared lexical transition for blocks, loops and catch bindings. */
    static final class ScopeFrame<V> {
        private final Set<String> declarations;
        private final Map<String,Binding<V>> saved=new LinkedHashMap<>();
        ScopeFrame(FlowPath<V> entry,Collection<String> declarations,Collection<String> patterns){
            this.declarations=new HashSet<>(declarations);
            for(String name:declarations)saved.put(name,entry.binding(name));
            for(String name:patterns)if(!saved.containsKey(name))saved.put(name,entry.binding(name));
        }
        void leave(FlowPath<V> exit){
            for(Map.Entry<String,Binding<V>> e:saved.entrySet()){
                String name=e.getKey();Binding<V> prior=e.getValue();
                if(declarations.contains(name)||prior.pattern!=exit.patternBindings.get(name))prior.restore(exit,name);
            }
        }
    }
}
