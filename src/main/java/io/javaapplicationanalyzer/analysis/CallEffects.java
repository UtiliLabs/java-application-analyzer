package io.javaapplicationanalyzer.analysis;

import java.util.*;
import io.javaapplicationanalyzer.analysis.syntax.Syntax.ExpressionTree;
import java.util.function.BiPredicate;
import java.util.function.Function;

/** Method effects are joined at normal exits, not by matching the sequence of
 * syntax events. Only caller-owned allocation slots are exported. Final values
 * are read from each exit's authoritative heap version, so overwrites, different
 * write order, temporary allocations and aliases do not manufacture conflicts.
 * Unresolved effects or disagreeing completion kinds never certify a complete summary. */
final class CallEffects<V> {
    private final Function<V,Object> identity;
    private final Function<V,Map<String,V>> slots;
    private final BiPredicate<V,V> equivalence;
    CallEffects(Function<V,Object> identity,Function<V,Map<String,V>> slots,BiPredicate<V,V> equivalence){
        this.identity=Objects.requireNonNull(identity);this.slots=Objects.requireNonNull(slots);this.equivalence=Objects.requireNonNull(equivalence);
    }
    enum Shape { READ_ONLY, TRACKED_WRITE, UNKNOWN }
    static final class Mutation<V> {
        final V object,value; final String member; final ValueFacts facts;
        Mutation(V object,String member,V value){this(object,member,value,ValueFacts.UNKNOWN);}
        Mutation(V object,String member,V value,ValueFacts facts){this.object=Objects.requireNonNull(object);this.member=Objects.requireNonNull(member);this.value=value;this.facts=ValueFacts.agree(Objects.requireNonNull(facts),facts);}
        
    }
    static final class Exit<V> {
        final FlowCompletion<V> completion;
        final IdentityHeap<V>.Roots heap;
        final List<Mutation<V>> writes;
        final boolean unresolved;
        final InputGuard guard;
        final Map<Object,Boolean> assertionModes;
        final Object domainEffect;
        Exit(FlowCompletion<V> completion,IdentityHeap<V>.Roots heap,List<Mutation<V>> writes,boolean unresolved){this(completion,heap,writes,unresolved,InputGuard.EMPTY,Collections.emptyMap());}
        Exit(FlowCompletion<V> completion,IdentityHeap<V>.Roots heap,List<Mutation<V>> writes,boolean unresolved,InputGuard guard){this(completion,heap,writes,unresolved,guard,Collections.emptyMap());}
        Exit(FlowCompletion<V> completion,IdentityHeap<V>.Roots heap,List<Mutation<V>> writes,boolean unresolved,InputGuard guard,Map<Object,Boolean> modes){
            this(completion,heap,writes,unresolved,guard,modes,null);
        }
        Exit(FlowCompletion<V> completion,IdentityHeap<V>.Roots heap,List<Mutation<V>> writes,boolean unresolved,InputGuard guard,Map<Object,Boolean> modes,Object domainEffect){
            this.domainEffect=domainEffect;
            this.assertionModes=Collections.unmodifiableMap(new IdentityHashMap<>(modes));
            this.completion=Objects.requireNonNull(completion);this.heap=Objects.requireNonNull(heap);
            this.writes=Collections.unmodifiableList(new ArrayList<>(writes));this.unresolved=unresolved;this.guard=Objects.requireNonNull(guard);
        }
    }
    static final class Summary<V> {
        private static final Summary<?> UNKNOWN=new Summary<>(false,null,Collections.emptyList());
        @SuppressWarnings("unchecked") static <V> Summary<V> unknown(){return (Summary<V>)UNKNOWN;}
        final boolean complete;
        final Boolean booleanResult;
        final ValueFacts returnFacts;
        final List<Mutation<V>> mutations;
        final Set<Object> exceptionLineage;
        final ExceptionOutcome exception;
        final Map<Object,Boolean> assertionModes;
        final IdentityHeap.Transfer<V> transfer;
        final Object domainEffect;
        Summary(boolean complete,Boolean booleanResult,List<Mutation<V>> mutations){this(complete,booleanResult,mutations,null);}
        Summary(boolean complete,Boolean booleanResult,List<Mutation<V>> mutations,Set<Object> exceptionLineage){
            this(complete,booleanResult,mutations,exceptionLineage,new ValueFacts(false,null,null,booleanResult));
        }
        Summary(boolean complete,Boolean booleanResult,List<Mutation<V>> mutations,Set<Object> exceptionLineage,ValueFacts returnFacts){
            this(complete,booleanResult,mutations,exceptionLineage==null?null:ExceptionOutcome.primary(exceptionLineage),returnFacts,true);
        }
        private Summary(boolean complete,Boolean booleanResult,List<Mutation<V>> mutations,ExceptionOutcome exception,ValueFacts returnFacts,boolean packet){this(complete,booleanResult,mutations,exception,returnFacts,packet,Collections.emptyMap());}
        private Summary(boolean complete,Boolean booleanResult,List<Mutation<V>> mutations,ExceptionOutcome exception,ValueFacts returnFacts,boolean packet,Map<Object,Boolean> modes){
            this(complete,booleanResult,mutations,exception,returnFacts,packet,modes,IdentityHeap.Transfer.empty());
        }
        private Summary(boolean complete,Boolean booleanResult,List<Mutation<V>> mutations,ExceptionOutcome exception,ValueFacts returnFacts,boolean packet,Map<Object,Boolean> modes,IdentityHeap.Transfer<V> transfer){
            this(complete,booleanResult,mutations,exception,returnFacts,packet,modes,transfer,null);
        }
        private Summary(boolean complete,Boolean booleanResult,List<Mutation<V>> mutations,ExceptionOutcome exception,ValueFacts returnFacts,boolean packet,Map<Object,Boolean> modes,IdentityHeap.Transfer<V> transfer,Object domainEffect){
            this.domainEffect=domainEffect;
            this.transfer=Objects.requireNonNull(transfer);
            this.assertionModes=Collections.unmodifiableMap(new IdentityHashMap<>(modes));
            Set<Object> exceptionLineage=exception==null?null:exception.lineage;
            this.returnFacts=complete&&exception==null?Objects.requireNonNull(returnFacts):ValueFacts.UNKNOWN;
            if(!complete&&(!mutations.isEmpty()||exception!=null||!transfer.isEmpty()))throw new IllegalArgumentException("unresolved effect summary");
            if(exception!=null&&(!exception.hasTypeEvidence()||booleanResult!=null))throw new IllegalArgumentException("invalid exceptional summary");
            this.complete=complete;this.booleanResult=booleanResult;this.mutations=mutations.isEmpty()?Collections.emptyList():Collections.unmodifiableList(new ArrayList<>(mutations));
            this.exception=exception;this.exceptionLineage=exceptionLineage;
        }
    }
    static final class Outcome<V> {
        private static final Outcome<?> UNKNOWN=new Outcome<>(null,Summary.unknown());
        @SuppressWarnings("unchecked") static <V> Outcome<V> unknown(){return (Outcome<V>)UNKNOWN;}
        final V result;
        final Summary<V> effects;
        final List<Outcome<V>> alternatives;
        final InputGuard guard;
        final RuntimeReceiverGuard receiverGuard;
        Outcome(V result,Summary<V> effects){this(result,effects,Collections.emptyList(),InputGuard.EMPTY);}
        Outcome(V result,Summary<V> effects,List<Outcome<V>> alternatives){this(result,effects,alternatives,InputGuard.EMPTY);}
        Outcome(V result,Summary<V> effects,List<Outcome<V>> alternatives,InputGuard guard){this(result,effects,alternatives,guard,null);}
        private Outcome(V result,Summary<V> effects,List<Outcome<V>> alternatives,InputGuard guard,RuntimeReceiverGuard receiverGuard){
            this.result=result;this.effects=Objects.requireNonNull(effects);this.guard=Objects.requireNonNull(guard);this.receiverGuard=receiverGuard;
            this.alternatives=alternatives.isEmpty()?Collections.emptyList():Collections.unmodifiableList(new ArrayList<>(alternatives));
        }
        Outcome<V> forReceiver(String binding,Object declaration){
            RuntimeReceiverGuard constraint=new RuntimeReceiverGuard(binding,declaration);
            List<Outcome<V>> exits=new ArrayList<>();for(Outcome<V> exit:alternatives)exits.add(exit.forReceiver(binding,declaration));
            return new Outcome<>(result,effects,exits,guard,constraint);
        }
    }
    /** Identity, never the display name or equals() of an allocation object. */
    private static final class Slot {
        final Object id; final String member;
        Slot(Object id,String member){this.id=id;this.member=member;}
        @Override public int hashCode(){return 31*System.identityHashCode(id)+member.hashCode();}
        @Override public boolean equals(Object o){return o instanceof Slot&&id==((Slot)o).id&&member.equals(((Slot)o).member);}
    }
    private boolean same(V a,V b){return a==b||a!=null&&b!=null&&equivalence.test(a,b);}
    boolean agrees(Mutation<V> a,Mutation<V> b){return identity.apply(a.object)==identity.apply(b.object)&&a.member.equals(b.member)&&same(a.value,b.value)&&a.facts.equals(b.facts);}
    private Slot slot(Mutation<V> write){return new Slot(identity.apply(write.object),write.member);}
    static boolean compatibleModes(FlowPath<?> path,Summary<?> summary){
        if(path==null)return summary.assertionModes.isEmpty();
        for(Map.Entry<Object,Boolean> mode:summary.assertionModes.entrySet()){Boolean existing=path.assertionModes.get(mode.getKey());if(existing!=null&&!existing.equals(mode.getValue()))return false;}return true;
    }
    /** Publish only a proven complete summary in one heap transaction. */
    boolean apply(Summary<V> summary,IdentityHeap<V>.Roots heap){
        if(!summary.complete||heap.failed())return false;
        List<IdentityHeap.Write<V>> writes=new ArrayList<>();
        Set<Slot> seen=new HashSet<>();
        for(Mutation<V> write:summary.mutations){Slot slot=slot(write);if(!heap.owns(slot.id)||!seen.add(slot))return false;writes.add(new IdentityHeap.Write<>(slot.id,slot.member,write.value,write.facts));}
        return heap.publish(summary.transfer,writes);
    }
    /** Join independently analyzed exhaustive runtime candidates against the
     * same caller heap. An untouched slot means its entry value, not absence.
     * Return origins are propagated only when all candidates agree. */
    Outcome<V> joinCandidates(List<Outcome<V>> candidates,IdentityHeap<V>.Roots entry){
        if(candidates.isEmpty()||entry.failed())return Outcome.unknown();
        Map<Slot,CandidateWrite<V>> touched=new LinkedHashMap<>();
        V result=candidates.get(0).result;
        Boolean flag=candidates.get(0).effects.booleanResult;
        ExceptionOutcome exception=candidates.get(0).effects.exception;
        ValueFacts returnFacts=candidates.get(0).effects.returnFacts;
        IdentityHeap.Transfer<V> transfer=candidates.get(0).effects.transfer;
        Object domainEffect=candidates.get(0).effects.domainEffect;
        Map<Object,Boolean> modes=new IdentityHashMap<>(candidates.get(0).effects.assertionModes);
        for(Outcome<V> candidate:candidates){
            if(!candidate.effects.complete||!Objects.equals(exception,candidate.effects.exception)||!transfer.agrees(candidate.effects.transfer)||!Objects.equals(domainEffect,candidate.effects.domainEffect))return Outcome.unknown();
            modes.entrySet().removeIf(e->!Objects.equals(e.getValue(),candidate.effects.assertionModes.get(e.getKey())));
            if(!same(result,candidate.result))result=null;
            returnFacts=ValueFacts.agree(returnFacts,candidate.effects.returnFacts);
            if(!Objects.equals(flag,candidate.effects.booleanResult))flag=null;
            Set<Slot> seen=new HashSet<>();
            for(Mutation<V> write:candidate.effects.mutations){
                Slot slot=slot(write);
                if(!entry.owns(slot.id)||!seen.add(slot))return Outcome.unknown();
                CandidateWrite<V> prior=touched.get(slot);
                if(prior==null)touched.put(slot,new CandidateWrite<>(write));
                else {if(!same(prior.write.value,write.value))return Outcome.unknown();prior.facts=ValueFacts.agree(prior.facts,write.facts);prior.count++;}
            }
        }
        List<Mutation<V>> agreedWrites=new ArrayList<>();
        for(CandidateWrite<V> item:touched.values()){
            Mutation<V> write=item.write;V object=entry.current(write.object);
            if(object==null||slots.apply(object)==null)return Outcome.unknown();
            EvaluatedValue<V> initial=entry.slotPacket(identity.apply(write.object),write.member);
            if(item.count<candidates.size()){
                if(!same(initial.origin,write.value))return Outcome.unknown();
                item.facts=ValueFacts.agree(item.facts,initial.facts);
            }
            if(!same(initial.origin,write.value)||!initial.facts.equals(item.facts))agreedWrites.add(new Mutation<>(write.object,write.member,write.value,item.facts));
        }
        return new Outcome<>(exception==null?result:null,new Summary<>(true,flag,agreedWrites,exception,returnFacts,true,modes,transfer,domainEffect));
    }
    /** Preserve genuinely different proven outcomes, including the same completion
     * kind with different final slots or evaluation-time return packets. An
     * unchanged slot is equivalent to an absent write. */
    List<Outcome<V>> splitExits(List<Exit<V>> exits,Shape shape,boolean limited,IdentityHeap<V>.Roots entry){
        if(limited||shape==Shape.UNKNOWN||exits.size()<2||entry.failed())return Collections.emptyList();
        List<Outcome<V>> alternatives=new ArrayList<>();
        for(Exit<V> exit:exits){
            Summary<V> effect=join(Collections.singletonList(exit),shape,false,entry);
            if(!effect.complete||!exit.guard.complete)return Collections.emptyList();
            V result=exit.completion.kind==FlowCompletion.Kind.RETURN?exit.heap.current(exit.completion.value):null;
            alternatives.add(new Outcome<>(result,effect,Collections.emptyList(),exit.guard));
        }
        return distinct(alternatives,entry);
    }
    /** 폐쇄 후보의 전체 종료 집합. 미해결 후보가 하나라도 있으면 게시하지 않는다. */
    List<Outcome<V>> splitCandidates(List<Outcome<V>> candidates){return splitCandidates(candidates,null);}
    List<Outcome<V>> splitCandidates(List<Outcome<V>> candidates,IdentityHeap<V>.Roots entry){
        if(candidates.isEmpty())return Collections.emptyList();
        List<Outcome<V>> alternatives=new ArrayList<>();
        for(Outcome<V> candidate:candidates){
            if(!candidate.alternatives.isEmpty())alternatives.addAll(candidate.alternatives);
            else if(candidate.effects.complete)alternatives.add(candidate);
            else return Collections.emptyList();
        }
        return distinct(alternatives,entry);
    }
    private List<Outcome<V>> distinct(List<Outcome<V>> alternatives,IdentityHeap<V>.Roots entry){
        if(alternatives.size()<2)return Collections.emptyList();
        Outcome<V> first=alternatives.get(0);
        Map<Slot,Mutation<V>> firstWrites=changes(first.effects,entry);
        if(firstWrites==null)return Collections.emptyList();
        boolean different=false;
        for(Outcome<V> next:alternatives){
            Map<Slot,Mutation<V>> writes=changes(next.effects,entry);
            if(writes==null)return Collections.emptyList();
            if(!Objects.equals(first.receiverGuard,next.receiverGuard)||!first.guard.sameRestrictions(next.guard)||!same(first.result,next.result)||!Objects.equals(first.effects.exception,next.effects.exception)||!first.effects.returnFacts.equals(next.effects.returnFacts)||!Objects.equals(first.effects.booleanResult,next.effects.booleanResult)||!sameWrites(firstWrites,writes)||!first.effects.assertionModes.equals(next.effects.assertionModes)||!first.effects.transfer.agrees(next.effects.transfer)||!Objects.equals(first.effects.domainEffect,next.effects.domainEffect))different=true;
        }
        return different?Collections.unmodifiableList(alternatives):Collections.emptyList();
    }
    private Map<Slot,Mutation<V>> changes(Summary<V> effects,IdentityHeap<V>.Roots entry){
        if(!effects.complete)return null;
        Map<Slot,Mutation<V>> changes=new HashMap<>();Set<Slot> seen=new HashSet<>();
        for(Mutation<V> write:effects.mutations){
            Slot key=slot(write);if(!seen.add(key))return null;
            if(entry!=null){if(!entry.owns(key.id))return null;EvaluatedValue<V> initial=entry.slotPacket(key.id,key.member);if(same(initial.origin,write.value)&&initial.facts.equals(write.facts))continue;}
            changes.put(key,write);
        }
        return changes;
    }
    private boolean sameWrites(Map<Slot,Mutation<V>> left,Map<Slot,Mutation<V>> right){
        if(!left.keySet().equals(right.keySet()))return false;
        for(Map.Entry<Slot,Mutation<V>> write:left.entrySet())if(!agrees(write.getValue(),right.get(write.getKey())))return false;
        return true;
    }
    /** 인자 평가 이후 동일한 상태에서 독립 분기를 생성한다. 실패 시 원본을 보존한다. */
    List<ExpressionFlow.BranchValue<FlowPath<V>,V>> continueExits(FlowPath<V> caller,List<Outcome<V>> alternatives,boolean tracking,String label){
        return continueExits(caller,alternatives,tracking,label,Collections.emptyList());
    }
    List<ExpressionFlow.BranchValue<FlowPath<V>,V>> continueExits(FlowPath<V> caller,List<Outcome<V>> alternatives,boolean tracking,String label,List<? extends ExpressionTree> arguments){
        return continueExits(caller,alternatives,tracking,label,arguments,arguments.size());
    }
    List<ExpressionFlow.BranchValue<FlowPath<V>,V>> continueExits(FlowPath<V> caller,List<Outcome<V>> alternatives,boolean tracking,String label,List<? extends ExpressionTree> arguments,int directFormals){
        return continueExits(caller,alternatives,tracking,label,arguments,directFormals,Collections.emptyList());
    }
    List<ExpressionFlow.BranchValue<FlowPath<V>,V>> continueExits(FlowPath<V> caller,List<Outcome<V>> alternatives,boolean tracking,String label,List<? extends ExpressionTree> arguments,int directFormals,List<ArgumentBinding> bindings){
        List<ExpressionFlow.BranchValue<FlowPath<V>,V>> branches=new ArrayList<>();
        boolean[] stable=ArgumentBinding.projectable(arguments,bindings,caller,directFormals);
        int index=0;
        for(Outcome<V> alternative:alternatives){
            Summary<V> effect=alternative.effects;
            FlowPath<V> branch=caller.fork(label+" #"+(++index));
            if(alternative.receiverGuard!=null&&!alternative.receiverGuard.apply(branch))return Collections.emptyList();
            if(!alternative.guard.project(branch,arguments,stable))return Collections.emptyList();
            if(!compatibleModes(branch,effect))branch.impossible=true;
            else branch.assertionModes.putAll(effect.assertionModes);
            if(!branch.feasible())continue;
            if(!apply(effect,branch.values))return Collections.emptyList();
            if(effect.domainEffect!=null)branch.domainEffect=effect.domainEffect;
            if(tracking){
                if(branch.mutations.size()+effect.mutations.size()>128)return Collections.emptyList();
                branch.mutations.addAll(effect.mutations);branch.verifiedCalls++;
            }
            if(effect.exception!=null)branch.completion=FlowCompletion.thrownPacket(effect.exception);
            V value=branch.terminal()?null:branch.values.current(alternative.result);
            branches.add(new ExpressionFlow.BranchValue<>(branch,value,effect.returnFacts));
        }
        return branches;
    }
    /** 모든 메서드 종료를 단일 계약으로 정리한다. 호출자는 보고서용 근거만
     * 소비하며, 효과 합류나 반환값의 동등성 판단을 재구현하지 않는다. */
    Outcome<V> summarize(List<FlowPath<V>> paths,List<? extends io.javaapplicationanalyzer.analysis.syntax.Syntax.VariableTree> parameters,
                         CallInputFacts inputFacts,Shape shape,boolean incomplete,IdentityHeap<V>.Roots entry){
        List<Exit<V>> exits=new ArrayList<>();
        if(entry!=null)for(FlowPath<V> path:paths)if(path.feasible())
            exits.add(new Exit<>(path.completion,path.values,path.mutations,path.effectsUnknown||path.guardUnproven||!path.feasible(),InputGuard.capture(parameters,path,inputFacts),path.assertionModes,path.domainEffect));
        Summary<V> effects=entry==null?Summary.unknown():join(exits,shape,incomplete,entry);
        List<Outcome<V>> alternatives=entry!=null&&exits.size()>1?splitExits(exits,shape,incomplete,entry):Collections.emptyList();
        if(!alternatives.isEmpty())effects=Summary.unknown();
        V agreed=null;boolean first=true;
        for(FlowPath<V> path:paths){
            if(!path.feasible())continue;
            // 예외 종료에는 반환 슬롯이 없다. 정상 종료 원천까지 지우면 같은 입력의 실제 반환 후보가 누락된다.
            if(path.thrown())continue;
            if(!path.returned()||path.completion.value==null){agreed=null;break;}
            V current=path.values.current(path.completion.value);
            if(current==null){agreed=null;break;}
            if(first){agreed=current;first=false;}
            else if(!same(agreed,current)){agreed=null;break;}
        }
        return new Outcome<>(agreed,effects,alternatives);
    }
    /** Count candidate writes once; absent writes contribute the entry value. */
    private static final class CandidateWrite<V> {
        final Mutation<V> write; int count=1; ValueFacts facts;
        CandidateWrite(Mutation<V> write){this.write=write;this.facts=write.facts;}
    }
    Summary<V> join(List<Exit<V>> exits,Shape shape,boolean limited,IdentityHeap<V>.Roots entry){
        if(limited||shape==Shape.UNKNOWN||exits.isEmpty()||entry.failed())return Summary.unknown();
        FlowCompletion<V> firstCompletion=exits.get(0).completion;
        boolean exceptional=firstCompletion.kind==FlowCompletion.Kind.THROW;
        ExceptionOutcome exception=exceptional?firstCompletion.exception:null;
        if(exceptional&&(exception==null||!exception.hasTypeEvidence()||!exception.secondaryComplete))return Summary.unknown();
        Object domainEffect=exits.get(0).domainEffect;
        for(Exit<V> exit:exits){
            if(exit.unresolved||exit.heap.failed()||!Objects.equals(domainEffect,exit.domainEffect))return Summary.unknown();
            if(exceptional){if(exit.completion.kind!=FlowCompletion.Kind.THROW||!exception.equals(exit.completion.exception))return Summary.unknown();}
            else if(!exit.completion.normalMethodExit())return Summary.unknown();
        }
        Map<Object,Boolean> modes=new IdentityHashMap<>(exits.get(0).assertionModes);
        for(Exit<V> exit:exits)modes.entrySet().removeIf(e->!Objects.equals(e.getValue(),exit.assertionModes.get(e.getKey())));
        ValueFacts returnFacts=firstCompletion.facts;
        for(Exit<V> exit:exits)returnFacts=ValueFacts.agree(returnFacts,exit.completion.facts);
        Boolean flag=firstCompletion.booleanResult;
        if(flag!=null)for(Exit<V> exit:exits)if(exit.completion.kind!=FlowCompletion.Kind.RETURN||!flag.equals(exit.completion.booleanResult)){flag=null;break;}
        Map<Slot,Mutation<V>> touched=new LinkedHashMap<>();
        for(Exit<V> exit:exits)for(Mutation<V> write:exit.writes){
            if(shape==Shape.READ_ONLY)return Summary.unknown();
            if(entry.owns(identity.apply(write.object)))touched.putIfAbsent(slot(write),write);
        }
        List<Mutation<V>> published=new ArrayList<>();
        for(Mutation<V> write:touched.values()){
            boolean first=true;V agreed=null;ValueFacts agreedFacts=ValueFacts.UNKNOWN;
            for(Exit<V> exit:exits){
                if(!exit.heap.owns(identity.apply(write.object)))return Summary.unknown();
                V object=exit.heap.current(write.object);
                if(object==null||slots.apply(object)==null)return Summary.unknown();
                EvaluatedValue<V> packet=exit.heap.slotPacket(identity.apply(write.object),write.member);
                if(first){agreed=packet.origin;agreedFacts=packet.facts;first=false;}
                else {if(!same(agreed,packet.origin))return Summary.unknown();agreedFacts=ValueFacts.agree(agreedFacts,packet.facts);}
            }
            published.add(new Mutation<>(write.object,write.member,agreed,agreedFacts));
        }
        IdentityHeap.Transfer<V> transfer=null;
        for(Exit<V> exit:exits){
            List<V> escaping=new ArrayList<>();
            if(exit.completion.kind==FlowCompletion.Kind.RETURN)escaping.add(exit.completion.value);
            for(Mutation<V> write:published)escaping.add(exit.heap.slotPacket(identity.apply(write.object),write.member).origin);
            IdentityHeap.Transfer<V> exported=exit.heap.transferSince(entry,escaping);
            if(exported==null||transfer!=null&&!transfer.agrees(exported))return Summary.unknown();
            transfer=exported;
        }
        return new Summary<>(true,flag,published,exception,returnFacts,true,modes,transfer,domainEffect);
    }
}
