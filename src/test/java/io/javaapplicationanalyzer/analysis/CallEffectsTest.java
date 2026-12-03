package io.javaapplicationanalyzer.analysis;

import java.util.*;

/** Exercise the same exit-summary contract used by the production invocation engine. */
public final class CallEffectsTest {
    private static int checks;
    private static void check(boolean condition,String description){if(!condition)throw new AssertionError(description);checks++;}
    private static final IdentityHeap<DataOrigin> HEAP=new IdentityHeap<>(new IdentityHeap.Adapter<DataOrigin>(){
        public Object identity(DataOrigin v){return v.identity;}
        public Map<String,DataOrigin> slots(DataOrigin v){return v.localFields;}
        public DataOrigin body(DataOrigin v){return v.entityBody;}
        public DataOrigin descriptor(DataOrigin v){return v.heapView(Collections.emptyMap());}
        public DataOrigin view(DataOrigin v,Map<String,DataOrigin> slots){return v.heapView(slots);}
        public DataOrigin wrap(DataOrigin body){return body.asEntity();}
    });
    private static DataOrigin box(){return new DataOrigin("LOCAL","Box",DataOrigin.Protection.UNKNOWN,Collections.emptyList(),null,false,null,Collections.emptyMap(),null);}
    private static DataOrigin scalar(String name){return new DataOrigin(name,"String",DataOrigin.Protection.ORIGINAL,Collections.emptyList());}
    private static CallEffects.Mutation<DataOrigin> write(IdentityHeap<DataOrigin>.Roots heap,DataOrigin target,String slot,DataOrigin value){
        check(heap.write(Collections.singletonList(new IdentityHeap.Write<>(target.identity,slot,value))),"write "+slot);
        return new CallEffects.Mutation<>(target,slot,value);
    }
    @SafeVarargs
    private static CallEffects.Exit<DataOrigin> exit(IdentityHeap<DataOrigin>.Roots heap,CallEffects.Mutation<DataOrigin>... writes){return new CallEffects.Exit<>(FlowCompletion.normal(),heap,Arrays.asList(writes),false);}
    @SafeVarargs
    private static CallEffects.Summary<DataOrigin> join(IdentityHeap<DataOrigin>.Roots entry,CallEffects.Exit<DataOrigin>... exits){return OriginValueAdapter.EFFECTS.join(Arrays.asList(exits),CallEffects.Shape.TRACKED_WRITE,false,entry);}
    public static void main(String[] args){
        DataOrigin a=box(),b=box(),phone=scalar("phone"),temp=scalar("temporary");
        Map<String,DataOrigin> inputs=new LinkedHashMap<>();inputs.put("a",a);inputs.put("alias",a);inputs.put("b",b);
        IdentityHeap<DataOrigin>.Roots entry=HEAP.roots(inputs),left=HEAP.roots(entry),right=HEAP.roots(entry);
        CallEffects.Exit<DataOrigin> x=exit(left,write(left,a,"p",temp),write(left,b,"p",phone),write(left,a,"p",phone));
        CallEffects.Exit<DataOrigin> y=exit(right,write(right,a,"p",phone),write(right,b,"p",phone));
        CallEffects.Summary<DataOrigin> joined=join(entry,x,y);
        check(joined.complete&&joined.mutations.size()==2,"same final slots despite different event order");
        for(CallEffects.Mutation<DataOrigin> m:joined.mutations)check(m.value==phone,"final rather than intermediate value");
        check(entry.get("a").localFields.isEmpty()&&entry.get("b").localFields.isEmpty(),"entry unchanged");
        check(left.get("a")==left.get("alias"),"aliases preserved");
        try{joined.mutations.clear();throw new AssertionError("mutable summary");}catch(UnsupportedOperationException expected){checks++;}
        check(!join(entry,x,exit(HEAP.roots(entry))).complete,"unequal final slots unresolved");
        check(!join(entry,x,new CallEffects.Exit<>(FlowCompletion.normal(),right,y.writes,true)).complete,"unresolved exit cannot certify");
        check(!join(entry,x,new CallEffects.Exit<>(FlowCompletion.aborted(),right,y.writes,false)).complete,"abrupt exit cannot certify");
        Set<Object> lineage=new LinkedHashSet<>(Arrays.asList("java.lang.ArrayIndexOutOfBoundsException","java.lang.IndexOutOfBoundsException","java.lang.RuntimeException"));
        CallEffects.Exit<DataOrigin> throwLeft=new CallEffects.Exit<>(FlowCompletion.thrown(lineage),left,x.writes,false);
        CallEffects.Exit<DataOrigin> throwRight=new CallEffects.Exit<>(FlowCompletion.thrown(lineage),right,y.writes,false);
        CallEffects.Summary<DataOrigin> abrupt=join(entry,throwLeft,throwRight);
        check(abrupt.complete&&abrupt.exceptionLineage.equals(lineage)&&abrupt.mutations.size()==2,"agreed exceptional exits retain writes");
        check(!join(entry,x,throwRight).complete,"mixed normal and exceptional exits cannot become a single summary");
        List<CallEffects.Outcome<DataOrigin>> split=OriginValueAdapter.EFFECTS.splitExits(Arrays.asList(x,throwRight),CallEffects.Shape.TRACKED_WRITE,false,entry);
        check(split.size()==2&&split.get(0).effects.exceptionLineage==null&&split.get(1).effects.exceptionLineage.equals(lineage),"normal and abrupt outcomes retained independently");
        check(OriginValueAdapter.EFFECTS.splitExits(Arrays.asList(x,throwRight),CallEffects.Shape.TRACKED_WRITE,true,entry).isEmpty(),"limited split cannot publish");
        check(OriginValueAdapter.EFFECTS.splitExits(Arrays.asList(x,y),CallEffects.Shape.TRACKED_WRITE,false,entry).isEmpty(),"equivalent final writes need no split");
        List<CallEffects.Outcome<DataOrigin>> normalSplit=OriginValueAdapter.EFFECTS.splitExits(Arrays.asList(x,exit(HEAP.roots(entry))),CallEffects.Shape.TRACKED_WRITE,false,entry);
        check(normalSplit.size()==2&&normalSplit.stream().allMatch(v->v.effects.exceptionLineage==null),"different normal slot effects remain independent");
        check(OriginValueAdapter.EFFECTS.splitCandidates(normalSplit,entry).size()==2,"same-kind dispatch alternatives retained");
        check(OriginValueAdapter.EFFECTS.splitExits(Arrays.asList(x,new CallEffects.Exit<>(FlowCompletion.aborted(),right,y.writes,false)),CallEffects.Shape.TRACKED_WRITE,false,entry).isEmpty(),"unproved split cannot publish");
        FlowPath<DataOrigin> caller=OriginValueAdapter.path(inputs,Collections.emptyMap(),"");
        List<ExpressionFlow.BranchValue<FlowPath<DataOrigin>,DataOrigin>> resumed=OriginValueAdapter.EFFECTS.continueExits(caller,split,true,"test");
        check(resumed.size()==2&&!resumed.get(0).path.terminal()&&resumed.get(1).path.thrown(),"caller completion isolated");
        check(resumed.get(0).path.values.get("a").localFields.get("p")==phone&&resumed.get(1).path.values.get("b").localFields.get("p")==phone,"exit-specific writes applied");
        check(caller.values.get("a").localFields.isEmpty()&&caller.mutations.isEmpty(),"caller entry remains unchanged");
        check(OriginValueAdapter.EFFECTS.continueExits(caller,Arrays.asList(split.get(0),CallEffects.Outcome.unknown()),true,"invalid").isEmpty()&&caller.values.get("a").localFields.isEmpty(),"failed alternative batch does not publish first branch");
        check(OriginValueAdapter.EFFECTS.splitCandidates(Arrays.asList(new CallEffects.Outcome<>(null,CallEffects.Summary.unknown(),split),CallEffects.Outcome.unknown())).isEmpty(),"unknown dispatch candidate blocks split");
        check(OriginValueAdapter.EFFECTS.splitCandidates(Arrays.asList(new CallEffects.Outcome<>(null,CallEffects.Summary.unknown(),split),split.get(0))).size()==3,"closed candidate alternatives preserved");
        check(!join(entry,throwLeft,new CallEffects.Exit<>(FlowCompletion.thrown(Collections.singleton("other")),right,y.writes,false)).complete,"different exception types not merged");
        check(!join(entry,new CallEffects.Exit<>(FlowCompletion.thrown(null),left,x.writes,false)).complete,"unknown exception lineage not certified");
        ExceptionOutcome bounded=ExceptionOutcome.bounded(new LinkedHashSet<>(Arrays.asList("java.lang.RuntimeException","java.lang.Exception","java.lang.Throwable")),true);
        CallEffects.Exit<DataOrigin> boundExit=new CallEffects.Exit<>(FlowCompletion.thrownPacket(bounded),left,x.writes,false);
        CallEffects.Summary<DataOrigin> boundEffect=join(entry,boundExit);
        check(boundEffect.complete&&boundEffect.exception.equals(bounded)&&boundEffect.exceptionLineage==null,
                "declared exception bounds preserve effects and nullable throw without certifying exact runtime type");
        check(!join(entry,boundExit,throwRight).complete,"an exact exception packet and a bounded one do not fabricate a common exact exit");
        CallEffects.Outcome<DataOrigin> exceptional=new CallEffects.Outcome<>(null,abrupt);
        check(OriginValueAdapter.EFFECTS.joinCandidates(Arrays.asList(exceptional,exceptional),entry).effects.exceptionLineage.equals(lineage),"exhaustive exceptional dispatch preserves lineage");
        check(!OriginValueAdapter.EFFECTS.joinCandidates(Arrays.asList(exceptional,new CallEffects.Outcome<>(phone,joined)),entry).effects.complete,"mixed candidate completion not certified");
        check(!join(entry,throwLeft,new CallEffects.Exit<>(FlowCompletion.thrown(lineage),HEAP.roots(entry),Collections.emptyList(),false)).complete,"different exceptional writes not certified");
        check(!OriginValueAdapter.EFFECTS.join(Arrays.asList(x,y),CallEffects.Shape.READ_ONLY,false,entry).complete,"read-only shape rejects writes");
        check(!OriginValueAdapter.EFFECTS.join(Arrays.asList(x,y),CallEffects.Shape.TRACKED_WRITE,true,entry).complete,"budget cannot certify");
        IdentityHeap<DataOrigin>.Roots privateHeap=HEAP.roots(entry);DataOrigin privateBox=box();privateHeap.put("new",privateBox);
        CallEffects.Summary<DataOrigin> privateSummary=join(entry,exit(privateHeap,write(privateHeap,privateBox,"p",phone)),exit(HEAP.roots(entry)));
        check(privateSummary.complete&&privateSummary.mutations.isEmpty(),"private allocations do not pollute caller");
        IdentityHeap<DataOrigin>.Roots unchanged=HEAP.roots(entry),noop=HEAP.roots(entry);
        check(join(entry,exit(noop,write(noop,a,"p",null)),exit(unchanged)).complete,"clear absent slot agrees with no write");
        IdentityHeap<DataOrigin>.Roots invalid=HEAP.roots(right);invalid.invalidate(Collections.singleton(a.identity));
        check(!join(entry,x,exit(invalid)).complete,"invalidated identity not certified");
        IdentityHeap<DataOrigin>.Roots escape=HEAP.roots(entry);escape.put("local",privateBox);
        CallEffects.Mutation<DataOrigin> attach=write(escape,a,"child",privateBox),populate=write(escape,privateBox,"p",phone);
        CallEffects.Summary<DataOrigin> escaped=join(entry,exit(escape,attach,populate));
        check(escaped.complete&&escaped.mutations.size()==1,"only escaping caller slot published");
        check(escaped.mutations.get(0).value.localFields.get("p")==phone,"escaping graph includes subsequent private writes");
        CallEffects.Outcome<DataOrigin> leftOutcome=new CallEffects.Outcome<>(phone,joined);
        CallEffects.Outcome<DataOrigin> rightOutcome=new CallEffects.Outcome<>(phone,join(entry,y));
        CallEffects.Outcome<DataOrigin> dispatch=OriginValueAdapter.EFFECTS.joinCandidates(Arrays.asList(leftOutcome,rightOutcome),entry);
        check(dispatch.effects.complete&&dispatch.effects.mutations.size()==2&&dispatch.result==phone,"exhaustive candidate agreement");
        CallEffects.Outcome<DataOrigin> noWrites=new CallEffects.Outcome<>(phone,new CallEffects.Summary<>(true,null,Collections.emptyList()));
        check(!OriginValueAdapter.EFFECTS.joinCandidates(Arrays.asList(leftOutcome,noWrites),entry).effects.complete,"untouched candidate conflicts with changed slot");
        check(!OriginValueAdapter.EFFECTS.joinCandidates(Arrays.asList(leftOutcome,CallEffects.Outcome.<DataOrigin>unknown()),entry).effects.complete,"unknown candidate cannot publish");
        check(!OriginValueAdapter.EFFECTS.joinCandidates(Collections.emptyList(),entry).effects.complete,"no candidates cannot publish");
        CallEffects.Outcome<DataOrigin> otherReturn=new CallEffects.Outcome<>(temp,joined);
        CallEffects.Outcome<DataOrigin> splitReturn=OriginValueAdapter.EFFECTS.joinCandidates(Arrays.asList(leftOutcome,otherReturn),entry);
        check(splitReturn.effects.complete&&splitReturn.result==null,"agreed writes but conflicting return origins");
        IdentityHeap<DataOrigin>.Roots populated=HEAP.roots(left);
        CallEffects.Outcome<DataOrigin> unchangedWrite=new CallEffects.Outcome<>(phone,new CallEffects.Summary<>(true,null,Collections.singletonList(new CallEffects.Mutation<>(a,"p",phone))));
        check(OriginValueAdapter.EFFECTS.joinCandidates(Arrays.asList(unchangedWrite,noWrites),populated).effects.mutations.isEmpty(),"unchanged final slot agrees with no write");
        check(OriginValueAdapter.EFFECTS.joinCandidates(Arrays.asList(unchangedWrite,noWrites),populated).effects.complete,"unchanged final slot proven");
        CallEffects.Outcome<DataOrigin> trueFlag=new CallEffects.Outcome<>(phone,new CallEffects.Summary<>(true,true,Collections.emptyList()));
        CallEffects.Outcome<DataOrigin> falseFlag=new CallEffects.Outcome<>(phone,new CallEffects.Summary<>(true,false,Collections.emptyList()));
        check(Boolean.TRUE.equals(OriginValueAdapter.EFFECTS.joinCandidates(Arrays.asList(trueFlag,trueFlag),entry).effects.booleanResult),"agreed boolean result");
        check(OriginValueAdapter.EFFECTS.joinCandidates(Arrays.asList(trueFlag,falseFlag),entry).effects.booleanResult==null,"conflicting boolean result not certified");
        check(!OriginValueAdapter.EFFECTS.joinCandidates(Arrays.asList(new CallEffects.Outcome<>(phone,new CallEffects.Summary<>(true,null,Arrays.asList(new CallEffects.Mutation<>(a,"p",phone),new CallEffects.Mutation<>(a,"p",temp)))),noWrites),entry).effects.complete,"duplicate slot cannot publish");
        ValueFacts seven=IntegralSemantics.result(7),eight=IntegralSemantics.result(8);
        CallEffects.Outcome<DataOrigin> sevenResult=new CallEffects.Outcome<>(null,new CallEffects.Summary<>(true,null,Collections.emptyList(),null,seven));
        CallEffects.Outcome<DataOrigin> eightResult=new CallEffects.Outcome<>(null,new CallEffects.Summary<>(true,null,Collections.emptyList(),null,eight));
        check(Integer.valueOf(7).equals(IntegralSemantics.exact(OriginValueAdapter.EFFECTS.joinCandidates(Arrays.asList(sevenResult,sevenResult),entry).effects.returnFacts)),"identical scalar returns survive exhaustive dispatch");
        check(IntegralSemantics.exact(OriginValueAdapter.EFFECTS.joinCandidates(Arrays.asList(sevenResult,eightResult),entry).effects.returnFacts)==null,"conflicting scalar returns do not invent a value");
        check(OriginValueAdapter.EFFECTS.splitCandidates(Arrays.asList(sevenResult,eightResult),entry).size()==2,"distinct scalar returns preserved as alternatives");
        check(OriginValueAdapter.EFFECTS.splitCandidates(Arrays.asList(sevenResult,sevenResult),entry).isEmpty(),"identical scalar returns need no split");
        check(!ValueFacts.agree(new ValueFacts(true,new IntegralRange(7,7),null,null),seven).literal,"computed return cannot become syntactic literal");
        check(OriginValueAdapter.EFFECTS.joinCandidates(Arrays.asList(sevenResult,CallEffects.Outcome.<DataOrigin>unknown()),entry).effects.returnFacts==ValueFacts.UNKNOWN,"unresolved candidate never exports facts");
        check(FlowCompletion.yieldedPacket(phone,seven).withValue(temp).facts==seven,"yield snapshot survives identity refresh");
        check(FlowCompletion.resume(FlowCompletion.yieldedPacket(phone,seven),FlowCompletion.<DataOrigin>normal()).facts==seven,"normal finally preserves yield snapshot");
        DataOrigin requestA=new DataOrigin("first","Request",DataOrigin.Protection.ORIGINAL,Collections.emptyList(),null,true).externalObject(Collections.singletonMap("phone",temp));
        Map<String,DataOrigin> peerSlots=new LinkedHashMap<>();
        peerSlots.put("phone",temp);peerSlots.put("unchanged",phone);
        DataOrigin requestB=new DataOrigin("second","Request",DataOrigin.Protection.ORIGINAL,Collections.emptyList(),null,true).externalObject(peerSlots);
        DataOrigin opaque=new DataOrigin("opaque","Request",DataOrigin.Protection.ORIGINAL,Collections.emptyList(),null,true);
        Map<String,DataOrigin> requestRoots=new LinkedHashMap<>();
        requestRoots.put("left",requestA);requestRoots.put("right",requestB);requestRoots.put("detached",opaque);requestRoots.put("copy",temp);
        FlowPath<DataOrigin> original=OriginValueAdapter.path(requestRoots,Collections.emptyMap(),"");
        FlowPath<DataOrigin> changed=original.fork("callee");
        ExecutionContext<DataOrigin> context=new ExecutionContext<>();
        context.bind(changed);context.trackEffects=true;
        check(context.writeSlot(changed.values,requestA,"phone",phone,ValueFacts.UNKNOWN),"direct external receiver can be written");
        check(context.writeSlot(changed.values,requestB,"phone",temp,ValueFacts.UNKNOWN),"second potential alias can be written");
        check(context.writeSlot(changed.values,requestA,"phone",phone,ValueFacts.UNKNOWN),"last external write is ordered");
        CallEffects.Summary<DataOrigin> aliases=join(original.values,new CallEffects.Exit<>(FlowCompletion.thrown(lineage),changed.values,changed.mutations,false));
        FlowPath<DataOrigin> published=original.fork("caller");
        check(aliases.complete&&OriginValueAdapter.EFFECTS.apply(aliases,published.values),"weak alias effects survive an exceptional call summary");
        check(published.values.slotPacket(requestA.identity,"phone").origin==phone
                &&published.values.slotPacket(requestB.identity,"phone").origin==null,"caller sees final slots despite differing write order");
        check(published.values.slotPacket(requestB.identity,"unchanged").origin==phone,"weak write leaves unrelated facts intact");
        check(published.values.get("detached")==null&&published.values.get("copy")==temp,"opaque alias is invalidated but copied scalar survives");
        check(original.values.get("detached")==opaque&&original.values.slotPacket(requestA.identity,"phone").origin==temp,"effect transfer leaves the original path intact");
        DataOrigin base=new DataOrigin("base","Base",DataOrigin.Protection.ORIGINAL,Collections.emptyList(),null,true)
                .externalObject(Collections.singletonMap("Base#shared",temp));
        Map<String,DataOrigin> childSlots=new LinkedHashMap<>();
        childSlots.put("Base#shared",temp);
        childSlots.put("Child#number",phone);
        DataOrigin child=new DataOrigin("child","Child",DataOrigin.Protection.ORIGINAL,Collections.emptyList(),null,true)
                .externalObject(childSlots);
        Map<String,DataOrigin> bound=new LinkedHashMap<>();bound.put("base",base);bound.put("child",child);
        FlowPath<DataOrigin> inherited=OriginValueAdapter.path(bound,Collections.emptyMap(),"");
        FlowPath<DataOrigin> after=inherited.fork("clear shared value then escape");
        check(after.values.writeValue(base,"Base#shared",null,ValueFacts.UNKNOWN,write->{}),"unknown inherited slot write");
        check(after.values.slotPacket(child.identity,"Base#shared").origin==null
                &&after.values.slotPacket(child.identity,"Child#number").origin==phone,"weak write clears only its slot");
        after.values.havocValues(Collections.singleton(base));
        check(after.values.slotPacket(child.identity,"Child#number").origin==null
                &&inherited.values.slotPacket(child.identity,"Child#number").origin==phone,
                "escaping a potentially aliased superclass clears child state after the common slot value is lost");
        System.out.println("Call effects checks: "+checks+" passed");
    }
}
