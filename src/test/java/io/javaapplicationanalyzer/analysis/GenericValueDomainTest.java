package io.javaapplicationanalyzer.analysis;

import io.javaapplicationanalyzer.analysis.syntax.Syntax.*;
import io.javaapplicationanalyzer.analysis.syntax.ParserAdapter;
import java.util.*;

/** Verify the production engine on an independent non-privacy value domain. */
public final class GenericValueDomainTest {
    private static int checks;
    private static void check(boolean ok,String reason){if(!ok)throw new AssertionError(reason);checks++;}
    private static final class Value {
        final Object identity; final Integer number; final Map<String,Value> slots;
        Value(Object identity,Integer number,Map<String,Value> slots){this.identity=identity;this.number=number;this.slots=slots;}
        static Value scalar(int n){return new Value(null,n,null);}
        static Value box(){return new Value(new Object(),null,Collections.emptyMap());}
    }
    private static boolean same(Value a,Value b){return a==b||a!=null&&b!=null&&a.identity==b.identity&&Objects.equals(a.number,b.number)&&Objects.equals(a.slots,b.slots);}
    private static final IdentityHeap.Adapter<Value> ADAPTER=new IdentityHeap.Adapter<Value>(){
        public Object identity(Value v){return v.identity;}
        public Map<String,Value> slots(Value v){return v.slots;}
        public Value body(Value v){return null;}
        public Value descriptor(Value v){return new Value(v.identity,null,Collections.emptyMap());}
        public Value view(Value v,Map<String,Value> slots){return new Value(v.identity,null,slots);}
        public Value wrap(Value v){throw new AssertionError("not a wrapper");}
    };
    private static final IdentityHeap<Value> HEAP=new IdentityHeap<>(ADAPTER);
    private static final CallEffects<Value> EFFECTS=new CallEffects<>(ADAPTER::identity,ADAPTER::slots,GenericValueDomainTest::same);
    private static final FlowPath.ValueDomain<Value> DOMAIN=new FlowPath.ValueDomain<Value>(){
        public IdentityHeap<Value> heap(){return HEAP;}
        public CallEffects<Value> effects(){return EFFECTS;}
        public boolean equivalent(Value a,Value b){return same(a,b);}
        public boolean allocation(Value v){return v!=null&&v.slots!=null;}
    };
    private static FlowPath<Value> path(Map<String,Value> roots){return new FlowPath<>(DOMAIN,roots,Collections.emptyMap(),"");}
    private static CallEffects.Mutation<Value> write(FlowPath<Value> p,Value object,String slot,Value value){
        check(p.values.write(Collections.singletonList(new IdentityHeap.Write<>(object.identity,slot,value))),"write");
        CallEffects.Mutation<Value> m=new CallEffects.Mutation<>(object,slot,value);p.mutations.add(m);return m;
    }
    private static CallEffects.Exit<Value> exit(FlowPath<Value> p){return new CallEffects.Exit<>(p.completion,p.values,p.mutations,p.effectsUnknown);}
    public static void main(String[] args)throws Exception{
        Value box=Value.box(),one=Value.scalar(1),two=Value.scalar(2);
        Map<String,Value> roots=new LinkedHashMap<>();roots.put("a",box);roots.put("b",box);
        FlowPath<Value> base=path(roots);base.locals.add("a");base.locals.add("b");
        FlowPath<Value> left=base.fork("left"),right=base.fork("right");
        check(left.values.versionStamp()==base.values.versionStamp(),"shared initial immutable heap");
        check(FlowPath.equivalent(left,right),"equivalent initial forks");
        write(left,box,"number",one);write(left,box,"number",two);write(right,box,"number",two);
        check(left.values.get("a")==left.values.get("b"),"alias identity");
        check(base.values.get("a").slots.isEmpty(),"fork isolation");
        check(!FlowPath.equivalent(left,right),"effect traces still distinct");
        CallEffects.Summary<Value> summary=EFFECTS.join(Arrays.asList(exit(left),exit(right)),CallEffects.Shape.TRACKED_WRITE,false,base.values);
        check(summary.complete&&summary.mutations.size()==1,"final slot agreement");
        check(summary.mutations.get(0).value==two,"only final value");
        check(EFFECTS.apply(summary,base.values),"publish complete write summary");
        check(base.values.get("a").slots.get("number")==two&&base.values.get("a")==base.values.get("b"),"published alias update");
        Object version=base.values.versionStamp();
        check(!EFFECTS.apply(CallEffects.Summary.unknown(),base.values),"unknown never publishes");
        CallEffects.Mutation<Value> invalid=new CallEffects.Mutation<>(Value.box(),"x",one);
        check(!EFFECTS.apply(new CallEffects.Summary<>(true,null,Arrays.asList(summary.mutations.get(0),invalid)),base.values),"foreign allocation rejected");
        check(base.values.versionStamp()==version,"invalid summary is atomic");
        check(!EFFECTS.apply(new CallEffects.Summary<>(true,null,Arrays.asList(summary.mutations.get(0),summary.mutations.get(0))),base.values),"duplicate slot rejected");
        CallEffects.Outcome<Value> agree=EFFECTS.joinCandidates(Arrays.asList(new CallEffects.Outcome<>(two,summary),new CallEffects.Outcome<>(two,new CallEffects.Summary<>(true,null,Collections.emptyList()))),base.values);
        check(agree.effects.complete&&agree.result==two&&agree.effects.mutations.isEmpty(),"candidate no-op agreement against entry");
        FlowPath.ScopeFrame<Value> scope=new FlowPath.ScopeFrame<>(base,Collections.singleton("a"),Collections.emptySet());
        base.values.put("a",one);write(base,box,"number",one);scope.leave(base);
        check(base.values.get("a")==base.values.get("b")&&base.values.get("a").slots.get("number")==one,"lexical restoration retains heap write");
        try{new IdentityHeap<>(ADAPTER).roots(base.values);throw new AssertionError("cross-domain fork accepted");}catch(IllegalArgumentException expected){checks++;}
        ClassTree cls=(ClassTree)ParserAdapter.parse("class T { Object f(Object a) { return a; }}").getTypeDecls().get(0);
        ReturnTree ret=(ReturnTree)((MethodTree)cls.getMembers().get(0)).getBody().getStatements().get(0);
        check(PathValueSemantics.referenceFact(ret.getExpression(),base)==ReferenceValue.NON_NULL,"generic allocation supports reference facts");
        FlowCompletion<Value> returned=FlowCompletion.returned(ret,two,null);
        check(FlowCompletion.resume(returned,FlowCompletion.normal())==returned,"typed value survives finally");
        check(FlowCompletion.resume(returned,FlowCompletion.<Value>aborted()).kind==FlowCompletion.Kind.ABORTED,"abrupt finally overrides");
        check(returned.withValue(one).value==one&&returned.value==two,"immutable completion payload");
        check(!EFFECTS.join(Collections.singletonList(new CallEffects.Exit<>(FlowCompletion.<Value>aborted(),base.values,Collections.emptyList(),false)),CallEffects.Shape.TRACKED_WRITE,false,base.values).complete,"abrupt exit cannot publish");
        System.out.println("Independent generic value domain checks: "+checks+" passed");
    }
}
