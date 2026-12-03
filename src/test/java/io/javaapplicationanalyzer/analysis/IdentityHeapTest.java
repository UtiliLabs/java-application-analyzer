package io.javaapplicationanalyzer.analysis;

import io.javaapplicationanalyzer.discovery.SourceScanner;
import java.nio.charset.StandardCharsets;
import java.nio.file.*;
import java.util.*;

/** Independent heap invariants and production analyzer wiring. */
public final class IdentityHeapTest {
    private static int checks;
    private static void check(boolean condition,String message){if(!condition)throw new AssertionError(message);checks++;}
    private static final class Value {
        final Object id;final Map<String,Value> slots;final String scalar;
        Value(Object id,Map<String,Value> slots,String scalar){this.id=id;this.slots=slots;this.scalar=scalar;}
        Value(){this(new Object(),Collections.emptyMap(),null);}
        Value(String scalar){this(null,null,scalar);}
    }
    private static void heap(){
        IdentityHeap<Value> heap=new IdentityHeap<>(new IdentityHeap.Adapter<Value>(){
            public Object identity(Value v){return v.id;}
            public Map<String,Value> slots(Value v){return v.slots;}
            public Value body(Value v){return null;}
            public Value descriptor(Value v){return new Value(v.id,Collections.emptyMap(),null);}
            public Value view(Value d,Map<String,Value> s){return new Value(d.id,s,null);}
            public Value wrap(Value v){throw new AssertionError();}
            public boolean mutable(Value v){return v.scalar==null;}
        });
        Value a=new Value(),b=new Value(),phone=new Value("phone"),other=new Value("other");
        Map<String,Value> roots=new LinkedHashMap<>();roots.put("a",a);roots.put("alias",a);roots.put("b",b);
        IdentityHeap<Value>.Roots original=heap.roots(roots);
        IdentityHeap<Value>.Roots cyclic=heap.roots(original);
        check(cyclic.versionStamp()==original.versionStamp(),"fork shares allocation version");
        check(cyclic.write(Arrays.asList(new IdentityHeap.Write<>(a.id,"next",b),new IdentityHeap.Write<>(b.id,"next",a),new IdentityHeap.Write<>(a.id,"phone",phone))),"transaction");
        Value aa=cyclic.get("a"),bb=cyclic.get("b");
        check(aa==cyclic.get("alias"),"alias identity");
        check(aa.slots.get("next")==bb&&bb.slots.get("next")==aa,"cycle edges");
        check(bb.slots.get("next").slots.get("phone")==phone,"cycle data");
        check(a.slots.isEmpty()&&b.slots.isEmpty()&&original.get("a").slots.isEmpty(),"original graph unchanged");
        IdentityHeap<Value>.Roots branch=heap.roots(cyclic);
        check(branch.versionStamp()==cyclic.versionStamp(),"fork has no graph rebuild");
        check(branch.write(Collections.singletonList(new IdentityHeap.Write<>(a.id,"phone",other))),"branch transaction");
        check(branch.get("b").slots.get("next").slots.get("phone")==other,"branch updated");
        check(aa.slots.get("phone")==phone,"sibling branch unchanged");
        check(branch.versionStamp()!=cyclic.versionStamp(),"write publishes new version");
        IdentityHeap<Value>.Roots cleared=heap.roots(branch);
        check(cleared.write(Collections.singletonList(new IdentityHeap.Write<>(a.id,"next",null))),"clear transaction");
        check(cleared.get("a").slots.get("next")==null,"edge removed");
        check(cleared.get("b").slots.get("next")==cleared.get("a"),"other edge retained");
        Object beforeNoop=branch.versionStamp();
        check(branch.write(Collections.singletonList(new IdentityHeap.Write<>(a.id,"phone",other))),"no-op transaction");
        check(branch.versionStamp()==beforeNoop,"same slot value retains exact version");
        IdentityHeap<Value>.Roots longHistory=heap.roots(branch);
        for(int i=0;i<100;i++){
            Value v=i%2==0?phone:other;
            check(longHistory.write(Collections.singletonList(new IdentityHeap.Write<>(a.id,"phone",v))),"history write "+i);
            check(longHistory.indexDepth()<=32&&longHistory.get("a").slots.get("phone")==v,"bounded index lookup "+i);
        }
        check(longHistory.get("a").slots.get("next")==longHistory.get("b"),"cycle survives compaction");
        check(branch.get("a").slots.get("phone")==other,"retained sibling across compaction");
        IdentityHeap<Value>.Roots wide=heap.roots(Collections.emptyMap());
        for(int i=0;i<1000;i++)wide.put("node"+i,new Value());
        // Move off any compaction boundary, then inspect exactly one changed node.
        if(wide.indexDepth()>=32)wide.put("extra",new Value());
        Value single=wide.get("node0");
        check(wide.write(Collections.singletonList(new IdentityHeap.Write<>(single.id,"p",phone))),"wide graph update");
        check(wide.indexDeltaSize()==1&&wide.allocationCount()>=1000,"single-slot publication does not copy wide index");
        Object stamp=cyclic.versionStamp();
        check(!cyclic.write(Arrays.asList(new IdentityHeap.Write<>(a.id,"phone",other),new IdentityHeap.Write<>(new Object(),"unknown",phone))),"atomic rejection");
        check(cyclic.versionStamp()==stamp&&aa.slots.get("phone")==phone,"rejected write unchanged");
        IdentityHeap<Value>.Roots self=heap.roots(original);
        check(self.write(Collections.singletonList(new IdentityHeap.Write<>(a.id,"self",a))),"self transaction");
        check(self.get("a").slots.get("self")==self.get("a"),"self cycle");
        check(self.get("a").slots.get("self").slots.get("self")==self.get("a"),"stable view");
        Map<String,Value> ambiguous=new LinkedHashMap<>(cyclic);ambiguous.put("stale",a);
        check(heap.roots(ambiguous).failed(),"conflicting state rejected");
        IdentityHeap<Value>.Roots callee=cyclic.emptyScope();
        check(callee.isEmpty()&&callee.versionStamp()==cyclic.versionStamp(),"callee version without caller locals");
        callee.put("parameter",bb);
        check(callee.get("parameter")==bb&&callee.versionStamp()==stamp,"parameter binding shares version");
        check(callee.write(Collections.singletonList(new IdentityHeap.Write<>(b.id,"phone",other))),"callee write");
        check(cyclic.get("b").slots.get("phone")==null,"callee not published to caller");
        check(callee.get("parameter").slots.get("phone")==other,"callee effect isolated");
        // Restore a binding saved before mutation: identity resolves the current version, not the old slots.
        branch.put("saved",aa);
        check(branch.get("saved")==branch.get("a"),"scope restore resolves live identity");
        check(branch.get("saved").slots.get("phone")==other,"scope restore cannot resurrect stale slots");
        Value child=new Value(new Object(),Collections.singletonMap("link",aa),null);
        branch.put("child",child);
        check(branch.get("child").slots.get("link")==branch.get("a"),"imported new object binds live child");
        check(branch.allocationCount()==3,"new allocation counted only once");
        branch.entrySet().removeIf(e->e.getKey().equals("alias"));
        check(!branch.containsKey("alias")&&branch.containsKey("a"),"removeIf affects roots only");
        IdentityHeap<Value>.Roots escaped=heap.roots(cyclic);
        Value separate=new Value();escaped.put("separate",separate);
        Value saved=escaped.get("a");
        escaped.invalidate(Collections.singleton(b.id));
        check(!escaped.containsKey("a")&&!escaped.containsKey("b")&&!escaped.containsKey("alias"),"unknown effect removes connected component");
        check(escaped.get("separate")!=null,"unrelated component retained");
        escaped.put("restored",saved);
        check(!escaped.containsKey("restored"),"invalidated allocation cannot be resurrected");
        check(cyclic.get("a").slots.get("phone")==phone,"invalidation isolated from sibling");
        check(!escaped.write(Collections.singletonList(new IdentityHeap.Write<>(separate.id,"stale",saved))),"stale slot write rejected");
        IdentityHeap<Value>.Roots directed=heap.roots(original);
        check(directed.write(Arrays.asList(new IdentityHeap.Write<>(a.id,"child",b),
                new IdentityHeap.Write<>(a.id,"label",phone),new IdentityHeap.Write<>(b.id,"label",other))),"directed heap setup");
        Object childStamp=directed.slotStamp(a.id,"child");
        Object labelStamp=directed.slotStamp(a.id,"label");
        check(directed.write(Collections.singletonList(new IdentityHeap.Write<>(a.id,"label",phone))),"observed slot assignment");
        check(directed.observedSlot(a.id,"child",childStamp)&&!directed.observedSlot(a.id,"label",labelStamp),"only assigned slot observation expires");
        directed.havocValues(Collections.singleton(b));
        check(directed.get("a").slots.get("label")==phone&&directed.get("b").slots.get("label")==null,"escape cannot follow an incoming reference");
        check(directed.get("a").slots.get("child")==directed.get("b"),"parent keeps child identity after escape");
        check(Boolean.TRUE.equals(directed.referenceEquality(b,directed.get("b")))&&Boolean.FALSE.equals(directed.referenceEquality(a,b)),"tracked reference equality");
        Value temporary=new Value(new Object(),Collections.singletonMap("child",b),null);
        directed.havocValues(Collections.singleton(temporary));
        check(directed.retainsIdentity(temporary)&&directed.current(temporary).slots.isEmpty(),"escaped temporary gets an authoritative cleared heap node");
        IdentityHeap<Value>.Roots bound=heap.roots(Collections.emptyMap());
        for(int i=0;i<4096;i++)bound.put("temporary",new Value());
        check(!bound.failed()&&bound.allocationCount()==4096,"explicit allocation budget boundary");
        bound.put("overflow",new Value());
        check(bound.failed()&&bound.isEmpty(),"allocation budget fails closed");

    }
    private static void integration()throws Exception{
        Path directory=Files.createTempDirectory("jaa-heap-engine-");
        try {
            String[][] cases={
                {"self","Node a=new Node();a.setNext(a);a.setPhone(phoneNo);log.info(a.getNext().getPhone());","phoneNo"},
                {"mutual","Node a=new Node();Node b=new Node();a.setNext(b);b.setNext(a);a.setPhone(phoneNo);log.info(b.getNext().getPhone());","phoneNo"},
                {"shared","Node a=new Node();Node b=new Node();Node c=new Node();a.setNext(c);b.setNext(c);a.getNext().setPhone(phoneNo);log.info(b.getNext().getPhone());","phoneNo"},
                {"isolation","Node a=new Node();a.setNext(a);if(flag){a.setPhone(phoneNo);}else{log.info(a.getNext().getPhone());}",""},
                {"branchPositive","Node a=new Node();a.setNext(a);if(flag){a.setPhone(phoneNo);log.info(a.getNext().getPhone());}","phoneNo"},
                {"callCycle","Node a=new Node();Node b=new Node();connect(a,b);a.setPhone(phoneNo);log.info(b.getNext().getPhone());","phoneNo"},
                {"clear","Node a=new Node();a.setNext(a);a.setPhone(phoneNo);a.setPhone(null);log.info(a.getNext().getPhone());",""},
                {"reassign","Node a=new Node();a.setNext(a);Node b=a;a=new Node();b.setPhone(phoneNo);log.info(a.getPhone());",""},
                {"externalUnknown","Node a=new Node();a.setNext(a);a.setPhone(phoneNo);external.change(a);log.info(a.getNext().getPhone());",""},
                {"arrayCycle","Node a=new Node();a.setNext(a);Node[] xs={a};xs[0].setPhone(phoneNo);log.info(a.getNext().getPhone());","phoneNo"}
            };
            StringBuilder src=new StringBuilder("import org.springframework.web.bind.annotation.*;import org.slf4j.Logger;@RestController class Api{Logger log;External external;void connect(Node a,Node b){a.setNext(b);b.setNext(a);}");
            for(String[] c:cases)src.append("@GetMapping(\"/").append(c[0]).append("\") void ").append(c[0]).append("(@RequestParam String phoneNo,@RequestParam boolean flag){").append(c[1]).append("}");
            src.append("}class Node{Node next;String phone;void setNext(Node n){next=n;}Node getNext(){return next;}void setPhone(String p){phone=p;}String getPhone(){return phone;}}interface External{void change(Node n);}");
            Files.write(directory.resolve("Api.java"),src.toString().getBytes(StandardCharsets.UTF_8));
            JavaSourceAnalyzer.Result result=new JavaSourceAnalyzer().analyze(new SourceScanner().scan(directory),null);
            Map<String,JavaSourceAnalyzer.Row> rows=new HashMap<>();
            for(JavaSourceAnalyzer.Row r:result.rows)if(r.get("ROW_TYPE").equals("API"))rows.put(r.get("PATH"),r);
            for(String[] c:cases){
                JavaSourceAnalyzer.Row r=rows.get("/"+c[0]);check(r!=null,"route "+c[0]);
                Set<String> actual=new TreeSet<>();for(JavaSourceAnalyzer.FlowFact f:r.flowFacts)if(f.destination.equals("로그 인자"))actual.add(f.source);
                Set<String> expected=c[2].isEmpty()?Collections.emptySet():Collections.singleton(c[2]);
                check(expected.equals(actual),c[0]+" expected="+expected+" actual="+actual);
            }
        }finally{try(java.util.stream.Stream<Path> paths=Files.walk(directory)){for(Path p:paths.sorted(Comparator.reverseOrder()).toArray(Path[]::new))Files.deleteIfExists(p);}}
    }
    public static void main(String[] args)throws Exception{heap();integration();System.out.println("Identity heap checks: "+checks+" passed");}
}
