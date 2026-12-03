package io.javaapplicationanalyzer.analysis;

import io.javaapplicationanalyzer.discovery.SourceScanner;
import io.javaapplicationanalyzer.model.BodyCoverageFact;
import java.util.*;
import java.nio.file.*;
import java.nio.charset.StandardCharsets;

public final class CallCoverageTest {
    private static int checks;
    private static void check(boolean ok,String reason){if(!ok)throw new AssertionError(reason);checks++;}
    private static Set<String> logs(JavaSourceAnalyzer.Row row){Set<String> out=new TreeSet<>();for(JavaSourceAnalyzer.FlowFact f:row.flowFacts)if(f.destination.equals("로그 인자"))out.add(f.source);return out;}
    public static void main(String[] args)throws Exception{
        Path root=Files.createTempDirectory("jaa-call-effect-");
        try{
            String prefix="import org.springframework.web.bind.annotation.*; import org.slf4j.Logger; @RestController class Api { Logger log; External external; Box first(Box[] x){return x[0];} void put(Box b,String p){b.setPhone(p);} void relayPut(Box b,String p){put(b,p);} void noop(Box b){} void relayNoop(Box b){noop(b);} void converging(Box b,String p,boolean f){if(f){b.setPhone(null);b.setPhone(p);}else b.setPhone(p);} boolean mark(Box b,String p){b.setPhone(p);return true;} boolean clear(Box b,String p){b.setPhone(null);return false;} boolean writeFalse(Box b,String p){b.setPhone(p);return false;} boolean relay(Box b,String p){return mark(b,p);} Box writeReturn(Box b,String p){b.setPhone(p);return b;} void putSlot(Box[] x,String p){x[0].setPhone(p);} void replace(Box[] x,Box b){x[0]=b;} void replace(String p,boolean flag){} void choose(Box b,String p,boolean c){if(c)b.setPhone(p);} void same(Box b,String p,boolean c){if(c)b.setPhone(p);else b.setPhone(p);} static class NestedBox {String phone; void set(String p){phone=p;} String get(){return phone;}} static class Holder {private NestedBox box; Holder(NestedBox b){box=b;}} NestedBox pick(Holder h){return h.box;} ";
            String[][] cases={
                {"shortAnd","Box a=new Box();if(flag&&mark(a,phoneNo))log.info(a.getPhone());","phoneNo"},
                {"shortAndFalse","Box a=new Box();if(false&&mark(a,phoneNo)){}log.info(a.getPhone());",""},
                {"shortOrTrue","Box a=new Box();if(true||mark(a,phoneNo)){}log.info(a.getPhone());",""},
                {"shortOrFalse","Box a=new Box();if(false||mark(a,phoneNo))log.info(a.getPhone());","phoneNo"},
                {"falseReturnEffect","Box a=new Box();if(writeFalse(a,phoneNo)){}else log.info(a.getPhone());","phoneNo"},
                {"falseReturnNoBody","Box a=new Box();if(writeFalse(a,phoneNo))log.info(a.getPhone());",""},
                {"negatedCall","Box a=new Box();if(!writeFalse(a,phoneNo))log.info(a.getPhone());","phoneNo"},
                {"callTernary","Box a=new Box();String x=mark(a,phoneNo)?a.getPhone():null;log.info(x);","phoneNo"},
                {"callSelector","Box a=new Box();String x=switch(mark(a,phoneNo)?1:2){case 1->a.getPhone();default->null;};log.info(x);","phoneNo"},
                {"callLoopExit","Box a=new Box();while(writeFalse(a,phoneNo)){}log.info(a.getPhone());","phoneNo"},
                {"callLoopBreak","Box a=new Box();while(mark(a,phoneNo)){break;}log.info(a.getPhone());","phoneNo"},
                {"callNested","Box a=new Box();if(relay(a,phoneNo))log.info(a.getPhone());","phoneNo"},
                {"callOrder","Box a=new Box();if(mark(a,phoneNo)&&clear(a,phoneNo)){}log.info(a.getPhone());",""},
                {"returnAlias","Box a=new Box();Box[] x={a};Box b=first(x);b.setPhone(phoneNo);log.info(a.getPhone());","phoneNo"},
                {"switchAlias","Box a=new Box();Box b=new Box();Box c=switch(flag?1:2){case 1->a;default->b;};c.setPhone(phoneNo);log.info(a.getPhone());","phoneNo"},
                {"switchOther","Box a=new Box();Box b=new Box();Box c=switch(flag?1:2){case 1->a;default->b;};c.setPhone(phoneNo);if(flag)log.info(b.getPhone());",""},
                {"returnedField","NestedBox a=new NestedBox();Holder h=new Holder(a);pick(h).set(phoneNo);log.info(a.get());","phoneNo"},
                {"otherField","NestedBox a=new NestedBox();NestedBox b=new NestedBox();Holder h=new Holder(a);pick(h).set(phoneNo);log.info(b.get());",""},
                {"nestedSetter","Box a=new Box();relayPut(a,phoneNo);log.info(a.getPhone());","phoneNo"},
                {"nestedNoop","Box a=new Box();a.setPhone(phoneNo);relayNoop(a);log.info(a.getPhone());","phoneNo"},
                {"converging","Box a=new Box();converging(a,phoneNo,flag);log.info(a.getPhone());","phoneNo"},
                {"setter","Box a=new Box();put(a,phoneNo);log.info(a.getPhone());","phoneNo"},
                {"writeReturn","Box a=new Box();Box b=writeReturn(a,phoneNo);put(b,phoneNo);log.info(a.getPhone());","phoneNo"},
                {"slotSetter","Box a=new Box();Box[] x={a};putSlot(x,phoneNo);log.info(a.getPhone());","phoneNo"},
                {"replace","Box a=new Box();a.setPhone(phoneNo);Box b=new Box();Box[] x={a};replace(x,b);log.info(x[0].getPhone());",""},
                {"replacePositive","Box a=new Box();Box b=new Box();b.setPhone(phoneNo);Box[] x={a};replace(x,b);log.info(x[0].getPhone());","phoneNo"},
                {"other","Box a=new Box();Box b=new Box();Box[] x={a,b};first(x).setPhone(phoneNo);log.info(b.getPhone());",""},
                {"clear","Box a=new Box();Box[] x={a};Box b=first(x);b.setPhone(phoneNo);a.setPhone(null);log.info(b.getPhone());",""},
                {"external","Box a=new Box();a.setPhone(phoneNo);Box[] x={a};external.change(x);log.info(a.getPhone());",""},
                {"definiteBranch","Box a=new Box();same(a,phoneNo,flag);log.info(a.getPhone());","phoneNo"},
                {"uncertainBranch","Box a=new Box();choose(a,phoneNo,flag);log.info(a.getPhone());","phoneNo"},
            };
            StringBuilder java=new StringBuilder(prefix);for(String[] c:cases)java.append("@GetMapping(\"/").append(c[0]).append("\") void ").append(c[0]).append("(@RequestParam String phoneNo,@RequestParam boolean flag){").append(c[1]).append('}');java.append(" @GetMapping(\"/ping\") String ping(){return \"ok\";} } class Box {String phone;void setPhone(String s){phone=s;}String getPhone(){return phone;}} interface External{void change(Box[] x);} ");
            Files.write(root.resolve("Api.java"),java.toString().getBytes(StandardCharsets.UTF_8));
            Files.write(root.resolve("Plain.java"),("class Plain {int plus(int n){return n+1;} int branch(boolean b){if(b)return 1;return 2;} long widen(int a){long n=a;return n*2;} int ratio(int n){return 1/n;} int unknown(){return missing();} int mismatch(boolean b){return b;} }").getBytes(StandardCharsets.UTF_8));
            JavaSourceAnalyzer.Result result=new JavaSourceAnalyzer().analyze(new SourceScanner().scan(root),null);
            Map<String,JavaSourceAnalyzer.Row> rows=new HashMap<>();for(JavaSourceAnalyzer.Row r:result.rows)if(r.get("ROW_TYPE").equals("API"))rows.put(r.get("PATH"),r);
            for(String[] c:cases){Set<String> expected=c[2].isEmpty()?Collections.emptySet():Collections.singleton(c[2]);check(rows.containsKey("/"+c[0]),c[0]+" route");check(logs(rows.get("/"+c[0])).equals(expected),c[0]+" actual="+logs(rows.get("/"+c[0])));}
            check(rows.get("/uncertainBranch").flowFacts.stream().filter(f->f.destination.equals("로그 인자")).allMatch(f->f.condition.contains("TRUE")&&!f.condition.contains("FALSE")),"conditional write only reaches true path");
            Map<String,String> names=new HashMap<>();result.symbols().forEach(f->names.put(f.id,f.name));Map<String,BodyCoverageFact> facts=new HashMap<>();for(BodyCoverageFact f:result.bodyCoverage()){check(names.containsKey(f.symbolId),"linked coverage declaration");facts.put(names.get(f.symbolId),f);}
            for(String name:Arrays.asList("plus","branch","widen","ratio"))check(facts.get(name).body==BodyCoverageFact.State.RESOLVED&&facts.get(name).declaration==BodyCoverageFact.State.RESOLVED,name+" proof");
            for(String name:Arrays.asList("unknown","mismatch"))check(facts.get(name).body==BodyCoverageFact.State.UNRESOLVED,name+" incomplete proof");
            check(facts.get("ping").body==BodyCoverageFact.State.RESOLVED&&facts.get("ping").declaration==BodyCoverageFact.State.RESOLVED
                    &&result.diagnostics.stream().anyMatch(d->d.code.equals("JAVA_FRAMEWORK_EFFECT_UNRESOLVED")&&d.path.equals("Api.java")),
                    "resolved Java body and declaration leave framework effects independently unresolved");
            try{result.bodyCoverage().clear();throw new AssertionError("mutable coverage");}catch(UnsupportedOperationException expected){checks++;}
        }finally{try(java.util.stream.Stream<Path> walk=Files.walk(root)){for(Path p:walk.sorted(Comparator.reverseOrder()).toArray(Path[]::new))Files.deleteIfExists(p);}}
        System.out.println("Call effect and body coverage checks: "+checks+" passed");
    }
}
