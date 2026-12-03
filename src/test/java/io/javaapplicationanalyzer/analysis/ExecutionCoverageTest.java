package io.javaapplicationanalyzer.analysis;
import io.javaapplicationanalyzer.config.Settings;
import io.javaapplicationanalyzer.discovery.SourceScanner;
import io.javaapplicationanalyzer.model.*;
import io.javaapplicationanalyzer.analysis.syntax.ParserAdapter;
import io.javaapplicationanalyzer.analysis.syntax.Syntax.ClassTree;
import io.javaapplicationanalyzer.analysis.syntax.Syntax.MethodTree;
import java.nio.file.*;
import java.nio.charset.StandardCharsets;
import java.util.*;
/** Verify declaration-based denominators against actual producer execution. */
public final class ExecutionCoverageTest {
 private static int checks;
 private static void check(boolean ok,String message){if(!ok)throw new AssertionError(message);checks++;}
 private static void write(Path root,String file,String text)throws Exception{Files.write(root.resolve(file),text.getBytes(StandardCharsets.UTF_8));}
 private static AnalysisPipeline.Result analyze(Path root)throws Exception{Settings s=Settings.load(root,Collections.emptyMap());return AnalysisPipeline.analyze(new SourceScanner().scan(root,s),s);}
 private static AnalysisCoverage.Entry stage(AnalysisSnapshot s,AnalysisCoverage.Stage k){return s.ledger.stages.stream().filter(e->e.stage==k).findFirst().get();}
 private static void entry(AnalysisCoverage.Entry e,AnalysisCoverage.State state,Long expected,long observed,long unresolved){String t=e.stage+" "+e.state+" "+e.expected+" "+e.observed+" "+e.unresolved;check(e.state==state,"state: "+t);check(Objects.equals(e.expected,expected),"expected: "+t);check(e.observed==observed,"observed: "+t);check(e.unresolved==unresolved,"unresolved: "+t);}
 private static final String P="import org.springframework.web.bind.annotation.*;@RestController class Api {";
 private static void directExitWitness()throws Exception{
  ClassTree owner=(ClassTree)ParserAdapter.parse("class T { int f(int n){return n;} void g(){} }").getTypeDecls().get(0);
  MethodTree f=(MethodTree)owner.getMembers().get(0),g=(MethodTree)owner.getMembers().get(1);
  FlowCoverage coverage=new FlowCoverage();coverage.enumerate(f);coverage.enumerate(g);
  coverage.observe(f,MethodExecutionEngine.Evidence.BOUNDED);
  check(!coverage.reconcileNoExternalFlow(f,MethodExecutionEngine.Evidence.UNVISITED),"previous bounded call does not certify a missing direct run");
  check(!coverage.reconcileNoExternalFlow(g,MethodExecutionEngine.Evidence.BOUNDED),"completion cannot certify an unobserved body");
  coverage.unavailable(g,MethodExecutionEngine.Evidence.LIMIT);
  check(coverage.reconcileNoExternalFlow(f,MethodExecutionEngine.Evidence.BOUNDED),"direct exit reconciles independently enumerated body");
  AnalysisCoverage.Entry result=coverage.snapshot(true);
  entry(result,AnalysisCoverage.State.PARTIAL,2L,1,1);
  check(result.reason.equals("FLOW_LIMIT"),"limit without execution recorded separately");
 }
 public static void main(String[] args)throws Exception{
 directExitWitness();
 Path root=Files.createTempDirectory("jaa-execution-coverage-");
 try{
 write(root,"A.java","class A {static int id(int x){return x;} static int run(int s){return id(s);} }");
 AnalysisSnapshot local=analyze(root).snapshot;
 entry(stage(local,AnalysisCoverage.Stage.FLOW),AnalysisCoverage.State.COMPLETE,2L,2,0);
 entry(stage(local,AnalysisCoverage.Stage.CALL),AnalysisCoverage.State.COMPLETE,1L,1,0);
 check(local.ledger.wholeScopeProof(),"resolved scalar call and executed bodies close the scope");
 write(root,"A.java","class A {static long take(long x){return x;} static long chain(int x){return take(x<0?take(-x):take(x));} }");
 check(analyze(root).snapshot.ledger.wholeScopeProof(),"branch, widening and nested call maintain complete proof");
 write(root,"A.java","class A {static int next(int x){return missing(x);} }");
 check(!analyze(root).snapshot.ledger.wholeScopeProof(),"unbound call never receives completion proof");
 write(root,"A.java",P+"@GetMapping(\"/a\") String a(@RequestParam String phoneNo){return phoneNo;} }");
 AnalysisPipeline.Result first=analyze(root);
 entry(stage(first.snapshot,AnalysisCoverage.Stage.FLOW),AnalysisCoverage.State.COMPLETE,1L,1,0);
 entry(stage(first.snapshot,AnalysisCoverage.Stage.SQL),AnalysisCoverage.State.COMPLETE,0L,0,0);
 check(!first.snapshot.ledger.wholeScopeProof(),"bounded execution not entire runtime proof");
 AnalysisSnapshot legacy=AnalysisSnapshot.prepare(first.declarations,first.analysis,Settings.defaults(),java.time.LocalDate.now(java.time.ZoneOffset.UTC));
 check(first.snapshot.coverage.equals(legacy.coverage),"public compatibility projection retains stage proofs");
 write(root,"A.java",P+"@GetMapping(\"/a\") String a(@RequestParam String phoneNo){return echo(phoneNo);} String echo(String s){return s;} void unused(){} }");
 entry(stage(analyze(root).snapshot,AnalysisCoverage.Stage.FLOW),AnalysisCoverage.State.NOT_PROVEN,3L,3,0);
 write(root,"A.java",P+"@GetMapping(\"/a\") String a(@RequestParam String phoneNo){return missing(phoneNo);} }");
 entry(stage(analyze(root).snapshot,AnalysisCoverage.Stage.FLOW),AnalysisCoverage.State.PARTIAL,1L,1,1);
 write(root,"A.java",P+"@GetMapping(\"/a\") String a(@RequestParam String phoneNo){return phoneNo;} @GetMapping(\"/b\") String b(){return \"fixed\";} }");
 entry(stage(analyze(root).snapshot,AnalysisCoverage.Stage.FLOW),AnalysisCoverage.State.COMPLETE,2L,2,0);
 String closed=P+"@GetMapping(\"/a\") String a(){return constant();} private static String constant(){return \"fixed\";} }";
 write(root,"A.java",closed);
 entry(stage(analyze(root).snapshot,AnalysisCoverage.Stage.CALL),AnalysisCoverage.State.COMPLETE,1L,1,0);
 write(root,"A.java",closed.replace("return constant();","return true ? \"fixed\" : constant();"));
 entry(stage(analyze(root).snapshot,AnalysisCoverage.Stage.CALL),AnalysisCoverage.State.NOT_PROVEN,1L,1,0);
 write(root,"A.java",closed.replace("class Api {","class Api { static { int n=0; }"));
 entry(stage(analyze(root).snapshot,AnalysisCoverage.Stage.CALL),AnalysisCoverage.State.NOT_PROVEN,1L,1,0);
 write(root,"A.java",P+"@GetMapping(\"/a\") int a(){return new Counter().value;}} class Counter { Counter(){} int value=one(); private static int one(){return 1;} }");
 AnalysisSnapshot initialized=analyze(root).snapshot;
 entry(stage(initialized,AnalysisCoverage.Stage.CALL),AnalysisCoverage.State.COMPLETE,2L,2,0);
 entry(stage(initialized,AnalysisCoverage.Stage.FLOW),AnalysisCoverage.State.COMPLETE,4L,4,0);
 check(!initialized.ledger.wholeScopeProof(),"resolved initializer and call exits leave framework coverage unresolved");
 write(root,"A.java",P+"@GetMapping(\"/a\") Box a(){return new Box();}} class Box {int value;}");
 entry(stage(analyze(root).snapshot,AnalysisCoverage.Stage.CALL),AnalysisCoverage.State.COMPLETE,1L,1,0);
 write(root,"A.java",P+"@GetMapping(\"/a\") Box a(){return true?null:new Box();}} class Box {int value;}");
 entry(stage(analyze(root).snapshot,AnalysisCoverage.Stage.CALL),AnalysisCoverage.State.NOT_PROVEN,1L,1,0);
 write(root,"A.java",P+"@GetMapping(\"/a\") int a(){return new Counter().value;}} class Counter { int value=one(); private static int one(){return 1;} }");
 AnalysisSnapshot implicit=analyze(root).snapshot;
 entry(stage(implicit,AnalysisCoverage.Stage.CALL),AnalysisCoverage.State.COMPLETE,2L,2,0);
 entry(stage(implicit,AnalysisCoverage.Stage.FLOW),AnalysisCoverage.State.COMPLETE,3L,3,0);
 write(root,"A.java",P+"@GetMapping(\"/a\") int a(){return new Counter().value;}} class Counter extends Parent { Counter(){super();} } class Parent { int value=1; }");
 entry(stage(analyze(root).snapshot,AnalysisCoverage.Stage.CALL),AnalysisCoverage.State.COMPLETE,2L,2,0);
 write(root,"A.java",P+"@GetMapping(\"/a\") int a(){return new Counter().value;}} class Counter extends Missing { int value=1; }");
 entry(stage(analyze(root).snapshot,AnalysisCoverage.Stage.CALL),AnalysisCoverage.State.PARTIAL,1L,1,1);
 StringBuilder oversized=new StringBuilder(P).append("@GetMapping(\"/large\") int large(){");
 for(int i=0;i<1440;i++)oversized.append("int v").append(i).append(";fixed();");
 oversized.append("return 0;} @GetMapping(\"/next\") int next(){return fixed();} private static int fixed(){return 1;} }");
 write(root,"A.java",oversized.toString());
 AnalysisPipeline.Result bounded=analyze(root);
 AnalysisCoverage.Entry callLimit=stage(bounded.snapshot,AnalysisCoverage.Stage.CALL);
 entry(callLimit,AnalysisCoverage.State.PARTIAL,1441L,1,1440);
 check(callLimit.reason.endsWith("_LIMIT")&&stage(bounded.snapshot,AnalysisCoverage.Stage.FLOW).reason.equals("FLOW_LIMIT"),
     "lexical resource cap is distinct from analysis error");
 check(bounded.analysis.rows.stream().anyMatch(row->row.get("PATH").equals("/large")&&row.get("DIAGNOSTICS").contains("상한 초과"))
     &&bounded.analysis.rows.stream().anyMatch(row->row.get("PATH").equals("/next")&&row.get("CALL_PATH").contains("fixed")),
     "the limited entry is retained and the following entry still runs");
 write(root,"A.java",P+"@GetMapping(\"/a\") String a(@RequestParam String phoneNo){return phoneNo;} @GetMapping(\"/b\") String b(){return \"fixed\";} }");
 write(root,"Mapper.xml","<mapper namespace=\"demo.Mapper\"><select id=\"a\">SELECT name FROM customer WHERE id = #{id}</select></mapper>");
 entry(stage(analyze(root).snapshot,AnalysisCoverage.Stage.SQL),AnalysisCoverage.State.NOT_PROVEN,1L,1,0);
 write(root,"Mapper.xml","<mapper namespace=\"demo.Mapper\"><select id=\"a\">SELECT name FROM customer WHERE id = #{id}</select><select id=\"b\">SELECT ${col} FROM customer</select></mapper>");
 entry(stage(analyze(root).snapshot,AnalysisCoverage.Stage.SQL),AnalysisCoverage.State.PARTIAL,2L,2,1);
 write(root,"jaa.yml","schemaVersion: 1\nsecurity:\n  disabledRules: [SQL_UNBOUNDED]\n");
 entry(stage(analyze(root).snapshot,AnalysisCoverage.Stage.SQL),AnalysisCoverage.State.PARTIAL,2L,2,1);
 write(root,"A.java",P+"@GetMapping(\"/a\") String a(@RequestParam String phoneNo){return phoneNo;} class Inner {String deferred(){return \"fixed\";}} }");
 entry(stage(analyze(root).snapshot,AnalysisCoverage.Stage.FLOW),AnalysisCoverage.State.PARTIAL,2L,1,1);
 write(root,"Broken.java","class Broken {");AnalysisSnapshot broken=analyze(root).snapshot;
 check(stage(broken,AnalysisCoverage.Stage.FLOW).expected==null,"parse failure means unknown flow denominator");check(stage(broken,AnalysisCoverage.Stage.SQL).expected==null,"parse failure means unknown SQL denominator");
 }finally{try(java.util.stream.Stream<Path> walk=Files.walk(root)){for(Path p:walk.sorted(Comparator.reverseOrder()).toArray(Path[]::new))Files.deleteIfExists(p);}}
 System.out.println("Execution coverage checks: "+checks+" passed");
 }
}
