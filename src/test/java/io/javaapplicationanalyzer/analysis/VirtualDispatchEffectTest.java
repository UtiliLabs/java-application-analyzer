package io.javaapplicationanalyzer.analysis;
import io.javaapplicationanalyzer.discovery.SourceScanner;
import java.nio.file.*;
import java.nio.charset.StandardCharsets;
import java.util.*;

/** Distinguish the known static declaration from a unique execution target. */
public final class VirtualDispatchEffectTest {
    private static int checks;
    private static void check(boolean ok,String reason){if(!ok)throw new AssertionError(reason);checks++;}
    private static boolean log(JavaSourceAnalyzer.Row row){return row.flowFacts.stream().anyMatch(f->f.destination.equals("로그 인자")&&f.source.equals("phoneNo"));}
    public static void main(String[] args)throws Exception{
        Path root=Files.createTempDirectory("jaa-virtual-dispatch-");
        try{
            String[][] cases={
                {"dynamic","writer.write(b,phoneNo);","false","true"},
                {"exact","Writer w=new Writer();w.write(b,phoneNo);","true","false"},
                {"fixed","writer.fixed(b,phoneNo);","true","false"},
                {"staticCall","Writer.direct(b,phoneNo);","true","false"},
                {"overload","other.write(b,phoneNo);","true","false"},
                {"clear","writer.clear(b,phoneNo);","false","true"}
            };
            StringBuilder source=new StringBuilder("import org.springframework.web.bind.annotation.*; import org.slf4j.Logger; @RestController class Api { Logger log; Writer writer; Other other; InspectWriter inspector;");
            for(String[] c:cases)source.append("@GetMapping(\"/").append(c[0]).append("\") void ").append(c[0]).append("(@RequestParam String phoneNo){Box b=new Box();").append(c[1]).append("log.info(b.getPhone());}");
            for(String entry:Arrays.asList("inspect","inspectAgain"))source.append("@GetMapping(\"/").append(entry).append("\") void ").append(entry).append("(@RequestParam String phoneNo,@RequestParam String email){Box b=new Box();inspector.inspect(b,phoneNo,email);log.info(b.getPhone());}");
            source.append("AbstractWriter abstractWriter; Contract contract; @GetMapping(\"/abstract\") void abstractCall(@RequestParam String phoneNo,@RequestParam String email){Box b=new Box();abstractWriter.write(b,phoneNo,email);log.info(b.getPhone());} @GetMapping(\"/interface\") void interfaceCall(@RequestParam String phoneNo,@RequestParam String email){Box b=new Box();contract.write(b,phoneNo,email);log.info(b.getPhone());}");
            source.append("} class Box {String phone;void setPhone(String p){phone=p;}String getPhone(){return phone;}} class Writer {void write(Box b,String p){b.setPhone(p);} void clear(Box b,String p){b.setPhone(null);} final void fixed(Box b,String p){b.setPhone(p);} static void direct(Box b,String p){b.setPhone(p);}} class Child extends Writer {void write(Box b,String p){b.setPhone(null);} void clear(Box b,String p){b.setPhone(p);}} class Other {void write(Box b,String p){b.setPhone(p);}} class OtherChild extends Other {void write(Box b,int p){b.setPhone(null);}} class InspectWriter {Logger log;void inspect(Box b,String p,String e){b.setPhone(p);log.info(b.getPhone());}} class InspectChild extends InspectWriter {Logger log;void inspect(Box b,String p,String e){log.info(b.getPhone());log.info(e);}}");
            source.append(" abstract class AbstractWriter {abstract void write(Box b,String p,String e);} class AbstractOne extends AbstractWriter {Logger log;void write(Box b,String p,String e){b.setPhone(p);log.info(b.getPhone());}} class AbstractTwo extends AbstractWriter {Logger log;void write(Box b,String p,String e){log.info(b.getPhone());log.info(e);}} interface Contract {void write(Box b,String p,String e);} class ContractOne implements Contract {Logger log;public void write(Box b,String p,String e){b.setPhone(p);log.info(b.getPhone());}} class ContractTwo implements Contract {Logger log;public void write(Box b,String p,String e){log.info(b.getPhone());log.info(e);}}");
            source.append(" class InheritedBase {Logger log;public void write(Box b,String p,String e){log.info(p);}} class InheritedOne extends InheritedBase implements InheritedContract {} class InheritedTwo extends InheritedBase implements InheritedContract {} interface InheritedContract {void write(Box b,String p,String e);}");
            source.append(" interface DefaultContract {default void write(Box b,String p,String e){b.setPhone(e);}} class DefaultInherited extends InheritedBase implements DefaultContract {} interface OwnContract {void write(Box b,String p,String e);} class OwnOverride extends InheritedBase implements OwnContract {Logger log;public void write(Box b,String p,String e){log.info(e);}}");
            int endpoint=source.indexOf("} class Box");source.insert(endpoint,"InheritedContract inherited; @GetMapping(\"/inherited\") void inheritedCall(@RequestParam String phoneNo,@RequestParam String email){Box b=new Box();inherited.write(b,phoneNo,email);log.info(b.getPhone());}");
            source.insert(endpoint,"DefaultContract defaultContract; OwnContract ownContract; @GetMapping(\"/defaultInherited\") void defaultInherited(@RequestParam String phoneNo,@RequestParam String email){Box b=new Box();defaultContract.write(b,phoneNo,email);log.info(b.getPhone());} @GetMapping(\"/ownOverride\") void ownOverride(@RequestParam String phoneNo,@RequestParam String email){Box b=new Box();ownContract.write(b,phoneNo,email);log.info(b.getPhone());}");
            source.append(" interface UnknownContract {default void write(Box b,String p,String e){b.setPhone(p);}} class UnknownInherited extends ExternalBase implements UnknownContract {}");
            source.insert(endpoint,"UnknownContract unknownContract; @GetMapping(\"/unknownInherited\") void unknownInherited(@RequestParam String phoneNo,@RequestParam String email){Box b=new Box();unknownContract.write(b,phoneNo,email);log.info(b.getPhone());}");
            Files.write(root.resolve("Api.java"),source.toString().getBytes(StandardCharsets.UTF_8));
            JavaSourceAnalyzer analyzer=new JavaSourceAnalyzer();
            JavaSourceAnalyzer.Result result=analyzer.analyze(new SourceScanner().scan(root),null);
            Map<String,JavaSourceAnalyzer.Row> rows=new HashMap<>();for(JavaSourceAnalyzer.Row row:result.rows)if(row.get("ROW_TYPE").equals("API"))rows.put(row.get("PATH"),row);
            for(String[] c:cases){JavaSourceAnalyzer.Row row=rows.get("/"+c[0]);check(row!=null,c[0]+" route");check(log(row)==Boolean.parseBoolean(c[2]),c[0]+" log="+log(row));check(row.get("DIAGNOSTICS").contains("다형 호출 효과 미해결")==Boolean.parseBoolean(c[3]),c[0]+" diagnostic="+row.get("DIAGNOSTICS"));if(Boolean.parseBoolean(c[3]))check(row.get("CALL_PATH").contains("오버라이딩 후보"),c[0]+" candidate");}
            JavaSourceAnalyzer.Row inspected=rows.get("/inspect");check(inspected!=null,"inspect route");
            List<JavaSourceAnalyzer.FlowFact> logs=new ArrayList<>();for(JavaSourceAnalyzer.FlowFact f:inspected.flowFacts)if(f.destination.equals("로그 인자"))logs.add(f);
            check(logs.size()==2,"exactly two candidate log facts: "+logs.size());
            check(logs.stream().anyMatch(f->f.source.equals("phoneNo")&&f.condition.contains("다형 호출 후보")&&f.condition.contains("Writer")),"base body log evidence");
            check(logs.stream().anyMatch(f->f.source.equals("email")&&f.condition.contains("다형 호출 후보")&&f.condition.contains("Child")),"override body log evidence");
            check(logs.stream().noneMatch(f->f.source.equals("phoneNo")&&f.condition.contains("Child")),"no sibling heap contamination");
            check(logs.stream().allMatch(f->f.condition.contains("다형 호출 후보")),"no caller effect publication");
            check(inspected.get("DIAGNOSTICS").contains("다형 호출 효과 미해결"),"runtime ambiguity preserved");
            JavaSourceAnalyzer.Row repeated=rows.get("/inspectAgain");check(repeated!=null,"repeat route");
            check(repeated.flowFacts.stream().filter(f->f.destination.equals("로그 인자")).count()==2,"cached candidate enumeration preserves evidence");
            check(repeated.flowFacts.stream().anyMatch(f->f.destination.equals("로그 인자")&&f.source.equals("email")&&f.condition.contains("InspectChild")),"cache retains correct declaration identity");
            for(String[] scenario:new String[][]{{"/abstract","AbstractOne","AbstractTwo"},{"/interface","ContractOne","ContractTwo"}}){
                JavaSourceAnalyzer.Row route=rows.get(scenario[0]);check(route!=null,scenario[0]+" route");
                List<JavaSourceAnalyzer.FlowFact> candidateLogs=new ArrayList<>();for(JavaSourceAnalyzer.FlowFact f:route.flowFacts)if(f.destination.equals("로그 인자"))candidateLogs.add(f);
                check(candidateLogs.size()==2,scenario[0]+" exactly two candidate logs: "+candidateLogs.size());
                check(candidateLogs.stream().anyMatch(f->f.source.equals("phoneNo")&&f.condition.contains(scenario[1])),scenario[0]+" first implementation");
                check(candidateLogs.stream().anyMatch(f->f.source.equals("email")&&f.condition.contains(scenario[2])),scenario[0]+" second implementation");
                check(candidateLogs.stream().noneMatch(f->f.source.equals("phoneNo")&&f.condition.contains(scenario[2])),scenario[0]+" sibling heap isolation");
                check(candidateLogs.stream().allMatch(f->f.condition.contains("다형 호출 후보")),scenario[0]+" no unproven caller effect");
                check(route.get("DIAGNOSTICS").contains("다형 호출 효과 미해결"),scenario[0]+" unresolved dynamic effect");
            }
            JavaSourceAnalyzer.Row inheritedRow=rows.get("/inherited");check(inheritedRow!=null,"inherited route");
            List<JavaSourceAnalyzer.FlowFact> inheritedLogs=new ArrayList<>();for(JavaSourceAnalyzer.FlowFact f:inheritedRow.flowFacts)if(f.destination.equals("로그 인자"))inheritedLogs.add(f);
            check(inheritedLogs.size()==1,"inherited shared implementation analyzed once: "+inheritedLogs.size());
            check(inheritedLogs.get(0).source.equals("phoneNo")&&inheritedLogs.get(0).condition.contains("InheritedBase"),"inherited implementation evidence");
            check(inheritedRow.get("DIAGNOSTICS").contains("다형 호출 효과 미해결"),"inherited effect remains unresolved");
            JavaSourceAnalyzer.Row defaultRow=rows.get("/defaultInherited");check(defaultRow!=null,"default route");
            check(defaultRow.flowFacts.stream().filter(f->f.destination.equals("로그 인자")).count()==1,"default not published to caller");
            check(defaultRow.flowFacts.stream().anyMatch(f->f.destination.equals("로그 인자")&&f.source.equals("phoneNo")&&f.condition.contains("InheritedBase")),"class body overrides default candidate");
            check(defaultRow.get("DIAGNOSTICS").contains("다형 호출 효과 미해결"),"default ambiguity retained");
            JavaSourceAnalyzer.Row ownRow=rows.get("/ownOverride");check(ownRow!=null,"own route");
            check(ownRow.flowFacts.stream().filter(f->f.destination.equals("로그 인자")).count()==1,"own override supersedes inherited implementation");
            check(ownRow.flowFacts.stream().anyMatch(f->f.destination.equals("로그 인자")&&f.source.equals("email")&&f.condition.contains("OwnOverride")),"own override evidence");
            check(ownRow.flowFacts.stream().noneMatch(f->f.destination.equals("로그 인자")&&f.condition.contains("InheritedBase")),"no shadowed inherited evidence");
            JavaSourceAnalyzer.Row unknownRow=rows.get("/unknownInherited");check(unknownRow!=null,"unknown inheritance route");
            check(unknownRow.flowFacts.stream().noneMatch(f->f.destination.equals("로그 인자")),"unknown superclass must not publish default effect");
            check(unknownRow.get("DIAGNOSTICS").contains("다형 호출 효과 미해결"),"unknown superclass unresolved evidence");
            String withoutOverride=source.substring(0,source.indexOf(" class InspectChild extends"))+source.substring(source.indexOf(" abstract class AbstractWriter"));
            Files.write(root.resolve("Api.java"),withoutOverride.getBytes(StandardCharsets.UTF_8));
            JavaSourceAnalyzer.Result next=analyzer.analyze(new SourceScanner().scan(root),null);
            JavaSourceAnalyzer.Row refreshed=next.rows.stream().filter(row->row.get("PATH").equals("/inspect")).findFirst().orElseThrow(AssertionError::new);
            check(!refreshed.get("DIAGNOSTICS").contains("다형 호출 효과 미해결"),"new run has new hierarchy");
            check(refreshed.flowFacts.stream().noneMatch(f->f.condition.contains("InspectChild")),"no stale candidate evidence across runs");

        }finally{try(java.util.stream.Stream<Path> walk=Files.walk(root)){for(Path p:walk.sorted(Comparator.reverseOrder()).toArray(Path[]::new))Files.deleteIfExists(p);}}
        System.out.println("Virtual dispatch effect checks: "+checks+" passed");
    }
}
