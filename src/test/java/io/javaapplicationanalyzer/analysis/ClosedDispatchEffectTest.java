package io.javaapplicationanalyzer.analysis;

import io.javaapplicationanalyzer.discovery.SourceScanner;
import java.nio.file.*;
import java.nio.charset.StandardCharsets;
import java.util.*;

/** End-to-end tests of the sealed candidate census and effect publication. */
public final class ClosedDispatchEffectTest {
    private static int checks;
    private static void check(boolean ok,String message){if(!ok)throw new AssertionError(message);checks++;}
    public static void main(String[] args)throws Exception{
        Path root=Files.createTempDirectory("jaa-closed-dispatch-");
        try{
            String[][] cases={
                {"agree","sealed interface Contract permits One, Two","final class One","final class Two","b.setPhone(p);","b.setPhone(p);","true","false"},
                {"conflict","sealed interface Contract permits One, Two","final class One","final class Two","b.setPhone(p);","b.setPhone(null);","true","true"},
                {"open","sealed interface Contract permits One, Two","non-sealed class One","final class Two","b.setPhone(p);","b.setPhone(p);","false","true"},
                {"missing","sealed interface Contract permits One, Two, Missing","final class One","final class Two","b.setPhone(p);","b.setPhone(p);","false","true"},
                {"implicit","sealed interface Contract","final class One","final class Two","b.setPhone(p);","b.setPhone(p);","false","true"},
                {"untouched","sealed interface Contract permits One, Two","final class One","final class Two","b.setPhone(p);","","true","true"},
                {"external","sealed interface Contract permits One, Two","final class One","final class Two","b.setPhone(p);","external(b);","false","true"}
            };
            for(String[] c:cases){
                String source="import org.springframework.web.bind.annotation.*; import org.slf4j.Logger; "
                    +"@RestController class Api {Logger log; Contract contract; @GetMapping(\"/test\") void api(@RequestParam String phoneNo){Box b=new Box();contract.write(b,phoneNo);log.info(b.getPhone());}} "
                    +"class Box{String phone;void setPhone(String p){phone=p;}String getPhone(){return phone;}} "
                    +c[1]+"{void write(Box b,String p);}"+c[2]+" implements Contract{public void write(Box b,String p){"+c[4]+"}}"
                    +c[3]+" implements Contract{public void write(Box b,String p){"+c[5]+"}}";
                Files.write(root.resolve("Api.java"),source.getBytes(StandardCharsets.UTF_8));
                JavaSourceAnalyzer.Result result=new JavaSourceAnalyzer().analyze(new SourceScanner().scan(root),null);
                JavaSourceAnalyzer.Row row=result.rows.stream().filter(r->r.get("PATH").equals("/test")).findFirst().orElseThrow(AssertionError::new);
                boolean log=row.flowFacts.stream().anyMatch(f->f.destination.equals("로그 인자")&&f.source.equals("phoneNo"));
                check(log==Boolean.parseBoolean(c[6]),c[0]+" log="+log+" diagnostics="+row.get("DIAGNOSTICS"));
                if(c[0].equals("conflict")||c[0].equals("untouched"))
                    check(row.flowFacts.stream().filter(f->f.destination.equals("로그 인자")&&f.source.equals("phoneNo")).count()==1,
                            c[0]+" only the writing candidate carries the request origin");
                check(row.get("DIAGNOSTICS").contains("다형 호출 효과 미해결")==Boolean.parseBoolean(c[7]),c[0]+" diagnostics="+row.get("DIAGNOSTICS"));
                check(row.get("CALL_PATH").contains("오버라이딩 후보"),c[0]+" candidate evidence");
            }
        }finally{try(java.util.stream.Stream<Path> walk=Files.walk(root)){for(Path p:walk.sorted(Comparator.reverseOrder()).toArray(Path[]::new))Files.deleteIfExists(p);}}
        System.out.println("Closed dispatch effect checks: "+checks+" passed");
    }
}
