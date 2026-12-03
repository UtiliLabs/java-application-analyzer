package io.javaapplicationanalyzer.analysis;

import io.javaapplicationanalyzer.discovery.SourceScanner;
import io.javaapplicationanalyzer.model.*;
import io.javaapplicationanalyzer.config.Settings;
import java.nio.file.*;
import java.util.*;

/** Actual analysis and census must agree on the declaration, not receiver spelling. */
public final class StandardReceiverTest {
    private static int checks;
    private static void check(boolean value,String message){if(!value)throw new AssertionError(message);checks++;}
    public static void main(String[] args)throws Exception{
        Path root=Files.createTempDirectory("jaa-receiver-");
        try{
            String common="import org.springframework.web.bind.annotation.*;import org.slf4j.Logger;import java.util.Base64;";
            EngineScopeTest.write(root,"Real.java","package real;"+common+"@RestController class Api{Logger log;"
                +"@GetMapping(\"/runtime\") void a(@RequestParam String command)throws Exception{Runtime.getRuntime().exec(command);}"
                +"@GetMapping(\"/qualified\") void b(@RequestParam String command)throws Exception{java.lang.Runtime.getRuntime().exec(command);}"
                +"@GetMapping(\"/encode\") void c(@RequestParam String phoneNo){log.info(Base64.getEncoder().encodeToString(phoneNo.getBytes()));}"
                +"@GetMapping(\"/url\") void d(@RequestParam String phoneNo){log.info(java.util.Base64.getUrlEncoder().encodeToString(phoneNo.getBytes()));}"
                +"@GetMapping(\"/mime\") void e(@RequestParam String phoneNo){log.info(Base64.getMimeEncoder().encodeToString(phoneNo.getBytes()));}}" );
            JavaSourceAnalyzer.Result real=new JavaSourceAnalyzer().analyze(new SourceScanner().scan(root),null);
            Map<String,JavaSourceAnalyzer.Row> rows=new HashMap<>();for(JavaSourceAnalyzer.Row row:real.rows)if(row.get("ROW_TYPE").equals("API"))rows.put(row.get("PATH"),row);
            check(real.failed==0&&rows.size()==5,"real routes");
            for(String path:Arrays.asList("/runtime","/qualified"))check(rows.get(path).get("ISSUES").contains("COMMAND_INPUT")&&rows.get(path).get("ISSUES").contains("COMMAND_EXEC"),path+" standard runtime");
            for(String path:Arrays.asList("/encode","/url","/mime"))check(rows.get(path).get("TRANSFORMS").contains("Base64.Encoder.encodeToString"),path+" standard encoder");
            AnalysisSnapshot snap=EngineScopeTest.run(root,Settings.defaults());RuleEvaluationFact command=EngineScopeTest.rule(snap,"COMMAND_INPUT");
            check(Objects.equals(command.expectedSites,2)&&command.evaluatedSites==2&&command.unresolvedSites==0,"runtime census agrees: "+command.expectedSites+"/"+command.evaluatedSites);
            EngineScopeTest.write(root,"Shadow.java","package shadow;"+common+"@RestController class Api{Logger log;"
                +"static class Runtime{static Runtime getRuntime(){return null;}void exec(String s){}}"
                +"static class Base64{static Base64 getEncoder(){return null;}String encodeToString(byte[] b){return \"fixed\";}}"
                +"@GetMapping(\"/member-runtime\") void a(@RequestParam String command){Runtime.getRuntime().exec(command);}"
                +"@GetMapping(\"/member-encoder\") void b(@RequestParam String phoneNo){log.info(Base64.getEncoder().encodeToString(phoneNo.getBytes()));}"
                +"@GetMapping(\"/root-shadow\") void c(@RequestParam String command,FakeRoot java){java.lang.Runtime.getRuntime().exec(command);}"
                +"@GetMapping(\"/root-encoder\") void d(@RequestParam String phoneNo,FakeRoot java){log.info(java.util.Base64.getEncoder().encodeToString(phoneNo.getBytes()));}"
                +"@GetMapping(\"/variable\") void e(@RequestParam String command,Runtime Runtime){Runtime.getRuntime().exec(command);}"
                +"@GetMapping(\"/local\") void f(@RequestParam String command){class Runtime{Runtime getRuntime(){return this;}void exec(String s){}} Runtime local=new Runtime();local.getRuntime().exec(command);}}"
                +"class FakeRoot{FakeLang lang;FakeUtil util;}class FakeLang{Api.Runtime Runtime;}class FakeUtil{Api.Base64 Base64;}" );
            JavaSourceAnalyzer.Result shadow=new JavaSourceAnalyzer().analyze(new SourceScanner().scan(root),null);
            rows.clear();for(JavaSourceAnalyzer.Row row:shadow.rows)if(row.get("ROW_TYPE").equals("API"))rows.put(row.get("PATH"),row);
            check(shadow.failed==0&&rows.size()==11,"all routes");
            for(String path:Arrays.asList("/member-runtime","/root-shadow","/variable","/local"))check(!rows.get(path).get("ISSUES").contains("COMMAND_"),path+" must not be a JDK command");
            for(String path:Arrays.asList("/member-encoder","/root-encoder"))check(!rows.get(path).get("TRANSFORMS").contains("Base64.Encoder.encodeToString"),path+" must not be a JDK encoder");
            check(rows.get("/runtime").get("ISSUES").contains("COMMAND_INPUT"),"real receiver preserved with shadow fixtures");
            System.out.println("Standard receiver checks: "+checks+" passed");
        }finally{try(java.util.stream.Stream<Path> files=Files.walk(root)){for(Path p:files.sorted(Comparator.reverseOrder()).toArray(Path[]::new))Files.deleteIfExists(p);}}
    }
}
