package io.javaapplicationanalyzer.analysis;

import io.javaapplicationanalyzer.discovery.SourceScanner;
import java.nio.file.*;
import java.nio.charset.StandardCharsets;
import java.util.*;

/** End-to-end regression for the shared value-switch scheduler and colon yield. */
public final class ValueSwitchRegionTest {
    private static int checks;
    private static void check(boolean ok,String label){if(!ok)throw new AssertionError(label);checks++;}
    public static void main(String[] args)throws Exception{
        Path root=Files.createTempDirectory("jaa-value-switch");
        try{
            String[] cases={
                "switch(1){case 1:yield phoneNo;default:yield \"fixed\";}",
                "switch(2){case 1:yield phoneNo;default:yield \"fixed\";}",
                "switch(1){case 1:case 2:yield phoneNo;default:yield \"fixed\";}",
                "switch(1){case 1: phoneNo=\"fixed\";case 2:yield phoneNo;default:yield phoneNo;}",
                "switch(1){case 1:yield switch(2){case 2 -> phoneNo;default -> \"fixed\";};default:yield \"fixed\";}",
                "switch(1){case 1 -> {try{yield phoneNo;}finally{phoneNo=\"fixed\";}}default -> \"fixed\";}",
                "switch(1){case 1 -> {try{yield phoneNo;}finally{throw new IllegalStateException();}}default -> \"fixed\";}",
                "switch(1){case 1 -> phoneNo;default -> \"fixed\";}",
                "switch(2){case 1 -> phoneNo;default -> \"fixed\";}"
            };
            boolean[] expected={true,false,true,false,true,true,false,true,false};
            StringBuilder source=new StringBuilder("import org.springframework.web.bind.annotation.*;import org.slf4j.Logger;@RestController class Api{Logger log;");
            for(int i=0;i<cases.length;i++)source.append("@GetMapping(\"/s").append(i).append("\") void f").append(i).append("(@RequestParam String phoneNo){String result=").append(cases[i]).append(";log.info(result);}");
            source.append('}');Path file=root.resolve("Api.java");Files.write(file,source.toString().getBytes(StandardCharsets.UTF_8));
            JavaSourceAnalyzer.Result result=new JavaSourceAnalyzer().analyze(new SourceScanner().scan(root),null);
            Map<String,JavaSourceAnalyzer.Row> rows=new HashMap<>();for(JavaSourceAnalyzer.Row row:result.rows)if(row.get("ROW_TYPE").equals("API"))rows.put(row.get("PATH"),row);
            check(result.failed==0&&rows.size()==cases.length,"fixture routes");
            for(int i=0;i<cases.length;i++){
                JavaSourceAnalyzer.Row row=rows.get("/s"+i);
                boolean actual=row.flowFacts.stream().anyMatch(f->f.source.equals("phoneNo")&&f.destination.equals("로그 인자"));
                check(actual==expected[i],"switch "+i+" expected="+expected[i]+" actual="+actual+" diagnostics="+row.get("DIAGNOSTICS"));
            }
            check(Arrays.equals(Files.readAllBytes(file),source.toString().getBytes(StandardCharsets.UTF_8)),"source unchanged");
        }finally{try(java.util.stream.Stream<Path> paths=Files.walk(root)){for(Path p:paths.sorted(Comparator.reverseOrder()).toArray(Path[]::new))Files.deleteIfExists(p);}}
        System.out.println("Value switch region checks: "+checks+" passed");
    }
}
