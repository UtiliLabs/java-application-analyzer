package io.javaapplicationanalyzer.analysis;

import io.javaapplicationanalyzer.discovery.SourceScanner;
import java.nio.charset.StandardCharsets;
import java.nio.file.*;
import java.util.*;

/** End-to-end caller heap effects after a structured region's normal exit. */
public final class StructuredCallEffectTest {
    private static int checks;
    private static void check(boolean condition,String message){if(!condition)throw new AssertionError(message);checks++;}
    public static void main(String[] args)throws Exception{
        Map<String,String> cases=new LinkedHashMap<>();
        cases.put("cleanupWrite","Box b=new Box();write(b,phoneNo);log.info(b.getValue());");
        cases.put("cleanupClear","Box b=new Box();b.set(phoneNo);clear(b);log.info(b.getValue());");
        cases.put("cleanupAlias","Box b=new Box();Box alias=b;write(alias,phoneNo);log.info(b.getValue());");
        cases.put("earlyReturn","Box b=new Box();early(b,phoneNo);log.info(b.getValue());");
        cases.put("nestedCleanup","Box b=new Box();nested(b,phoneNo);log.info(b.getValue());");
        cases.put("labelExit","Box b=new Box();label(b,phoneNo);log.info(b.getValue());");
        cases.put("unknownCleanup","Box b=new Box();unknownCleanup(b,phoneNo);log.info(b.getValue());");
        cases.put("exactLoop","Box b=new Box();exactLoop(b,phoneNo);log.info(b.getValue());");
        cases.put("loopClear","Box b=new Box();b.set(phoneNo);loopClear(b);log.info(b.getValue());");
        cases.put("loopContinue","Box b=new Box();loopContinue(b,phoneNo);log.info(b.getValue());");
        cases.put("loopBreak","Box b=new Box();loopBreak(b,phoneNo);log.info(b.getValue());");
        cases.put("once","Box b=new Box();once(b,phoneNo);log.info(b.getValue());");
        cases.put("switchWrite","Box b=new Box();switchWrite(b,phoneNo);log.info(b.getValue());");
        cases.put("switchClear","Box b=new Box();b.set(phoneNo);switchClear(b);log.info(b.getValue());");
        cases.put("unknownLoop","Box b=new Box();unknownLoop(b,phoneNo);log.info(b.getValue());");
        cases.put("catchUnreachable","Box b=new Box();catchUnreachable(b,phoneNo);log.info(b.getValue());");
        cases.put("catchReached","Box b=new Box();b.set(phoneNo);catchReached(b);log.info(b.getValue());");
        cases.put("ctorParameterShadow","Shadow b=new Shadow(phoneNo,null);log.info(b.getValue());");
        cases.put("ctorExplicitField","Explicit b=new Explicit(phoneNo,null);log.info(b.getValue());");
        cases.put("ctorParameterCopy","Copy b=new Copy(phoneNo,null);log.info(b.getValue());");
        cases.put("ctorParameterClear","Clear b=new Clear(phoneNo,null);log.info(b.getValue());");
        cases.put("getterCopy","Box source=new Box();source.set(phoneNo);Box target=new Box();copy(target,source);log.info(target.getValue());");
        cases.put("getterClear","Box source=new Box();Box target=new Box();target.set(phoneNo);copy(target,source);log.info(target.getValue());");
        cases.put("getterUnknown","Box target=new Box();target.set(phoneNo);unknownCopy(target,phoneNo);log.info(target.getValue());");
        cases.put("valueSwitchWrite","Box b=new Box();valueWrite(b,phoneNo);log.info(b.getValue());");
        cases.put("valueSwitchColon","Box b=new Box();valueColon(b,phoneNo);log.info(b.getValue());");
        cases.put("valueSwitchClear","Box b=new Box();b.set(phoneNo);valueClear(b);log.info(b.getValue());");
        cases.put("valueSwitchAgree","Box b=new Box();valueAgree(b,phoneNo,0);log.info(b.getValue());");
        cases.put("valueSwitchConflict","Box b=new Box();valueConflict(b,phoneNo,0);log.info(b.getValue());");
        cases.put("valueSwitchUnknown","Box b=new Box();valueUnknown(b,phoneNo);log.info(b.getValue());");
        cases.put("valueSwitchFinally","Box b=new Box();valueFinally(b,phoneNo);log.info(b.getValue());");
        cases.put("unboundInput","Box b=new Box();b.set(phoneNo);clearFrom(b,unknown.text());b.set(phoneNo);log.info(b.getValue());");
        cases.put("unboundBeforeRewrite","Box b=new Box();b.set(phoneNo);clearFrom(b,unknown.text());log.info(b.getValue());");
        cases.put("literalInput","Box b=new Box();b.set(phoneNo);clearFrom(b,null);b.set(phoneNo);log.info(b.getValue());");
        cases.put("knownNullInput","Box b=new Box();b.set(phoneNo);String v=null;clearFrom(b,v);b.set(phoneNo);log.info(b.getValue());");
        Set<String> expected=new HashSet<>(Arrays.asList("cleanupWrite","cleanupAlias","earlyReturn","nestedCleanup","labelExit","exactLoop","loopContinue","loopBreak","once","switchWrite","catchUnreachable","ctorExplicitField","ctorParameterCopy","getterCopy","valueSwitchWrite","valueSwitchColon","valueSwitchAgree","valueSwitchFinally","unboundInput","literalInput","knownNullInput"));
        Path root=Files.createTempDirectory("jaa-structured-call");
        try{
            StringBuilder src=new StringBuilder("import org.springframework.web.bind.annotation.*;import org.slf4j.Logger;@RestController class Api{Logger log;Unknown unknown;"
                +"void write(Box b,String v){try{}finally{b.set(v);}}"
                +"void clear(Box b){try{}finally{b.set(null);}}"
                +"void early(Box b,String v){try{return;}finally{b.set(v);}}"
                +"void nested(Box b,String v){try{try{b.set(null);}finally{b.set(v);}}finally{}}"
                +"void label(Box b,String v){outer:{try{break outer;}finally{b.set(v);}}}"
                +"void unknownCleanup(Box b,String v){try{b.set(v);}finally{unknown.change(b);}}"
                +"void exactLoop(Box b,String v){for(int i=0;i<3;i++){b.set(v);}}"
                +"void loopClear(Box b){for(int i=0;i<2;i++){b.set(null);}}"
                +"void loopContinue(Box b,String v){for(int i=0;i<2;i++){b.set(v);continue;}}"
                +"void loopBreak(Box b,String v){for(int i=0;i<2;i++){b.set(v);break;}}"
                +"void once(Box b,String v){do{b.set(v);}while(false);}"
                +"void switchWrite(Box b,String v){switch(1){case 1:b.set(v);break;default:b.set(null);}}"
                +"void switchClear(Box b){switch(1){case 1:b.set(null);break;default:break;}}"
                +"void unknownLoop(Box b,String v){while(unknown.next()){b.set(v);}}"
                +"void catchUnreachable(Box b,String v){try{b.set(v);}catch(RuntimeException e){b.set(null);}}"
                +"void catchReached(Box b){try{throw new IllegalArgumentException();}catch(RuntimeException e){b.set(null);}}"
                +"void copy(Box target,Box source){String v=source.getValue();target.set(v);}"
                +"void clearFrom(Box target,String value){target.set(value);}"
                +"void valueWrite(Box b,String v){String r=switch(1){case 1 -> v; default -> null;};b.set(r);}"
                +"void valueColon(Box b,String v){String r=switch(1){case 0:case 1:yield v;default:yield null;};b.set(r);}"
                +"void valueClear(Box b){String r=switch(1){case 1 -> null;default -> null;};b.set(r);}"
                +"void valueAgree(Box b,String v,int k){String r=switch(k){case 1 -> {b.set(v);yield v;} default -> v;};b.set(r);}"
                +"void valueConflict(Box b,String v,int k){String r=switch(k){case 1 -> v; default -> null;};b.set(r);}"
                +"void valueUnknown(Box b,String v){String r=switch(1){case 1 -> {unknown.change(b);yield v;} default -> null;};b.set(r);}"
                +"void valueFinally(Box b,String v){String r=switch(1){case 1 -> {try{yield null;}finally{b.set(v);}} default -> null;};}"
                +"void unknownCopy(Box target,String v){UnknownValue unknown=new UnknownValue();String x=unknown.read();target.set(v);}" );
            for(Map.Entry<String,String> c:cases.entrySet())src.append("@GetMapping(\"/").append(c.getKey()).append("\") void route").append(c.getKey()).append("(@RequestParam String phoneNo){").append(c.getValue()).append("}");
            src.append("}class Box{public String value;void set(String v){value=v;}public String getValue(){return value;}}interface Unknown{void change(Box b);boolean next();String text();}class UnknownValue{String read(){return external();}}class Shadow{String value;Shadow(String source,String value){value=source;}public String getValue(){return value;}}class Explicit{String value;Explicit(String source,String value){this.value=source;}public String getValue(){return value;}}class Copy{String value;Copy(String source,String value){value=source;this.value=value;}public String getValue(){return value;}}class Clear{String value;Clear(String source,String value){source=value;this.value=source;}public String getValue(){return value;}}");
            Path source=root.resolve("Api.java");byte[] original=src.toString().getBytes(StandardCharsets.UTF_8);Files.write(source,original);
            JavaSourceAnalyzer.Result result=new JavaSourceAnalyzer().analyze(new SourceScanner().scan(root),null);
            Map<String,JavaSourceAnalyzer.Row> rows=new HashMap<>();for(JavaSourceAnalyzer.Row row:result.rows)if(row.get("ROW_TYPE").equals("API"))rows.put(row.get("PATH"),row);
            check(result.failed==0&&rows.size()==cases.size(),"all fixture routes");
            for(String c:cases.keySet()){
                boolean actual=rows.get("/"+c).flowFacts.stream().anyMatch(f->f.source.equals("phoneNo")&&f.destination.equals("로그 인자"));
                check(actual==expected.contains(c),c+" actual="+actual);
            }
            check(rows.get("/unboundInput").get("DIAGNOSTICS").contains("복합 객체 변경 가능성"),"unknown input prevents certified heap summary");
            check(Arrays.equals(original,Files.readAllBytes(source)),"source unchanged");
        }finally{try(java.util.stream.Stream<Path> files=Files.walk(root)){for(Path p:files.sorted(Comparator.reverseOrder()).toArray(Path[]::new))Files.deleteIfExists(p);}}
        System.out.println("Structured call effect checks: "+checks+" passed");
    }
}
