package io.javaapplicationanalyzer;

import io.javaapplicationanalyzer.analysis.JavaSourceAnalyzer;
import io.javaapplicationanalyzer.analysis.JavaSourceAnalyzer.Row;
import io.javaapplicationanalyzer.discovery.SourceScanner;
import java.nio.charset.StandardCharsets;
import java.nio.file.*;
import java.util.*;

/** 호출 수신자 범위, 표준 API 동명 오탐 및 문자열 결합의 정답·음성·경계 검사. */
public final class ScopeAndExpressionTest {
    private static int checks;
    private static void check(boolean condition,String label){if(!condition)throw new AssertionError(label);checks++;}
    private static void write(Path root,String name,String source)throws Exception{Files.write(root.resolve(name),source.getBytes(StandardCharsets.UTF_8));}
    public static void main(String[] args)throws Exception{
        Path root=Files.createTempDirectory("jaa-scope-expression").toRealPath();
        try{
            write(root,"Api.java","package demo; import org.springframework.web.bind.annotation.*; import org.springframework.jdbc.core.JdbcTemplate; import java.security.MessageDigest; import javax.xml.parsers.DocumentBuilderFactory; "
                +"@RestController class Api { Risk worker; JdbcTemplate jdbc; "
                +"@GetMapping(\"/local\") void local(){Safe worker=new Safe();worker.run();} "
                +"@GetMapping(\"/this\") void field(){Safe worker=new Safe();this.worker.run();} "
                +"@GetMapping(\"/param\") void param(Safe worker){worker.run();} "
                +"@GetMapping(\"/static\") void stat(){Risk.work();} "
                +"@GetMapping(\"/branch\") void branch(){if(true){Safe worker=new Safe();worker.run();}} "
                +"@GetMapping(\"/concat\") Object concat(@RequestParam String id){return jdbc.queryForList(\"SELECT X FROM T WHERE ID = '\"+id+\"'\");} "
                +"@GetMapping(\"/localconcat\") Object localconcat(@RequestParam long id){String sql=\"SELECT X FROM T WHERE ID = \"+id;return jdbc.queryForList(sql);} "
                +"@GetMapping(\"/bound\") Object bound(@RequestParam String id){return jdbc.queryForList(\"SELECT X FROM T WHERE ID = ?\",id);} "
                +"@GetMapping(\"/mixed\") Object mixed(@RequestParam int a,@RequestParam int b){return jdbc.queryForList(\"SELECT \"+(a+b));} "
                +"@GetMapping(\"/xml\") void xml(DocumentBuilderFactory f){f.setFeature(\"http://xml.org/sax/features/external-general-entities\",true);} "
                +"@GetMapping(\"/xmlfake\") void xmlfake(Fake f){f.setFeature(\"http://xml.org/sax/features/external-general-entities\",true);} "
                +"@GetMapping(\"/shadow\") void shadow(Fake MessageDigest){MessageDigest.getInstance(\"MD5\");} "
                +"@GetMapping(\"/lambda\") void lambda(){Runnable r=()->worker.run();} } "
                +"class Safe {void run(){}} class Risk {void run(){MessageDigest.getInstance(\"MD5\");} static void work(){MessageDigest.getInstance(\"SHA-1\");}} class Fake {void setFeature(String a,boolean b){} void getInstance(String a){}} ");
            write(root,"FakeRuntime.java","package fake; import org.springframework.web.bind.annotation.*; @RestController class Api { @GetMapping(\"/fake-runtime\") void run(@RequestParam String cmd){Runtime.getRuntime().exec(cmd);new ProcessBuilder(cmd);} } class Runtime {static Runtime getRuntime(){return null;} void exec(String s){}} class ProcessBuilder {ProcessBuilder(String s){}} ");
            write(root,"RealRuntime.java","package actual; import org.springframework.web.bind.annotation.*; @RestController class Api { @GetMapping(\"/real-runtime\") void run(@RequestParam String cmd){Runtime.getRuntime().exec(cmd);new ProcessBuilder(cmd);} }");
            write(root,"Routes.java","package paths; import org.springframework.web.bind.annotation.*; @RestController class Routes { @GetMapping({\"/repeat\",\"repeat\"}) String repeat(){return null;} @GetMapping(\"/slash/\") String slash(){return null;} @GetMapping(\"/slash\") String noSlash(){return null;} @GetMapping(\"/conflicting\") String first(){return null;} @GetMapping(\"/conflicting\") String second(){return null;} @RequestMapping(\"/any\") String any(){return null;} @GetMapping(\"/any\") String anyGet(){return null;} }");
            JavaSourceAnalyzer.Result result=new JavaSourceAnalyzer().analyze(new SourceScanner().scan(root),"http://localhost:8080");
            Map<String,Row> rows=new HashMap<>();for(Row row:result.rows)if(row.get("ROW_TYPE").equals("API"))rows.put(row.get("PATH"),row);
            check(result.failed==0&&rows.size()==20,"source parsed, all routes");
            check(rows.get("/local").get("CALL_PATH").contains("demo.Safe.run"),"local declared receiver");
            check(!rows.get("/local").get("ISSUES").contains("WEAK_DIGEST"),"local shadows field");
            check(rows.get("/this").get("ISSUES").contains("WEAK_DIGEST"),"explicit this field");
            check(rows.get("/param").get("CALL_PATH").contains("demo.Safe.run"),"parameter receiver");
            check(!rows.get("/param").get("ISSUES").contains("WEAK_DIGEST"),"parameter shadows field");
            check(rows.get("/static").get("ISSUES").contains("WEAK_DIGEST"),"static receiver");
            check(!rows.get("/branch").get("ISSUES").contains("WEAK_DIGEST"),"nested local not linked to field");
            check(!rows.get("/lambda").get("ISSUES").contains("WEAK_DIGEST"),"deferred lambda not connected");
            check(rows.get("/concat").get("ISSUES").contains("SQL_INPUT"),"inline SQL concatenation");
            check(rows.get("/concat").get("DATA_FLOW").contains("문자열 결합"),"concat evidence");
            check(!rows.get("/concat").get("DATA_FLOW").contains("SELECT X"),"literal not exported");
            check(rows.get("/localconcat").get("ISSUES").contains("SQL_INPUT"),"scalar concatenation via local");
            check(!rows.get("/bound").get("ISSUES").contains("SQL_INPUT"),"bound SQL not flagged");
            check(!rows.get("/mixed").get("ISSUES").contains("SQL_INPUT"),"arithmetic not inferred");
            check(rows.get("/xml").get("ISSUES").contains("XML_EXTERNAL"),"actual XML factory");
            check(!rows.get("/xmlfake").get("ISSUES").contains("XML_EXTERNAL"),"fake XML method");
            check(!rows.get("/shadow").get("ISSUES").contains("WEAK_DIGEST"),"fake digest receiver");
            check(!rows.get("/fake-runtime").get("ISSUES").contains("COMMAND_"),"fake runtime and builder");
            check(rows.get("/real-runtime").get("ISSUES").contains("COMMAND_INPUT")&&rows.get("/real-runtime").get("ISSUES").contains("COMMAND_EXEC"),"actual runtime and builder");
            check(result.rows.stream().filter(r->r.get("PATH").equals("/repeat")).count()==1,"equivalent path declaration deduplicated");
            check(rows.containsKey("/slash/")&&rows.containsKey("/slash"),"trailing slash preserved");
            check(rows.get("/slash/").get("CALL_URL").endsWith("/slash/"),"URL preserves trailing slash");
            check(result.rows.stream().filter(r->r.get("PATH").equals("/conflicting")).count()==2,"conflicting declarations preserved");
            check(result.rows.stream().filter(r->r.get("PATH").equals("/conflicting")||r.get("PATH").equals("/any")).allMatch(r->r.get("CURL").isEmpty()&&r.get("POSTMAN_ID").isEmpty()&&r.get("CALL_READY").contains("충돌")),"ambiguous requests blocked");
            check(result.requests.stream().noneMatch(r->r.url.value.endsWith("/conflicting")||r.url.value.endsWith("/any")),"ambiguous collection requests absent");
            // 상속 선언·오버라이드·부모 호출 및 finally의 실제 반환 원천을 교차 검증한다.
            write(root,"Inherited.java","package inherited; import org.springframework.web.bind.annotation.*; @RestController class Routes { Child child; "
                +"@GetMapping(\"/inherited\") String inherited(@RequestParam String phoneNo){return child.echo(phoneNo);} "
                +"@GetMapping(\"/overridden\") String overridden(@RequestParam String phoneNo){return child.mask(phoneNo);} "
                +"@GetMapping(\"/parent-overload\") String overload(@RequestParam String phoneNo){return child.select(phoneNo);} "
                +"@GetMapping(\"/super-call\") String explicit(@RequestParam String phoneNo){return child.explicit(phoneNo);} "
                +"@GetMapping(\"/finally-replace\") String replace(@RequestParam String phoneNo){try{return phoneNo;}finally{return \"fixed\";}} "
                +"@GetMapping(\"/finally-preserve\") String preserve(@RequestParam String phoneNo){try{return phoneNo;}finally{phoneNo=\"fixed\";}} "
                +"@GetMapping(\"/finally-throws\") String abort(@RequestParam String phoneNo){try{return phoneNo;}finally{throw new IllegalStateException();}} "
                +"@GetMapping(\"/finally-branch\") String branch(@RequestParam String phoneNo,@RequestParam boolean flag){try{return phoneNo;}finally{if(flag)return \"fixed\";}} "
                +"@GetMapping(\"/finally-after\") String after(@RequestParam String phoneNo){String value=\"fixed\";try{value=\"fixed\";}finally{value=phoneNo;}return value;} } "
                +"class Parent {public String echo(String value){return value;} public String mask(String value){return value;} public String select(String value){return value;}} "
                +"class Child extends Parent {public String mask(String value){return \"fixed\";} public String select(int value){return \"fixed\";} public String explicit(String value){return super.echo(value);}}");
            JavaSourceAnalyzer.Result inherited=new JavaSourceAnalyzer().analyze(new SourceScanner().scan(root),"http://localhost:8080");
            Map<String,Row> extended=new HashMap<>();for(Row row:inherited.rows)if(row.get("ROW_TYPE").equals("API"))extended.put(row.get("PATH"),row);
            check(inherited.failed==0,"inheritance and finally fixture parse");
            check(extended.get("/inherited").get("RES_PI").equals("Y"),"inherited scalar return source");
            check(extended.get("/inherited").callFacts.stream().anyMatch(e->e.callee.contains("Parent")&&e.callee.contains("echo")),"typed parent call edge");
            check(!extended.get("/overridden").get("RES_PI").equals("Y"),"override shadows parent source");
            check(extended.get("/overridden").callFacts.stream().noneMatch(e->e.callee.contains("Parent")&&e.callee.contains("mask")),"shadowed parent edge absent");
            check(extended.get("/parent-overload").get("RES_PI").equals("Y"),"parent overload selected by exact type");
            check(extended.get("/super-call").get("RES_PI").equals("Y"),"explicit super return propagation");
            check(!extended.get("/finally-replace").get("RES_PI").equals("Y"),"finally replaces return");
            check(extended.get("/finally-preserve").get("RES_PI").equals("Y"),"evaluated immutable return preserved");
            check(!extended.get("/finally-throws").get("RES_PI").equals("Y"),"throw cancels pending return");
            check(extended.get("/finally-branch").get("RES_PI").equals("Y"),"finally condition preserves possible return");
            check(extended.get("/finally-after").get("RES_PI").equals("Y"),"normal exit sees finally assignment");
            System.out.println("Scope and expression checks: "+checks+" passed");
        }finally{try(java.util.stream.Stream<Path> walk=Files.walk(root)){for(Path p:walk.sorted(Comparator.reverseOrder()).toArray(Path[]::new))Files.deleteIfExists(p);}}
    }
}
