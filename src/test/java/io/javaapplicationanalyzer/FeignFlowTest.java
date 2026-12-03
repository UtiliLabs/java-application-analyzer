package io.javaapplicationanalyzer;

import io.javaapplicationanalyzer.analysis.JavaSourceAnalyzer;
import io.javaapplicationanalyzer.analysis.JavaSourceAnalyzer.Row;
import io.javaapplicationanalyzer.discovery.SourceScanner;
import java.nio.charset.StandardCharsets;
import java.nio.file.*;
import java.util.*;

/** 실제 요청 원천과 Feign 선언의 전송 위치, 오연결 및 비밀값 비출력을 검사한다. */
public final class FeignFlowTest {
    private static int checks;
    private static void check(boolean yes,String label){if(!yes)throw new AssertionError(label);checks++;}
    public static void main(String[] args)throws Exception{
        Path root=Files.createTempDirectory("jaa-feign-flow").toRealPath();
        try{
            String code="package sample; import org.springframework.web.bind.annotation.*; import org.springframework.cloud.openfeign.FeignClient; import org.springframework.web.client.RestOperations; import java.util.Base64; "
                +"@RestController class Api { Client client; Worker worker; Custom custom; ParentChild child; Fake fake; RestOperations http; "
                +"@PostMapping(\"/send\") void send(@RequestParam String phoneNo,@RequestParam int customerId,@RequestHeader(\"Authorization\") String token){worker.send(phoneNo,customerId,token);} "
                +"@GetMapping(\"/query\") void query(@RequestParam int creditScore){client.query(creditScore);} "
                +"@PostMapping(\"/cookie\") void cookie(@RequestParam String phoneNo){client.cookie(phoneNo);} "
                +"@PostMapping(\"/fixed\") void fixed(@RequestParam String phoneNo){client.query(1);} "
                +"@PostMapping(\"/ambiguous\") void ambiguous(@RequestParam String phoneNo){client.ambiguous(phoneNo);} "
                +"@PostMapping(\"/badPath\") void badPath(@RequestParam String phoneNo){client.badPath(phoneNo);} "
                +"@PostMapping(\"/dup\") void dup(@RequestParam String phoneNo){client.dup(phoneNo,phoneNo);} "
                +"@PostMapping(\"/implicit\") void implicit(@RequestParam String phoneNo){client.implicit(phoneNo);} "
                +"@PostMapping(\"/custom\") void custom(@RequestParam String phoneNo){custom.send(phoneNo);} "
                +"@PostMapping(\"/inherited\") void inherited(@RequestParam String phoneNo){child.send(phoneNo);} "
                +"@PostMapping(\"/fake\") void fake(@RequestParam String phoneNo){fake.send(phoneNo);} "
                +"@PostMapping(\"/restOps\") void rest(@RequestParam String phoneNo){http.postForObject(\"https://localhost/demo\",phoneNo,String.class);} "
                +"@PostMapping(\"/url\") void url(@RequestParam String phoneNo){http.getForObject(phoneNo,String.class);} "
                +"@PostMapping(\"/aliasConflict\") void conflict(@RequestParam(name=\"creditScore\",value=\"phoneNo\") String value){client.cookie(value);} "
                +"@PostMapping(\"/aliasEmpty\") void empty(@RequestParam(name=\"\",value=\"phoneNo\") String value){client.cookie(value);} "
                +"@PostMapping(\"/secretAlias\") void secret(@RequestParam(\"fixture-user@example.invalid\") String value){client.cookie(value);} "
                +"@PostMapping(\"/encoded\") void encoded(@RequestParam String phoneNo){client.cookie(Base64.getEncoder().encodeToString(phoneNo.getBytes()));} } "
                +"class Worker {Client client; void send(String p,int id,String token){client.send(p,id,token);}} "
                +"@FeignClient(name=\"member\",url=\"https://hidden.example/SECRET-FIXTURE\",path=\"/remote\") interface Client {"
                +"@PostMapping(\"/members/{id}\") String send(@RequestBody String body,@PathVariable(\"id\") int id,@RequestHeader(\"Authorization\") String token); "
                +"@GetMapping(\"/score\") int query(@RequestParam(\"score\") int score); "
                +"@PostMapping(\"/cookie\") void cookie(@CookieValue(\"session\") String value); "
                +"@PostMapping(\"/a\") void ambiguous(@RequestParam(\"a\") String a); @PostMapping(\"/b\") void ambiguous(@RequestParam(\"b\") int b); "
                +"@PostMapping(\"/{x}\") void badPath(@PathVariable(\"y\") String y); "
                +"@PostMapping(\"/dup\") void dup(@RequestHeader(\"X-Test\") String a,@RequestHeader(\"x-test\") String b); "
                +"@PostMapping(\"/implicit\") void implicit(String value); } "
                +"@FeignClient(name=\"custom\",configuration=Conf.class) interface Custom {@PostMapping(\"/send\") void send(@RequestBody String v);} "
                +"class Conf {} interface Parent {} @FeignClient(name=\"child\") interface ParentChild extends Parent {@PostMapping(\"/send\") void send(@RequestBody String v);} "
                +"interface Fake {@PostMapping(\"/send\") void send(@RequestBody String v);}";
            Files.write(root.resolve("Api.java"),code.getBytes(StandardCharsets.UTF_8));
            JavaSourceAnalyzer.Result result=new JavaSourceAnalyzer().analyze(new SourceScanner().scan(root),null);
            Map<String,Row> rows=new HashMap<>();for(Row row:result.rows)if(row.get("ROW_TYPE").equals("API"))rows.put(row.get("PATH"),row);
            check(rows.size()==17,"API count");Row send=rows.get("/send");
            check(send.get("EXT_USED").equals("Y"),"internal service Feign called");
            check(send.get("EXT_PRIV").equals("Y")&&send.get("EXT_CLEAR").equals("U"),"static inclusion, no runtime plaintext claim");
            check(send.get("EXT_OUT").contains("phoneNo / ORIGINAL")&&send.get("EXT_OUT").contains("RequestBody(body)"),"body source");
            check(send.get("EXT_OUT").contains("customerId / ORIGINAL")&&send.get("EXT_OUT").contains("PathVariable(id)"),"path source");
            check(send.get("EXT_OUT").contains("Authorization / ORIGINAL")&&send.get("EXT_OUT").contains("RequestHeader(Authorization)"),"header source");
            check(send.get("EXTERNAL").contains("POST /remote/members/{id}"),"mapping");
            check(send.get("EXT_IN").contains("선언 반환 타입 String"),"return declaration");
            check(send.get("TRANSPORT").contains("HTTPS 주소 선언"),"scheme");
            check(result.rows.stream().noneMatch(r->r.cells.toString().contains("SECRET-FIXTURE")||r.cells.toString().contains("hidden.example")),"URL non-disclosure");
            check(rows.get("/query").get("EXT_OUT").contains("creditScore / ORIGINAL")&&rows.get("/query").get("EXT_OUT").contains("RequestParam(score)"),"query");
            check(rows.get("/cookie").get("EXT_OUT").contains("CookieValue(session)"),"cookie");
            for(String path:Arrays.asList("/fixed","/badPath","/dup","/implicit","/custom","/inherited","/fake"))check(rows.get(path).get("EXT_OUT").isEmpty()&&rows.get(path).get("EXT_PRIV").equals("U"),"negative "+path);
            check(rows.get("/ambiguous").get("EXT_OUT").contains("RequestParam(a)")&&rows.get("/ambiguous").get("EXT_PRIV").equals("Y"),"exact String overload, not int overload");
            check(rows.get("/restOps").get("EXT_PRIV").equals("Y")&&rows.get("/restOps").get("EXT_OUT").contains("HTTP 본문 인자 후보"),"RestOperations parity");
            check(rows.get("/url").get("EXT_PRIV").equals("U")&&rows.get("/url").get("ISSUES").contains("SSRF_DESTINATION"),"URL not payload");
            check(rows.get("/encoded").get("EXT_OUT").contains("ENCODED")&&!rows.get("/encoded").get("EXT_OUT").contains("ENCRYPTED"),"encoding distinction");
            check(rows.get("/aliasConflict").get("EXT_OUT").isEmpty()&&rows.get("/aliasConflict").get("REQ_CREDIT").equals("U")&&rows.get("/aliasConflict").get("POSTMAN_ID").isEmpty(),"conflicting alias no request or classification");
            check(rows.get("/aliasEmpty").get("EXT_OUT").contains("phoneNo / ORIGINAL")&&rows.get("/aliasEmpty").get("REQ_PI").equals("Y"),"empty alias fallback");
            check(rows.get("/secretAlias").get("POSTMAN_ID").isEmpty()&&rows.get("/secretAlias").get("EXT_OUT").isEmpty()&&result.rows.stream().noneMatch(r->r.cells.toString().contains("fixture-user@example.invalid")),"unsafe request alias not published");
            System.out.println("Feign flow checks: "+checks+" passed");
        }finally{try(java.util.stream.Stream<Path> walk=Files.walk(root)){for(Path p:walk.sorted(Comparator.reverseOrder()).toArray(Path[]::new))Files.deleteIfExists(p);}}
    }
}
