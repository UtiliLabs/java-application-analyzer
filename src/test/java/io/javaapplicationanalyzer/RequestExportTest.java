package io.javaapplicationanalyzer;

import io.javaapplicationanalyzer.analysis.JavaSourceAnalyzer;
import io.javaapplicationanalyzer.analysis.JavaSourceAnalyzer.Row;
import io.javaapplicationanalyzer.cli.JaaCli;
import io.javaapplicationanalyzer.discovery.SourceScanner;
import io.javaapplicationanalyzer.request.OpenApiSamples;
import io.javaapplicationanalyzer.request.RequestSample;
import io.javaapplicationanalyzer.report.Json;
import io.javaapplicationanalyzer.config.JsonReader;
import java.io.*;
import java.nio.charset.StandardCharsets;
import java.nio.file.*;
import java.util.*;

/** JSON 매핑 조건, 합성 바이트·숏 값, 실행 불가 cURL 템플릿 및 실제 출력 파일을 검증한다. */
public final class RequestExportTest {
    private static int checks;
    private static void check(boolean value, String label) { if (!value) throw new AssertionError(label); checks++; }
    @SuppressWarnings("unchecked") private static Map<String,Object> map(Object value) { return (Map<String,Object>)value; }
    /** 양성·음성 및 불완전 요청을 동일 모델의 실제 결과로 비교한다. */
    public static void main(String[] args) throws Exception {
        Path root = Files.createTempDirectory("jaa-request-export").toRealPath();
        Path input = Files.createDirectory(root.resolve("source"));
        try {
            String java = "import org.springframework.web.bind.annotation.*; import jakarta.validation.constraints.*; " +
                "@RestController @RequestMapping(consumes=\"application/json\", produces=\"application/json\") class Export { " +
                "@PostMapping(\"/json\") Data json(@RequestBody Data data){return data;} " +
                "@PostMapping(\"/optional\") Data optional(@RequestBody(required=false) Data data){return data;} " +
                "@PostMapping(path=\"/text\",consumes=\"text/plain\",produces=\"text/plain\") String text(@RequestBody String data){return data;} " +
                "@PostMapping(\"/secured\") Data secured(@RequestHeader(\"Authorization\") String auth,@RequestBody Data data){return data;} " +
                "@PostMapping(\"/nobody\") void noBody(){} " +
                "@PostMapping(\"/duplicate\") Data duplicate(@RequestBody Data a,@RequestBody Data b){return a;} " +
                "} class Data { @Min(3) public byte size; @Min(250) public short amount; public String label; } " +
                "@RestController class Plain { @GetMapping(\"/plain\") String plain(){return null;} }";
            Files.write(input.resolve("Export.java"),java.getBytes(StandardCharsets.UTF_8));
            JavaSourceAnalyzer.Result result = new JavaSourceAnalyzer().analyze(new SourceScanner().scan(input),"http://localhost:8080");
            Map<String,Row> rows = new HashMap<>(); for (Row row : result.rows) if (row.get("ROW_TYPE").equals("API")) rows.put(row.get("PATH"),row);
            check(rows.size()==7 && result.parsed==1, "all routes including incomplete");
            check(!rows.get("/json").get("POSTMAN_ID").isEmpty() && rows.get("/json").get("CALL_BODY").contains("\"size\":3") && rows.get("/json").get("CALL_BODY").contains("\"amount\":250"),"numeric JSON and explicit consumes");
            check(rows.get("/json").get("CURL").contains("curl.exe") && !rows.get("/json").get("CURL").contains("템플릿"),"known URL and body cURL");
            check(rows.get("/text").get("POSTMAN_ID").isEmpty(),"unhandled media not silently JSON");
            check(rows.get("/nobody").get("POSTMAN_ID").isEmpty(),"JSON media without body blocked");
            check(rows.get("/duplicate").get("POSTMAN_ID").isEmpty()&&rows.get("/duplicate").get("CALL_BODY").isEmpty(),"duplicate request bodies blocked");
            String secured=rows.get("/secured").get("CURL");
            check(secured.contains("# curl -q")&&secured.contains("# curl.exe")&&secured.contains("Authorization: {{header_authorization}}"),"commented header templates and no secret");
            Map<String,Object> paths=map(OpenApiSamples.build(result.rows).get("paths"));
            Map<String,Object> op=map(map(paths.get("/json")).get("post"));
            Map<String,Object> body=map(op.get("requestBody"));
            check(Boolean.TRUE.equals(body.get("required"))&&map(body.get("content")).containsKey("application/json"),"standard explicit JSON request body");
            Map<String,Object> response=map(map(op.get("responses")).get("default"));
            check(map(response.get("content")).containsKey("application/json") && !map(op.get("responses")).containsKey("200"),"response candidate without fabricated status");
            check(Boolean.FALSE.equals(map(map(map(paths.get("/optional")).get("post")).get("requestBody")).get("required")),"optional body flag");
            check(!map(map(paths.get("/duplicate")).get("post")).containsKey("requestBody"),"ambiguous body is not standard schema");
            Map<String,Object> authOp=map(map(paths.get("/secured")).get("post"));
            check(authOp.containsKey("x-jaa-special-header-declarations")&&!authOp.containsKey("security"),"Authorization preserved without invented auth scheme");
            check(!map(map(paths.get("/text")).get("post")).containsKey("requestBody"),"non-JSON no fabricated standard body");
            check(!map(map(map(paths.get("/plain")).get("get")).get("responses")).containsKey("200"),"unconfirmed response status remains unknown");
            RequestSample.Url unknown=RequestSample.buildUrl(null,"/test",Collections.emptyMap(),Collections.emptyMap());
            check(RequestSample.curlTemplate("GET",unknown,null,Collections.emptyMap()).contains("# curl -q") && RequestSample.curlPowerShellTemplate("GET",unknown,null,Collections.emptyMap()).contains("{{baseUrl}}/test"),"unknown base template not executable");
            boolean rejected=false; try { RequestSample.curlTemplate("GET",unknown,null,Collections.singletonMap("Bad\r\nHeader","header_test")); } catch(IllegalArgumentException expected){rejected=true;}
            check(rejected,"header injection rejected");
            StringWriter writer=new StringWriter();Json.write(writer,Arrays.asList((byte)3,(short)250));check(writer.toString().equals("[3,250]"),"numeric JSON types");
            FixtureAccess.publicRoutes(input);
            Path out=root.resolve("json-only");int code=JaaCli.run(new String[]{"--source",input.toString(),"--output",out.toString(),"--format","json"},new PrintWriter(new StringWriter()),new PrintWriter(new StringWriter()));
            check(code==3 && Files.exists(out.resolve(rows.get("/json").get("API_ID")+"-request.json")),"JSON-only output preserves body files referenced by cURL");
            Object parsed=JsonReader.parse(new String(Files.readAllBytes(out.resolve(rows.get("/json").get("API_ID")+"-request.json")),StandardCharsets.UTF_8));
            check(map(parsed).get("amount").toString().equals("250"),"actual body JSON readback");
            System.out.println("Request export checks: "+checks+" passed");
        }finally{try(java.util.stream.Stream<Path> walk=Files.walk(root)){for(Path p:walk.sorted(Comparator.reverseOrder()).toArray(Path[]::new))Files.deleteIfExists(p);}}
    }
}
