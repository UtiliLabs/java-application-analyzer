package io.javaapplicationanalyzer;

import io.javaapplicationanalyzer.analysis.JavaSourceAnalyzer;
import io.javaapplicationanalyzer.analysis.JavaSourceAnalyzer.Row;
import io.javaapplicationanalyzer.discovery.SourceScanner;
import io.javaapplicationanalyzer.request.OpenApiSamples;
import io.javaapplicationanalyzer.request.PostmanSamples;
import io.javaapplicationanalyzer.request.RequestSample;
import java.nio.charset.StandardCharsets;
import java.nio.file.*;
import java.util.*;

/** 열거형·복수 Query·Cookie의 합성 요청과 안전하지 않은 경로/선언의 음성 시험. */
public final class RequestTypesTest {
    private static int checks;
    private static void check(boolean value,String label){if(!value)throw new AssertionError(label);checks++;}
    @SuppressWarnings("unchecked") private static Map<String,Object> map(Object value){return (Map<String,Object>)value;}
    @SuppressWarnings("unchecked") private static List<Map<String,Object>> list(Object value){return (List<Map<String,Object>>)value;}
    /** 실제 소스 선언으로부터 생성한 호출·명세 결과의 정답을 비교한다. */
    public static void main(String[] args)throws Exception{
        Path root=Files.createTempDirectory("jaa-request-types").toRealPath();
        try{
            String source="import org.springframework.web.bind.annotation.*; import jakarta.validation.constraints.*; import java.util.List; import java.util.Set; "
                +"@RestController class Api { @GetMapping(\"/enum\") State byState(@RequestParam @NotNull State state){return state;} "
                +"@GetMapping(\"/list\") String byList(@RequestParam @Size(min=2,max=3) List<Integer> items){return null;} "
                +"@GetMapping(\"/set\") String bySet(@RequestParam @Size(min=2,max=3) Set<Integer> items){return null;} "
                +"@GetMapping(\"/cookie\") String cookie(@CookieValue(\"sessionId\") String session,@CookieValue(\"locale\") String locale){return null;} "
                +"@PostMapping(path=\"/body\",consumes=\"application/json\") Data body(@RequestBody Data data){return data;} "
                +"@GetMapping(\"/custom\") Custom custom(@RequestParam Custom value){return value;} "
                +"@GetMapping(\"/wrong\") String wrong(@PathVariable int id){return null;} "
                +"@GetMapping({\"/group/{id}\",\"/group\"}) String group(@PathVariable(name=\"id\",required=false) String email,@RequestParam int limit){return email;} "
                +"@GetMapping(\"/bad/../path\") String relative(){return null;} "
                +"@GetMapping(\"/conflict\") String conflict(@RequestParam @RequestHeader String both){return both;} "
                +"@GetMapping(\"/duplicate\") String duplicate(@RequestParam(\"value\") int a,@RequestParam(\"value\") int b){return null;} } "
                +"enum State { ACTIVE, CLOSED } enum Custom { ONE(1), TWO(2); int code; Custom(int c){code=c;} } "
                +"class Data { @NotNull public State state; @Size(min=2,max=3) public String[] labels; }";
            Files.write(root.resolve("Api.java"),source.getBytes(StandardCharsets.UTF_8));
            JavaSourceAnalyzer.Result result=new JavaSourceAnalyzer().analyze(new SourceScanner().scan(root),"http://localhost:8080");
            Map<String,Row> rows=new HashMap<>();for(Row r:result.rows)if(r.get("ROW_TYPE").equals("API"))rows.put(r.get("PATH"),r);
            check(rows.size()==12,"all routes retained including unsupported and both optional variants");
            Row group=rows.get("/group"),groupById=rows.get("/group/{id}");
            check(group.get("CALL_URL").endsWith("/group?limit=1")&&groupById.get("CALL_URL").endsWith("/group/sample?limit=1"),
                    "path variable substitution is specific to each mapping");
            check(!group.get("POSTMAN_ID").isEmpty()&&!groupById.get("POSTMAN_ID").isEmpty()
                    &&group.fieldFacts.stream().noneMatch(f->f.location.equals("path")),"unused optional variable omitted from request and both requests generated");
            check(rows.get("/enum").get("CALL_URL").endsWith("state=ACTIVE"),"enum sample from declared name");
            check(rows.get("/enum").get("REQ_PARAMS").contains("enum 선언 후보: ACTIVE, CLOSED"),"enum declaration evidence");
            check(rows.get("/enum").get("RESPONSE_SAMPLE").equals("\"ACTIVE\""),"simple enum response candidate");
            check(rows.get("/list").get("CALL_URL").endsWith("items=1&items=1"),"repeat query list to minSize");
            check(rows.get("/list").get("POSTMAN_ID").startsWith("API-"),"list request generated");
            check(rows.get("/set").get("POSTMAN_ID").isEmpty(),"set length with duplicate elements not assumed");
            check(rows.get("/body").get("CALL_BODY").contains("\"state\":\"ACTIVE\"")&&rows.get("/body").get("CALL_BODY").contains("\"labels\":[\"sample\",\"sample\"]"),"enum and array size in JSON");
            check(rows.get("/cookie").get("CALL_HEADERS").contains("Cookie: {{header_cookie}} / 항목 sessionId, locale"),"cookie variable and names");
            check(rows.get("/cookie").get("CURL").contains("# curl -q")&&rows.get("/cookie").get("CURL").contains("Cookie: {{header_cookie}}"),"cookie template commented");
            Map<String,Object> paths=map(OpenApiSamples.build(result.rows).get("paths"));
            check(list(map(map(paths.get("/group")).get("get")).get("parameters")).stream().noneMatch(p->"path".equals(p.get("in"))),
                    "OpenAPI does not describe absent path variable");
            check(list(map(map(paths.get("/group/{id}")).get("get")).get("parameters")).stream()
                    .anyMatch(p->"id".equals(p.get("name"))&&"path".equals(p.get("in"))&&Boolean.TRUE.equals(p.get("required"))),
                    "OpenAPI path parameter remains required in its own variant");
            Map<String,Object> op=map(map(paths.get("/enum")).get("get"));
            check(map(list(op.get("parameters")).get(0).get("schema")).get("enum").equals(Arrays.asList("ACTIVE","CLOSED")),"enum declaration in OpenAPI");
            Map<String,Object> array=map(list(map(map(paths.get("/list")).get("get")).get("parameters")).get(0).get("schema"));
            check(array.get("type").equals("array")&&map(array.get("items")).get("type").equals("integer"),"array OpenAPI parameter schema");
            PostmanSamples.Result postman=PostmanSamples.build(result.requests);
            check(list(postman.environment.get("values")).stream().anyMatch(v->v.get("key").equals("header_cookie")&&v.get("value").equals("")),"cookie value remains empty");
            check(list(postman.collection.get("item")).stream().anyMatch(item->list(map(item.get("request")).get("header")).stream().anyMatch(h->h.get("key").equals("Cookie")&&h.get("value").equals("{{header_cookie}}"))),"cookie header in collection");
            check(rows.get("/custom").get("POSTMAN_ID").isEmpty()&&rows.get("/custom").get("RESPONSE_SAMPLE").isEmpty(),"custom enum serialization not invented");
            for(String path:Arrays.asList("/wrong","/bad/../path","/conflict","/duplicate"))check(rows.get(path).get("POSTMAN_ID").isEmpty(),"bad path or conflicting binding blocked "+path);
            for(String base:Arrays.asList("http://localhost/../other","http://localhost/%2e%2e/other")){
                boolean rejected=false;try{RequestSample.buildUrl(base,"/x",Collections.emptyMap(),Collections.emptyMap());}catch(IllegalArgumentException e){rejected=true;}check(rejected,"base path traversal rejected");}
            Files.write(root.resolve("Extra.java"),("import org.springframework.web.bind.annotation.*; import jakarta.validation.constraints.*; import java.util.List; @RestController class Extra { "
                +"@GetMapping(\"/yes\") void yes(@RequestParam @AssertTrue boolean accepted){} "
                +"@GetMapping(\"/no\") void no(@RequestParam @AssertFalse Boolean rejected){} "
                +"@GetMapping(\"/contradict\") void contradict(@RequestParam @AssertTrue @AssertFalse boolean flag){} "
                +"@GetMapping(\"/wrong-type\") void wrong(@RequestParam @AssertFalse String flag){} "
                +"@GetMapping(\"/bad-size\") void badSize(@RequestParam @Size int number){} "
                +"@PostMapping(path=\"/large\",consumes=\"application/json\") Huge large(@RequestBody Huge input){return input;} "
                +"@GetMapping(\"/item/{id}\") String one(@PathVariable int id){return null;} "
                +"@GetMapping(\"/item/{other}\") String two(@PathVariable int other){return null;} "
                +"@GetMapping(\"/headers\") void headers(@RequestHeader(\"X-Foo\") String a,@RequestHeader(\"x-foo\") String b){} } "
                +"class Huge {@Size(min=256) public List<Part> items;} class Part {@Size(min=256) public List<Leaf> items;} class Leaf {public String phoneNo;} ").getBytes(StandardCharsets.UTF_8));
            JavaSourceAnalyzer.Result extra=new JavaSourceAnalyzer().analyze(new SourceScanner().scan(root),"http://localhost:8080");
            Map<String,Row> more=new HashMap<>();for(Row r:extra.rows)if(r.get("ROW_TYPE").equals("API"))more.put(r.get("PATH"),r);
            check(more.get("/yes").get("CALL_URL").endsWith("accepted=true"),"AssertTrue exact synthetic value");
            check(more.get("/no").get("CALL_URL").endsWith("rejected=false"),"AssertFalse exact synthetic value");
            for(String path:Arrays.asList("/contradict","/wrong-type","/bad-size","/large","/item/{id}","/item/{other}"))check(more.get(path).get("POSTMAN_ID").isEmpty(),"unsafe request blocked "+path);
            check(more.get("/large").get("DIAGNOSTICS").contains("크기 안전 상한")&&more.get("/large").get("REQ_PI").equals("Y"),"bounded synthetic tree retains declaration privacy");
            Map<String,Object> extraPaths=map(OpenApiSamples.build(extra.rows).get("paths"));
            check(!extraPaths.containsKey("/item/{id}")&&!extraPaths.containsKey("/item/{other}"),"equivalent template paths not emitted");
            check(!extraPaths.containsKey("/headers"),"case insensitive duplicate OpenAPI header blocked");
            // 금융 업무의 정밀 숫자, 자릿수 제약 및 동명 사용자 타입을 독립 대조한다.
            Files.write(root.resolve("Money.java"),("package money; import org.springframework.web.bind.annotation.*; import jakarta.validation.constraints.*; import java.math.*; @RestController class Money {"
                +"@GetMapping(\"/amount\") void amount(@RequestParam @Digits(integer=5,fraction=2) @DecimalMin(\"12.34\") BigDecimal amount){} "
                +"@GetMapping(\"/integer\") void integer(@RequestParam @Min(9000000000000000000L) BigInteger amount){} "
                +"@GetMapping(\"/impossible\") void impossible(@RequestParam @Digits(integer=1,fraction=1) @DecimalMin(\"10\") BigDecimal amount){} "
                +"@GetMapping(\"/exclusive\") void exclusive(@RequestParam @Digits(integer=2,fraction=3) @DecimalMin(value=\"2.001\",inclusive=false) @DecimalMax(\"2.002\") BigDecimal amount){} "
                +"@PostMapping(path=\"/money\",consumes=\"application/json\") Amount body(@RequestBody Amount amount){return amount;} } "
                +"class Amount { @Digits(integer=3,fraction=2) @DecimalMin(\"123.45\") public BigDecimal loanAmount; @Min(9000000000000000000L) public BigInteger sequence; }").getBytes(StandardCharsets.UTF_8));
            Files.write(root.resolve("FakeMoney.java"),("package fake; import org.springframework.web.bind.annotation.*; @RestController class FakeMoney {@GetMapping(\"/fake-money\") void fake(@RequestParam BigDecimal amount){}} class BigDecimal {} ").getBytes(StandardCharsets.UTF_8));
            JavaSourceAnalyzer.Result money=new JavaSourceAnalyzer().analyze(new SourceScanner().scan(root),"http://localhost:8080");
            Map<String,Row> monetary=new HashMap<>();for(Row r:money.rows)if(r.get("ROW_TYPE").equals("API"))monetary.put(r.get("PATH"),r);
            check(monetary.get("/amount").get("CALL_URL").endsWith("amount=12.34"),"precise decimal query and digits");
            check(monetary.get("/integer").get("CALL_URL").endsWith("amount=9000000000000000000"),"large integer preserved");
            check(monetary.get("/exclusive").get("CALL_URL").endsWith("amount=2.002"),"exclusive decimal grid");
            check(monetary.get("/impossible").get("POSTMAN_ID").isEmpty(),"digits conflict rejected");
            check(monetary.get("/fake-money").get("POSTMAN_ID").isEmpty(),"custom BigDecimal not numeric");
            check(monetary.get("/money").get("CALL_BODY").contains("\"loanAmount\":123.45")&&monetary.get("/money").get("CALL_BODY").contains("\"sequence\":9000000000000000000"),"precise body numbers unquoted");
            Map<String,Object> mp=map(OpenApiSamples.build(money.rows).get("paths"));
            check(map(list(map(map(mp.get("/amount")).get("get")).get("parameters")).get(0).get("schema")).get("type").equals("number"),"precise decimal OpenAPI type");
            System.out.println("Request types checks: "+checks+" passed");
        }finally{try(java.util.stream.Stream<Path> walk=Files.walk(root)){for(Path p:walk.sorted(Comparator.reverseOrder()).toArray(Path[]::new))Files.deleteIfExists(p);}}
    }
}
