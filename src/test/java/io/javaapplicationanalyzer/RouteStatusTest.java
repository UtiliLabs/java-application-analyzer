package io.javaapplicationanalyzer;

import io.javaapplicationanalyzer.analysis.JavaSourceAnalyzer;
import io.javaapplicationanalyzer.analysis.JavaSourceAnalyzer.Row;
import io.javaapplicationanalyzer.discovery.SourceScanner;
import io.javaapplicationanalyzer.request.OpenApiSamples;
import java.nio.charset.StandardCharsets;
import java.nio.file.*;
import java.util.*;

/** 고정 합성 매핑, 제한된 직접 상속 및 명시적인 HTTP 상태 코드의 정답·음성 검사. */
public final class RouteStatusTest {
    private static int checks;
    private static void check(boolean value,String label){if(!value)throw new AssertionError(label);checks++;}
    @SuppressWarnings("unchecked") private static Map<String,Object> map(Object value){return (Map<String,Object>)value;}
    public static void main(String[] args)throws Exception{
        Path root=Files.createTempDirectory("jaa-route-status").toRealPath();
        try{
            String source="package sample; import org.springframework.web.bind.annotation.*; import org.springframework.http.*; import org.springframework.web.server.ResponseStatusException; import java.lang.annotation.*; "
                +"@Target(ElementType.METHOD) @Retention(RetentionPolicy.RUNTIME) @RequestMapping(path=\"/fixed\",method=RequestMethod.GET) @interface Fixed {} "
                +"@Target(ElementType.METHOD) @Retention(RetentionPolicy.RUNTIME) @RequestMapping(path=\"/dynamic\",method=RequestMethod.GET) @interface Dynamic { String value() default \"\"; } "
                +"@RequestMapping(\"/parent\") interface Contract { @GetMapping(\"/inherited\") String inherited(); @GetMapping(\"/arg\") String arg(@RequestParam String arg); } "
                +"@RestController class Api implements Contract { public String inherited(){return null;} public String arg(String arg){return arg;} @Fixed String fixed(){return null;} @Dynamic(\"/other\") String dynamic(){return null;} "
                +"@PostMapping(\"/created\") @ResponseStatus(code=HttpStatus.CREATED,reason=\"DO_NOT_EXPORT_REASON_42\") String create(){return null;} "
                +"@GetMapping(\"/branch\") ResponseEntity<String> branch(){if(true)return ResponseEntity.status(HttpStatus.ACCEPTED).body(\"\"); return ResponseEntity.notFound().build();} "
                +"@GetMapping(\"/throw\") String fail(){throw new ResponseStatusException(HttpStatus.NOT_FOUND);} "
                +"@GetMapping(\"/fake\") String fake(){return null;} "
                +"@RequestMapping(path=\"/fakeMethod\",method=Fake.GET) String wrong(){return null;} } "
                +"enum Fake {GET} @RestControllerAdvice class Advice { @ExceptionHandler(Exception.class) @ResponseStatus(HttpStatus.BAD_REQUEST) String handle(){return null;} }";
            Files.write(root.resolve("Api.java"),source.getBytes(StandardCharsets.UTF_8));
            Files.write(root.resolve("Other.java"),("package other; import org.springframework.web.bind.annotation.*; class ResponseEntity { static String ok(){return null;} } @RestController class Other { @GetMapping(\"/fake\") String fake(){return ResponseEntity.ok();} }").getBytes(StandardCharsets.UTF_8));
            JavaSourceAnalyzer.Result result=new JavaSourceAnalyzer().analyze(new SourceScanner().scan(root),"http://localhost:8080");
            Map<String,Row> rows=new HashMap<>();for(Row row:result.rows)if(row.get("ROW_TYPE").equals("API"))rows.put(row.get("PATH"),row);
            check(rows.containsKey("/parent/inherited"),"direct parent route and prefix");
            check(rows.containsKey("/parent/fixed"),"fixed meta mapping");
            check(rows.get("/parent/fixed").get("METHOD").equals("GET"),"fixed meta method");
            check(!rows.containsKey("/parent/dynamic")&&!rows.containsKey("/parent/other"),"attributes not guessed");
            check(rows.containsKey("/parent/arg")&&!rows.get("/parent/arg").get("POSTMAN_ID").isEmpty(),"inherited exact binding and request");
            check(rows.get("/parent/fakeMethod").get("METHOD").equals("UNRESOLVED")&&rows.get("/parent/fakeMethod").get("POSTMAN_ID").isEmpty(),
                    "user enum leaves the declaration visible without selecting a Spring verb");
            check(rows.get("/parent/created").sourceStatuses.equals(Collections.singleton(201)),"explicit response status");
            check(!rows.get("/parent/created").get("STATUS_ERRORS").contains("DO_NOT_EXPORT_REASON_42"),"reason suppressed");
            check(rows.get("/parent/branch").sourceStatuses.equals(new TreeSet<>(Arrays.asList(202,404))),"response branches candidates");
            check(rows.get("/parent/throw").sourceStatuses.equals(Collections.singleton(404)),"throw candidate");
            check(rows.get("/fake").sourceStatuses.isEmpty(),"fake ResponseEntity not matched");
            check(result.rows.stream().anyMatch(x->x.get("ROW_TYPE").equals("ENTRY")&&x.sourceStatuses.contains(400)),"handler separate entry");
            check(rows.values().stream().noneMatch(x->x.sourceStatuses.contains(400)),"handler not attached to unrelated routes");
            Map<String,Object> paths=map(OpenApiSamples.build(result.rows).get("paths"));
            Map<String,Object> responses=map(map(map(paths.get("/parent/branch")).get("get")).get("responses"));
            check(responses.containsKey("202")&&responses.containsKey("404")&&responses.containsKey("default"),"OpenAPI candidate statuses");
            check(map(responses.get("404")).get("x-jaa-confidence").equals("INFERRED"),"OpenAPI status not confirmed");
            Files.write(root.resolve("Routes.java"),("package routes; import org.springframework.context.annotation.Bean; import org.springframework.web.servlet.function.*; import org.springframework.web.bind.annotation.*; import org.slf4j.Logger; "
                +"class Routes { @Bean RouterFunction<ServerResponse> routes(Handler h){return RouterFunctions.route().GET(\"/functional\",h::handle).POST(\"/functional2\",h::handle).build();} @Bean RouterFunction<ServerResponse> single(Handler h){return RouterFunctions.route(RequestPredicates.GET(\"/single\"),h::handle);} @Bean RouterFunction<ServerResponse> unknown(Handler h,String path){return RouterFunctions.route().GET(path,h::handle).build();} } "
                +"class Handler { Logger logger; ServerResponse handle(ServerRequest r){logger.info(\"fixed\"); return null;} } "
                +"interface Contract {@GetMapping(\"/contact\") String contact(@RequestParam(\"phoneNo\") String phone); @GetMapping(\"/mismatch\") String mismatch(@RequestParam String phone); } @RestController class Impl implements Contract { public String contact(String v){return v;} public String mismatch(String x){return x;} }").getBytes(StandardCharsets.UTF_8));
            result=new JavaSourceAnalyzer().analyze(new SourceScanner().scan(root),null);rows.clear();for(Row row:result.rows)if(row.get("ROW_TYPE").equals("API"))rows.put(row.get("PATH"),row);
            for(String path:Arrays.asList("/functional","/functional2","/single")){Row route=rows.get(path);check(route!=null&&route.get("ENTRY_SOURCE").contains("Handler.handle")&&route.get("REQ_PI").equals("U")&&route.get("POSTMAN_ID").isEmpty(),"functional path and handler "+path);}
            check(rows.get("/functional2").get("METHOD").equals("POST"),"functional builder verb");
            check(result.diagnostics.stream().anyMatch(d->d.code.equals("ROUTER_UNRESOLVED")),"dynamic functional route unresolved");
            check(rows.get("/contact").get("REQ_PI").equals("Y")&&rows.get("/contact").get("RES_PI").equals("Y"),"inherited named request source and return");
            check(!rows.containsKey("/mismatch"),"implicit name mismatch remains unresolved");
            Files.write(root.resolve("Routes.java"),("package routes; import org.springframework.web.bind.annotation.*;"
                    +"import static org.springframework.web.bind.annotation.RequestMethod.GET;"
                    +"import static org.springframework.web.bind.annotation.RequestMethod.*;"
                    +"import java.util.Optional; import java.util.List;"
                    +"@RestController class Routes {enum Mode {ACTIVE,INACTIVE} "
                    +"@RequestMapping(path=\"/imported\",method=GET) String imported(){return \"ok\";}"
                    +"@RequestMapping(path=\"/wild\",method=HEAD) String wild(){return \"ok\";}"
                    +"@GetMapping(\"/opt\") String opt(@RequestParam Optional<String> q){return \"ok\";}"
                    +"@GetMapping(\"/unknown-opt\") String unknown(@RequestParam Optional<?> q){return \"ok\";}"
                    +"@GetMapping(\"/nested\") String nested(@RequestParam @jakarta.validation.constraints.NotNull Mode mode){return \"ok\";}"
                    +"@GetMapping(\"/repeated\") String repeated(@RequestParam @jakarta.validation.constraints.Size(min=2) List<Mode> mode){return \"ok\";}"
                    +"} @RestController class Other {enum Mode{HOLD} @GetMapping(\"/other-enum\") String other(@RequestParam Mode mode){return \"ok\";}}")
                    .getBytes(StandardCharsets.UTF_8));
            result=new JavaSourceAnalyzer().analyze(new SourceScanner().scan(root),"http://localhost:8080");
            rows.clear();for(Row row:result.rows)if(row.get("ROW_TYPE").equals("API"))rows.put(row.get("PATH"),row);
            check(rows.get("/imported").get("METHOD").equals("GET")&&rows.get("/wild").get("METHOD").equals("HEAD"),"specific and wildcard static imports");
            check(rows.get("/opt").fieldFacts.stream().anyMatch(f->f.path.equals("q")&&f.required.equals("N")&&f.wireType.equals("string"))
                    &&!rows.get("/opt").get("POSTMAN_ID").isEmpty(),"Optional wrapper binds a nonrequired supported scalar");
            check(rows.get("/unknown-opt").get("POSTMAN_ID").isEmpty(),"unknown Optional argument stays manual");
            check(rows.get("/nested").get("CALL_URL").endsWith("mode=ACTIVE")&&rows.get("/other-enum").get("CALL_URL").endsWith("mode=HOLD"),
                    "same simple nested enum names bind to their owning declarations");
            check(rows.get("/repeated").get("CALL_URL").endsWith("mode=ACTIVE&mode=ACTIVE"),"repeating nested enum honors minimum item count");
            System.out.println("Route and status checks: "+checks+" passed");
        }finally{try(java.util.stream.Stream<Path> walk=Files.walk(root)){for(Path p:walk.sorted(Comparator.reverseOrder()).toArray(Path[]::new))Files.deleteIfExists(p);}}
    }
}
