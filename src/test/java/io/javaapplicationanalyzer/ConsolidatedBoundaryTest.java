package io.javaapplicationanalyzer;

import io.javaapplicationanalyzer.cli.JaaCli;
import io.javaapplicationanalyzer.config.JsonReader;
import java.io.*;
import java.nio.charset.StandardCharsets;
import java.nio.file.*;
import java.util.*;
import java.util.stream.Stream;

/** 합성 프로젝트의 요청·응답·명세 경계에서 구조화된 분석 결과를 대조한다. */
public final class ConsolidatedBoundaryTest {
    private static int checks;
    private static final String IMPORTS="import org.springframework.web.bind.annotation.*;\n";
    private static final String POLICY="import org.springframework.context.annotation.Bean;\n"
            +"import org.springframework.security.config.annotation.web.builders.HttpSecurity;\n"
            +"import org.springframework.security.web.SecurityFilterChain;\n";

    public static void main(String[] args)throws Exception{
        Path work=Files.createTempDirectory("jaa-boundary-");
        try{
            requestsAndResponses(work);
            transportContracts(work);
            finalBodies(work);
            filterInputs(work);
            specificationIsolation(work);
            wireBoundaries(work);
        }finally{
            try(Stream<Path> paths=Files.walk(work)){
                for(Path file:paths.sorted(Comparator.reverseOrder()).toArray(Path[]::new))Files.deleteIfExists(file);
            }
        }
        System.out.println("Consolidated API boundary checks: "+checks+" passed");
    }

    private static void requestsAndResponses(Path work)throws Exception{
        Path source=Files.createDirectory(work.resolve("observatory"));
        write(source,"Policy.java",POLICY+"class Policy { @Bean SecurityFilterChain open(HttpSecurity http) throws Exception {"
                +"return http.authorizeHttpRequests(a->a.anyRequest().permitAll()).build();} }");
        write(source,"Observatory.java",IMPORTS+"import jakarta.servlet.http.HttpServletResponse;\n"
                +"import io.swagger.v3.oas.annotations.media.Schema;\n"
                +"@RestController final class Observatory {\n"
                +" @GetMapping({\"/orbit\",\"/orbit/{sector}\"}) String orbit(@PathVariable(name=\"sector\",required=false) long sector){return \"ready\";}\n"
                +" @GetMapping({\"/night\",\"/night/{enabled}\"}) String night(@PathVariable(name=\"enabled\",required=false) boolean enabled){return \"ready\";}\n"
                +" @GetMapping({\"/station\",\"/station/{code}\"}) String station(@PathVariable(name=\"code\",required=false) Integer code){return \"ready\";}\n"
                +" @PostMapping(path=\"/calibrate\",consumes=\"application/x-www-form-urlencoded\",params=\"!override\")"
                +" String calibrate(@RequestParam(required=false) String override,@RequestParam String label){return label;}\n"
                +" @PostMapping(path=\"/scan\",consumes=\"multipart/form-data\",params=\"!override\")"
                +" String scan(@RequestParam(required=false) String override,@RequestParam String label){return label;}\n"
                +" @PostMapping(path=\"/invalid-count\",consumes=\"application/x-www-form-urlencoded\",params=\"count=invalid\")"
                +" String invalid(@RequestParam int count){return \"ready\";}\n"
                +" @PostMapping(path=\"/valid-count\",consumes=\"application/x-www-form-urlencoded\",params=\"count=23\")"
                +" String valid(@RequestParam int count){return \"ready\";}\n"
                +" @GetMapping(path=\"/silent\",headers=\"!User-Agent\") String silent(){return \"ready\";}\n"
                +" @GetMapping(path=\"/ordinary\",headers=\"!X-Optional-Telescope\") String ordinary(){return \"ready\";}\n"
                +" @GetMapping(\"/metric\") Metric metric(){return new Metric();}\n"
                +" @GetMapping(\"/grade\") Grade grade(){return new Grade();}\n"
                +" @GetMapping(\"/discard\") void discard(HttpServletResponse out)throws Exception {out.setBufferSize(8192);"
                +" var writer=out.getWriter(); writer.write(\"{\\\"creditGrade\\\":8}\"); out.resetBuffer();"
                +" writer.write(\"{\\\"status\\\":\\\"ready\\\"}\");}\n"
                +" @GetMapping(\"/helper\") void helper(HttpServletResponse out)throws Exception {out.setBufferSize(8192);"
                +" out.getWriter().write(\"{\\\"creditScore\\\":8}\"); rewrite(out);}\n"
                +" private static void rewrite(HttpServletResponse alias)throws Exception {alias.reset(); alias.getWriter().write(\"{\\\"status\\\":\\\"ready\\\"}\");}\n"
                +" @GetMapping(\"/committed\") void committed(HttpServletResponse out)throws Exception {"
                +" out.getWriter().write(\"{\\\"creditGrade\\\":8}\"); out.flushBuffer(); out.reset();}\n"
                +" @GetMapping(\"/redirect\") void redirect(HttpServletResponse out)throws Exception {out.setBufferSize(8192);"
                +" out.getWriter().write(\"{\\\"creditGrade\\\":8}\"); out.sendRedirect(\"/somewhere\");}\n"
                +" @GetMapping(\"/error\") void error(HttpServletResponse out)throws Exception {out.setBufferSize(8192);"
                +" out.getWriter().write(\"{\\\"creditScore\\\":8}\"); out.sendError(409);}\n"
                +" @GetMapping(\"/conditional\") void conditional(HttpServletResponse out,@RequestParam boolean erase)throws Exception {out.setBufferSize(8192);"
                +" out.getWriter().write(\"{\\\"creditScore\\\":8}\"); if(erase){out.reset(); out.getWriter().write(\"{\\\"status\\\":\\\"ready\\\"}\");}}\n"
                +"} class Metric {@Schema(description=\"개인신용정보가 아닌 장비 동작 지표\") public int creditScore;}"
                +" class Grade {@Schema(description=\"고객 개인 신용 등급\") public int creditGrade;}");
        Path report=work.resolve("observatory-report");
        Map<String,Map<?,?>> rows=run(source,report);
        for(String valid:Arrays.asList("/ordinary","/orbit/{sector}","/night","/station","/calibrate","/scan","/valid-count"))
            check("GENERATED".equals(rows.get(valid).get("requestStatus")),"generated "+valid+" "+rows.get(valid).get("fields"));
        for(String invalid:Arrays.asList("/orbit","/silent","/invalid-count"))
            check(!"GENERATED".equals(rows.get(invalid).get("requestStatus")),"withheld "+invalid);
        check(map(rows.get("/orbit").get("fields")).get("CALL_READY").toString().contains("바인딩"),"missing primitive diagnostic");
        String postman=read(report.resolve("postman_collection.json"));
        check(!postman.contains("\"override\"")&&postman.contains("\"23\""),"transmitted parts respect literal and absence conditions");
        check(!postman.contains("/silent")&&!postman.contains("/invalid-count"),"invalid requests excluded from execution");
        check(!credit(rows,"/metric").equals("Y")&&rows.get("/metric").toString().contains("CREDIT-MEANING-CONFLICT"),"negative description retains conflict");
        check(credit(rows,"/grade").equals("Y"),"explicit positive description");
        for(String path:Arrays.asList("/discard","/helper","/redirect","/error"))
            check(!credit(rows,path).equals("Y")&&!overview(rows,path).get("response").toString().contains("credit"),
                    "discarded writes excluded "+path+" "+overview(rows,path));
        for(String path:Arrays.asList("/discard","/helper"))
            check(overview(rows,path).get("response").toString().contains("status"),"replacement body present "+path
                    +" "+map(rows.get(path).get("fields")).get("DIAGNOSTICS"));
        check(credit(rows,"/committed").equals("Y"),"committed body survives illegal reset");
        check(credit(rows,"/conditional").equals("Y")&&overview(rows,"/conditional").get("response").toString().contains("status"),
                "separate feasible final branches");
    }

    /** HTTP 전송 제약, 경로별 커밋과 매핑 이후 바인딩을 실제 산출물에서 대조한다. */
    private static void transportContracts(Path work)throws Exception{
        Path source=Files.createDirectory(work.resolve("buoy"));
        write(source,"Rules.java",POLICY+"class Rules { @Bean SecurityFilterChain open(HttpSecurity http) throws Exception {"
                +"return http.authorizeHttpRequests(a->a.anyRequest().permitAll()).build();} }");
        String emit="w.write(\"{\\\"creditRating\\\":37}\");";
        StringBuilder code=new StringBuilder(IMPORTS+"import org.springframework.http.*; import java.io.PrintWriter;"
                +"import javax.servlet.http.HttpServletResponse; @RestController class Buoy {"
                +"static class Mark { public int creditGrade; }"
                +"private void finish(PrintWriter alias){alias.close();}"
                +"@RequestMapping(path=\"/outline\",method=RequestMethod.HEAD) Mark outline(){return new Mark();}"
                +"@ResponseStatus(code=HttpStatus.RESET_CONTENT) @GetMapping(\"/silent\") Mark silent(){return new Mark();}"
                +"@GetMapping(\"/dual\") ResponseEntity<Mark> dual(@RequestParam boolean skip){"
                +"if(skip)return ResponseEntity.status(304).body(new Mark());return ResponseEntity.ok(new Mark());}");
        int[] codes={103,201,204,205,206,304,400};
        for(int n:codes)code.append("@GetMapping(\"/s").append(n).append("\") ResponseEntity<Mark> s").append(n)
                .append("(){return ResponseEntity.status(").append(n).append(").body(new Mark());}");
        String[] scripts={"finish(w);"+emit,"w.flush();"+emit,"r.setStatus(205);r.resetBuffer();"+emit,
                emit+"r.setStatus(204);",emit+"r.flushBuffer();r.setStatus(204);",
                "r.setStatus(304);r.reset();w=r.getWriter();"+emit,
                "w.write(\"{\\\"signal\\\":1}\");w.close();"+emit,"r.setStatus(204);r.setStatus(200);"+emit};
        for(int n=0;n<scripts.length;n++)code.append("@GetMapping(\"/w").append(n).append("\") void w").append(n)
                .append("(HttpServletResponse r)throws Exception {r.setBufferSize(4096);PrintWriter w=r.getWriter();")
                .append(scripts[n]).append("}");
        String[] types={"int","long","byte","short","float","double","char","boolean","Integer","String","java.util.Optional<Integer>"};
        String[] media={"application/x-www-form-urlencoded","multipart/form-data"};
        for(int k=0;k<media.length;k++)for(int n=0;n<types.length;n++)
            code.append("@PostMapping(path=\"/p").append(k).append("_").append(n).append("\",consumes=\"")
                    .append(media[k]).append("\",params={\"!slot\",\"dock=west\"}) String p").append(k).append("_").append(n)
                    .append("(@RequestParam(name=\"slot\",required=false) ").append(types[n])
                    .append(" value,@RequestParam String dock){return dock;}");
        code.append("@GetMapping(path=\"/fallback\",params=\"!limit\") String ok(@RequestParam(defaultValue=\"12\") int limit){return \"ok\";}"
                +"@GetMapping(path=\"/invalid\",params=\"!limit\") String err(@RequestParam(defaultValue=\"999\") byte limit){return \"error\";}}");
        write(source,"Buoy.java",code.toString());
        Path report=work.resolve("buoy-report");
        Map<String,Map<?,?>> rows=run(source,report);
        for(int n:codes)check(credit(rows,"/s"+n).equals("Y")==Arrays.asList(201,206,400).contains(n),"entity status "+n);
        for(String path:Arrays.asList("/outline","/silent"))check(!credit(rows,path).equals("Y"),path);
        check(credit(rows,"/dual").equals("Y"),"mixed status paths");
        for(int n=0;n<scripts.length;n++)check(credit(rows,"/w"+n).equals("Y")==Arrays.asList(1,4,5,7).contains(n),"writer "+n);
        check("signal".equals(overview(rows,"/w6").get("response")),"committed keys retained");
        Map<?,?> paths=map(map(JsonReader.parse(read(report.resolve("openapi.json")))).get("paths"));
        for(int k=0;k<media.length;k++)for(int n=0;n<types.length;n++){
            String path="/p"+k+"_"+n;
            check("GENERATED".equals(rows.get(path).get("requestStatus"))==(n>=7),"absence "+path);
            Map<?,?> op=map(map(paths.get(path)).get("post"));
            check(!op.containsKey("parameters")||((List<?>)op.get("parameters")).isEmpty(),"no extra query "+path);
        }
        check("GENERATED".equals(rows.get("/fallback").get("requestStatus")),"valid default");
        check(!"GENERATED".equals(rows.get("/invalid").get("requestStatus")),"invalid default");
    }

    private static void filterInputs(Path work)throws Exception{
        Path source=Files.createDirectory(work.resolve("gate"));
        write(source,"Gate.java",POLICY+IMPORTS+"import java.io.IOException; import jakarta.servlet.*; import jakarta.servlet.http.*;"
                +"import org.springframework.web.filter.OncePerRequestFilter;"
                +"import org.springframework.security.web.authentication.UsernamePasswordAuthenticationFilter;"
                +"abstract class TokenPresence extends OncePerRequestFilter {"
                +" protected void doFilterInternal(HttpServletRequest r,HttpServletResponse w,FilterChain chain)"
                +" throws ServletException,IOException {if(r.getHeader(\"X-Observatory\")==null||r.getParameter(\"keyPhase\")==null)"
                +"{w.sendError(401);return;} chain.doFilter(r,w);}}"
                +"abstract class Delegated extends TokenPresence {} final class Gate extends Delegated {}"
                +"final class GatePolicy { @Bean SecurityFilterChain secured(HttpSecurity h)throws Exception {"
                +" return h.securityMatcher(\"/secure/**\").addFilterAt(new Gate(),UsernamePasswordAuthenticationFilter.class)"
                +" .authorizeHttpRequests(a->a.anyRequest().permitAll()).build();}}"
                +"@RestController class Depot { @GetMapping(\"/secure/check\") String secured(){return \"ok\";}"
                +" @GetMapping(\"/public/check\") String outside(){return \"ok\";}}");
        Map<String,Map<?,?>> rows=run(source,work.resolve("gate-report"));
        Map<?,?> applied=map(map(rows.get("/secure/check").get("facts")).get("apiBoundary"));
        check(applied.get("authenticationInputs").equals(Arrays.asList("header.X-Observatory","query.keyPhase"))
                &&Boolean.TRUE.equals(applied.get("manualCall")),"known input without established authentication");
        Map<?,?> excluded=map(map(rows.get("/public/check").get("facts")).get("apiBoundary"));
        check(excluded.get("authenticationInputs").equals(Collections.emptyList()),"path outside security chain "+excluded);
    }

    private static void finalBodies(Path work)throws Exception{
        Path source=Files.createDirectory(work.resolve("receipts"));
        String[] expressions={"null","(Receipt)null","ResponseEntity.ok(null)","ResponseEntity.ok((Receipt)null)",
                "ResponseEntity.status(201).body(null)","ResponseEntity.ok().build()","ResponseEntity.notFound().build()",
                "ResponseEntity.accepted().build()","new ResponseEntity<Receipt>(null,HttpStatus.OK)","null",
                "ResponseEntity.ok(new Receipt())","ResponseEntity.status(202).body(new Receipt())",
                "new ResponseEntity<Receipt>(new Receipt(),HttpStatus.OK)"};
        StringBuilder api=new StringBuilder(IMPORTS+"import org.springframework.http.*; class Receipt {public int creditGrade;} @RestController class Billing {");
        for(int n=0;n<expressions.length;n++)api.append("@GetMapping(\"/settle").append(n).append("\") ")
                .append(n<2?"Receipt":"ResponseEntity<Receipt>").append(" read").append(n)
                .append("(){return ").append(expressions[n]).append(";}\n");
        api.append("@GetMapping(\"/emptyBox\") ResponseEntity<Receipt> empty(){ResponseEntity<Receipt> r=ResponseEntity.ok().build();return r;}")
                .append("@GetMapping(\"/presentBox\") ResponseEntity<Receipt> full(){return ResponseEntity.of(java.util.Optional.of(new Receipt()));}")
                .append("@GetMapping(\"/both\") Receipt both(@RequestParam boolean ready){if(ready)return new Receipt();return null;}")
                .append("@GetMapping(\"/undecided\") Receipt unknown(){return Other.lookup();}")
                .append("@GetMapping(\"/discard\") Receipt discard(){try{return new Receipt();}finally{return null;}}}");
        write(source,"Billing.java",api.toString());
        Map<String,Map<?,?>> rows=run(source,work.resolve("receipts-report"));
        for(int n=0;n<expressions.length;n++){
            String path="/settle"+n;
            check(credit(rows,path).equals(n<10?"N":"Y"),path+" "+overview(rows,path));
            check(overview(rows,path).get("response").toString().contains("creditGrade")== (n>=10),path+" response");
        }
        check("N".equals(credit(rows,"/emptyBox")),"local empty envelope");
        check("Y".equals(credit(rows,"/presentBox")),"standard optional body");
        check("Y".equals(credit(rows,"/both")),"positive path");
        check("N".equals(credit(rows,"/discard")),"finally overrides return");
        check(!"Y".equals(credit(rows,"/undecided")),"unresolved body");
    }

    private static void specificationIsolation(Path work)throws Exception{
        Path source=Files.createDirectory(work.resolve("measurements"));
        write(source,"Policy.java",POLICY+"class Policy { @Bean SecurityFilterChain open(HttpSecurity http)throws Exception {"
                +"return http.authorizeHttpRequests(a->a.anyRequest().permitAll()).build();} }");
        write(source,"Measurement.java",IMPORTS+"@RestController class Measurement {"
                +"@GetMapping(\"/extreme\") String extreme(@RequestParam double ratio){return \"ok\";}"
                +"@GetMapping(\"/extreme-default\") String extremeDefault(@RequestParam double ratio){return \"ok\";}"
                +"@GetMapping(\"/ordinary-number\") String number(@RequestParam double ratio){return \"ok\";}"
                +"@GetMapping(\"/unrelated\") String unrelated(){return \"ok\";}}");
        write(source,"openapi.json","{\"openapi\":\"3.1.0\",\"paths\":{"
                +operation("/extreme","\"enum\":[3e-101]")+","+operation("/ordinary-number","\"enum\":[1.7]")+"}}");
        write(source,"swagger.yml","swagger: '2.0'\npaths:\n  /extreme-default:\n    get:\n"
                +"      parameters:\n        - name: ratio\n          in: query\n          type: number\n          default: 2e101\n");
        Map<String,Map<?,?>> rows=run(source,work.resolve("measurement-report"));
        check(rows.size()==4,"bad constraints preserve all sibling APIs");
        for(String path:Arrays.asList("/extreme","/extreme-default"))
            check(!"GENERATED".equals(rows.get(path).get("requestStatus"))&&rows.get(path).toString().contains("요청 제약"),
                    "bounded number diagnosis "+path);
        check("GENERATED".equals(rows.get("/ordinary-number").get("requestStatus"))
                &&"GENERATED".equals(rows.get("/unrelated").get("requestStatus")),"normal request remains generated");
    }

    /** 합성 본문과 실제 전송 대상의 제약, 이름 출처, 방향별 분류를 함께 확인한다. */
    private static void wireBoundaries(Path work)throws Exception{
        Path source=Files.createDirectory(work.resolve("cargo"));
        write(source,"Cargo.java",IMPORTS+POLICY
                +"import io.swagger.v3.oas.annotations.Operation; import io.swagger.v3.oas.annotations.tags.Tag;"
                +"@RestController @Tag(name=\"운송 작업\") class Cargo {"
                +"@Operation(tags={\"작업 순번\"}) @PostMapping(\"/loads\") String load(@RequestBody java.util.List<Integer> bins){return \"ok\";}"
                +"@PostMapping(\"/weight\") String weight(@RequestBody Box box){return \"ok\";}"
                +"@PostMapping(\"/shape\") String shape(@RequestBody Box box){return \"ok\";}"
                +"@GetMapping(path=\"/lookup\",headers=\"amount\") int fetch(@RequestParam int page){return 0;}"
                +"@GetMapping(path=\"/empty\",params=\"!amount\") int skip(@RequestParam int page){return 0;}"
                +"@GetMapping(path=\"/mix\",params={\"creditScore\",\"amount\"}) int mix(@RequestParam int page){return 0;}"
                +"} class Box {public int units;} class Access {@Bean SecurityFilterChain open(HttpSecurity h)throws Exception{"
                +"return h.authorizeHttpRequests(a->a.anyRequest().permitAll()).build();}}");
        String obj="{\"type\":\"object\",\"properties\":{\"units\":{\"type\":\"integer\"}}}";
        String prefix="\":{\"post\":{\"tags\":[\"창고\",\"출고\"],\"requestBody\":{\"required\":true,\"content\":{\"application/json\":{\"schema\":";
        String end="}}}}}";
        write(source,"openapi.json","{\"openapi\":\"3.1.0\",\"paths\":{\"/loads"+prefix
                +"{\"type\":\"array\",\"items\":{\"type\":\"integer\"},\"minItems\":1}"+end
                +",\"/weight"+prefix+"{\"allOf\":["+obj+"],\"maxProperties\":0}"+end
                +",\"/shape"+prefix+"{\"type\":\"object\",\"required\":[\"missing\"]}"+end+"}}");
        Map<String,Map<?,?>> rows=run(source,work.resolve("cargo-report"));
        check("GENERATED".equals(rows.get("/loads").get("requestStatus")),"array elements are not standalone inputs");
        Map<?,?> details=map(rows.get("/loads").get("fields"));
        for(String tag:Arrays.asList("운송 작업","작업 순번","창고","출고"))
            check(details.get("ENTRY_SOURCE").toString().contains(tag),"category "+tag);
        check("창고".equals(details.get("CATEGORY")),"first specification tag");
        for(String path:Arrays.asList("/weight","/shape")){
            Map<?,?> row=rows.get(path);
            check("PARTIAL".equals(row.get("requestStatus"))&&!map(row.get("items")).containsKey("CURL"),"invalid body "+path);
        }
        for(String kind:Arrays.asList("REQ_PI","REQ_CREDIT")){
            check("U".equals(map(rows.get("/lookup").get("fields")).get(kind)),"ambiguous mapping "+kind);
            check("N".equals(map(rows.get("/empty").get("fields")).get(kind)),"absent mapping "+kind);
            check("Y".equals(map(rows.get("/mix").get("fields")).get(kind)),"mixed mapping "+kind);
        }
    }

    private static String operation(String path,String constraint){
        return "\""+path+"\":{\"get\":{\"parameters\":[{\"name\":\"ratio\",\"in\":\"query\","
                +"\"required\":true,\"schema\":{\"type\":\"number\","+constraint+"}}]}}";
    }

    private static Map<String,Map<?,?>> run(Path source,Path output)throws Exception{
        StringWriter err=new StringWriter();
        int exit=JaaCli.run(new String[]{"-s",source.toString(),"-o",output.toString(),"-b","http://localhost:8080",
                "-f","xlsx,json,html,postman,openapi"},new PrintWriter(new StringWriter()),new PrintWriter(err));
        check(exit==3||exit==0,"report available "+err);
        Map<String,Map<?,?>> result=new LinkedHashMap<>();
        for(Object value:(List<?>)map(JsonReader.parse(read(output.resolve("analysis-result.json")))).get("records")){
            Map<?,?> row=map(value),fields=map(row.get("fields"));
            if("API".equals(fields.get("ROW_TYPE")))result.put((String)fields.get("PATH"),row);
        }
        return result;
    }

    private static Map<?,?> map(Object object){return (Map<?,?>)object;}
    private static Map<?,?> overview(Map<String,Map<?,?>> rows,String path){return map(rows.get(path).get("apiOverview"));}
    private static String credit(Map<String,Map<?,?>> rows,String path){return overview(rows,path).get("credit").toString();}
    private static String read(Path file)throws IOException{return new String(Files.readAllBytes(file),StandardCharsets.UTF_8);}
    private static void write(Path dir,String name,String value)throws IOException{Files.write(dir.resolve(name),value.getBytes(StandardCharsets.UTF_8));}
    private static void check(boolean ok,String detail){if(!ok)throw new AssertionError(detail);checks++;}
}
