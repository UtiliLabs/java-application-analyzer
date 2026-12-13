package io.javaapplicationanalyzer;

import io.javaapplicationanalyzer.analysis.*;
import io.javaapplicationanalyzer.analysis.JavaSourceAnalyzer.Row;
import io.javaapplicationanalyzer.cli.JaaCli;
import io.javaapplicationanalyzer.config.*;
import io.javaapplicationanalyzer.discovery.SourceScanner;
import io.javaapplicationanalyzer.report.*;
import io.javaapplicationanalyzer.model.*;
import java.io.*;
import java.nio.charset.StandardCharsets;
import java.nio.file.*;
import java.util.*;
import java.util.zip.*;
import java.time.LocalDate;
import javax.xml.parsers.DocumentBuilderFactory;
import org.w3c.dom.*;

/** 선언 필드·보안 확정/의심·보고서 정규화·시트 상한의 독립 정답 시험이다. */
public final class ReportContractTest {
    private static int checks;
    private static void check(boolean condition,String name){checks++;if(!condition)throw new AssertionError(name);}
    private static void write(Path p,String s)throws IOException{Files.write(p,s.getBytes(StandardCharsets.UTF_8));}
    private static String read(Path p)throws IOException{return new String(Files.readAllBytes(p),StandardCharsets.UTF_8);}
    @SuppressWarnings("unchecked") private static Map<String,Object> map(Object x){return (Map<String,Object>)x;}
    @SuppressWarnings("unchecked") private static List<Object> list(Object x){return (List<Object>)x;}
    private static Row api(JavaSourceAnalyzer.Result r,String path){return r.rows.stream().filter(row->row.get("PATH").equals(path)).findFirst().orElseThrow(()->new AssertionError(path));}
    private static int cli(String...args){return JaaCli.run(args,new PrintWriter(new StringWriter()),new PrintWriter(new StringWriter()));}

    /** 원본 경로와 범위별 집계가 같고 동명 선언은 서로 다른 실행 대상이어야 한다. */
    private static void sourceSets(Path temp)throws IOException{
        Path root=temp.resolve("source-sets");
        Path main=Files.createDirectories(root.resolve("src/main/java/example"));
        Path tests=Files.createDirectories(root.resolve("src/test/java/example"));
        FixtureAccess.publicRoutes(main);
        FixtureAccess.publicRoutes(tests);
        String spring="package example; import org.springframework.web.bind.annotation.*; ";
        write(main.resolve("Api.java"),spring+"@RestController final class Api { @GetMapping(\"/main\") String show(){return Helper.run();} } "
                +"final class Helper { static String run(){return \"work\";} }");
        write(tests.resolve("Api.java"),spring+"@RestController final class Api { @GetMapping({\"/main\",\"/test\"}) String show() throws Exception {return Helper.run();} } "
                +"final class Helper { static String run() throws Exception {java.security.MessageDigest.getInstance(\"MD5\"); return \"test\";} }");
        Path config=temp.resolve("test-sources.yml");write(config,"analysis:\n  includeTests: true\n");
        Path mainOut=temp.resolve("source-main"),testOut=temp.resolve("source-test");
        check(cli("--source",root.toString(),"--output",mainOut.toString(),"--format","json")==3,"main source publication");
        check(cli("--source",root.toString(),"--output",testOut.toString(),"--config",config.toString(),"--format","json,openapi,html,postman")==3,"test source publication");
        Map<String,Object> mainReport=map(JsonReader.parse(read(mainOut.resolve("analysis-result.json"))));
        Map<String,Object> fullReport=map(JsonReader.parse(read(testOut.resolve("analysis-result.json"))));
        Map<String,Object> mainSets=map(map(mainReport.get("analysisCoverage")).get("sourceSets"));
        Map<String,Object> fullSets=map(map(fullReport.get("analysisCoverage")).get("sourceSets"));
        Map<String,Object> work=map(fullSets.get("MAIN")),test=map(fullSets.get("TEST"));
        check(Boolean.FALSE.equals(map(mainSets.get("TEST")).get("included"))&&mainSets.get("MAIN").equals(work),"including tests leaves workflow counts and evidence intact");
        check(Boolean.TRUE.equals(test.get("included"))&&"2".equals(test.get("apiCount").toString()),"two APIs correctly counted as test sources");
        check(!map(work.get("findingsByRule")).containsKey("WEAK_DIGEST")&&"1".equals(map(test.get("findingsByRule")).get("WEAK_DIGEST").toString()),"one unique test finding across two routes");
        List<Map<String,Object>> samePath=new ArrayList<>();
        for(Object raw:list(fullReport.get("records"))){
            Map<String,Object> record=map(raw),fields=map(record.get("fields"));
            if("/main".equals(fields.get("PATH"))&&"API".equals(fields.get("ROW_TYPE")))samePath.add(record);
        }
        check(samePath.size()==2&&!map(samePath.get(0).get("fields")).get("API_ID").equals(map(samePath.get(1).get("fields")).get("API_ID")),"same route has separate identities");
        for(Map<String,Object> record:samePath){
            String path="TEST".equals(record.get("sourceSet"))?"src/test/java/":"src/main/java/";
            check(list(map(record.get("facts")).get("callEdges")).stream().map(ReportContractTest::map)
                    .anyMatch(call->call.get("evidence").toString().contains(path)),"call bound in its source set");
            check("GENERATED".equals(record.get("requestStatus")),"other source set does not suppress request");
        }
        Map<String,Object> openapi=map(JsonReader.parse(read(testOut.resolve("openapi.json"))));
        check(!map(map(map(openapi.get("paths")).get("/main")).get("get")).containsKey("x-jaa-source-set")
                &&"TEST".equals(map(map(map(openapi.get("paths")).get("/test")).get("get")).get("x-jaa-source-set")),"OpenAPI gives a shared slot to main and labels test-only routes");
        check(read(testOut.resolve("postman_collection.json")).contains("테스트 소스")&&read(testOut.resolve("index.html")).contains("테스트 소스"),"user-facing source set labels");
    }

    /** XML에서 실제 데이터 셀을 읽는다. 렌더러 내부 목록을 대신 사용하지 않는다. */
    private static List<List<String>> sheet(Path file,int index)throws Exception{ return sheet(file,index,0); }
    private static List<List<String>> sheet(Path file,int index,int first)throws Exception{
        List<List<String>> out=new ArrayList<>();try(ZipFile zip=new ZipFile(file.toFile())){DocumentBuilderFactory f=DocumentBuilderFactory.newInstance();f.setNamespaceAware(true);f.setFeature("http://apache.org/xml/features/disallow-doctype-decl",true);Document doc=f.newDocumentBuilder().parse(zip.getInputStream(zip.getEntry("xl/worksheets/sheet"+index+".xml")));
            String ns="http://schemas.openxmlformats.org/spreadsheetml/2006/main";NodeList rows=doc.getElementsByTagNameNS(ns,"row");int cols=doc.getElementsByTagNameNS(ns,"col").getLength();for(int r=first;r<rows.getLength();r++){Element row=(Element)rows.item(r);List<String> cells=new ArrayList<>(Collections.nCopies(cols,""));NodeList nodes=row.getElementsByTagNameNS(ns,"c");for(int i=0;i<nodes.getLength();i++){Element c=(Element)nodes.item(i);int col=0;for(char ch:c.getAttribute("r").toCharArray()){if(ch<'A'||ch>'Z')break;col=col*26+ch-'A'+1;}cells.set(col-1,c.getTextContent());}out.add(cells);}
        }return out;
    }
    private static void overviewFixture(Path temp)throws Exception{
        Path root=Files.createDirectory(temp.resolve("overview-source"));
        write(root.resolve("Api.java"),"import org.springframework.web.bind.annotation.*;\n"
                +"import io.swagger.v3.oas.annotations.Operation;\n"
                +"@RestController class Api {\n"
                +"  @GetMapping(\"/docket\") @Operation(summary=\"접수 현황 확인\", description=\"접수 현황의 접근 가능 여부를 확인합니다.\")\n"
                +"  void docket(){}\n"
                +"  @RequestMapping(\"/signal\") String signal(){return \"ready\";}\n"
                +"  @PostMapping(\"/update\") Profile update(@RequestBody Profile input){return input;}\n"
                +"  @GetMapping(\"/verify-key\") void verifyKey(){}\n"
                +"}\n"
                +"class Profile {\n"
                +"  @com.fasterxml.jackson.annotation.JsonProperty(\"outgoing\") public String getResult(){return \"ok\";}\n"
                +"  @com.fasterxml.jackson.annotation.JsonProperty(\"incoming\") public void setPayload(String arg){}\n"
                +"}");
        write(root.resolve("Security.java"),"import org.springframework.context.annotation.Bean; "
                +"import org.springframework.security.config.Customizer; import org.springframework.security.web.SecurityFilterChain; "
                +"import org.springframework.security.config.annotation.web.builders.HttpSecurity; "
                +"import org.springframework.core.annotation.Order; import org.springframework.security.web.authentication.UsernamePasswordAuthenticationFilter; "
                +"class Security { @Bean @Order(2) SecurityFilterChain config(HttpSecurity http) { "
                +"return http.httpBasic(Customizer.withDefaults()).authorizeHttpRequests(r -> r.requestMatchers(\"/docket\").hasRole(\"AUDITOR\")"
                +".anyRequest().permitAll()).build(); }"
                +"@Bean @Order(1) SecurityFilterChain key(HttpSecurity http) { return http.securityMatcher(\"/verify-key\")"
                +".addFilterBefore(new KeyGate(), UsernamePasswordAuthenticationFilter.class)"
                +".authorizeHttpRequests(r -> r.anyRequest().permitAll()).build(); }}");
        write(root.resolve("KeyGate.java"),"import org.springframework.web.filter.OncePerRequestFilter; "
                +"import jakarta.servlet.http.*; import jakarta.servlet.FilterChain; "
                +"class KeyGate extends OncePerRequestFilter { "
                +"protected void doFilterInternal(HttpServletRequest req,HttpServletResponse res,FilterChain chain) "
                +"throws Exception { if (!\"fixtureOpaqueExample\".equals(req.getHeader(\"X-Verification\"))) {res.sendError(401); return;} "
                +"chain.doFilter(req,res); } }");
        Path out=temp.resolve("overview");
        check(cli("-s",root.toString(),"-o",out.toString(),"-f","xlsx,json","-b","http://localhost:8080")==3,"overview fixture actual report");
        List<List<String>> table=sheet(out.resolve("01-API-Analysis.xlsx"),1);
        List<String> first=Arrays.asList("API-001","접수 현황 확인","GET","/docket","해당 없음","해당 없음","N","해당 없음",
                "해당 없음","해당 없음","HTTP Basic","ROLE_AUDITOR","생성 보류 (호출 주소·입력·인증 조건 확인 필요)",
                "Api.java:4","접수 현황의 접근 가능 여부를 확인합니다.","","","");
        check(table.size()==5&&table.get(1).equals(first),"all 18 independently expected cell values: "+table.get(1));
        check(table.get(2).get(2).equals("미지정 (ANY)")&&table.get(2).get(5).equals("$"),"methodless route represented once");
        check(table.get(3).get(4).equals("body.incoming")&&table.get(3).get(5).equals("outgoing"),
                "independent accessors keep direction and actual wire aliases: "+table.get(3));
        check(table.get(4).get(4).equals("header.X-Verification")&&table.get(4).get(10).equals("API Key")
                &&table.get(4).get(11).equals("인증 사용자")&&!read(out.resolve("analysis-result.json")).contains("fixtureOpaqueExample"),
                "registered verification gate contributes only its wire key and authentication method: "+table.get(4));
        check(ReportIntegrity.verify(out).matches(),"overview manifest hashes");
        Path legacy=Files.createDirectory(temp.resolve("legacy-access-source"));
        write(legacy.resolve("Api.java"),"import org.springframework.web.bind.annotation.*; import org.springframework.security.access.prepost.PreAuthorize; "
                +"@RestController class Api { @GetMapping(\"/review\") @PreAuthorize(\"hasAuthority('SCOPE_review') or hasRole('EDITOR')\") "
                +"void review(){} }");
        write(legacy.resolve("Security.java"),"import org.springframework.security.config.annotation.web.configuration.WebSecurityConfigurerAdapter; "
                +"import org.springframework.security.config.annotation.web.builders.HttpSecurity; "
                +"import org.springframework.security.config.annotation.method.configuration.EnableMethodSecurity; "
                +"@EnableMethodSecurity class Security extends WebSecurityConfigurerAdapter { protected void configure(HttpSecurity http) throws Exception {"
                +"http.authorizeRequests().antMatchers(\"/review\").hasRole(\"AUDITOR\").anyRequest().denyAll().and().httpBasic(); }}");
        Path legacyOut=temp.resolve("legacy-access");
        check(cli("-s",legacy.toString(),"-o",legacyOut.toString(),"-f","xlsx")==3,"legacy overview publication");
        List<String> legacyRow=sheet(legacyOut.resolve("01-API-Analysis.xlsx"),1).get(1);
        check(legacyRow.get(10).equals("HTTP Basic")&&legacyRow.get(11).equals("(ROLE_AUDITOR AND (SCOPE_review OR ROLE_EDITOR))"),
                "legacy chain and enabled method authorization preserve independent logic: "+legacyRow);
        registeredAccessFixture(temp);
        for(int count:new int[]{0,11,32}){
            StringBuilder generated=new StringBuilder("import org.springframework.web.bind.annotation.*; @RestController class Api {");
            for(int i=0;i<count;i++)generated.append("@GetMapping(\"/page/").append(i).append("\") String value").append(i).append("(){return \"ok\";}");
            write(root.resolve("Api.java"),generated.append("}").toString());
            Path generatedOut=temp.resolve("api-count-"+count);
            int status=cli("-s",root.toString(),"-o",generatedOut.toString(),"-f","xlsx","-r","security");
            check(status==0||status==3,"count fixture did not abort");
            List<List<String>> data=sheet(generatedOut.resolve("01-API-Analysis.xlsx"),1);
            check(data.size()==count+1&&data.stream().skip(1).map(cells->cells.get(0)).distinct().count()==count,
                    "exact number of visible APIs "+count);
        }
    }

    /** 등록 경로, 제외 경로, 미확정 등록과 공개 체인의 상호 작용을 실제 Excel에서 비교한다. */
    private static void registeredAccessFixture(Path temp)throws Exception{
        Path root=Files.createDirectory(temp.resolve("registered-access-source"));
        write(root.resolve("Api.java"),"import org.springframework.web.bind.annotation.*; @RestController class Api {"
                +"@GetMapping({\"/mvc/locked\",\"/mvc/public\",\"/servlet/locked\",\"/boot/locked\",\"/unverified/locked\",\"/other\"}) void route(){} }");
        write(root.resolve("Security.java"),"import org.springframework.context.annotation.Bean; import org.springframework.security.web.SecurityFilterChain; "
                +"import org.springframework.security.config.annotation.web.builders.HttpSecurity; "
                +"class Security { @Bean SecurityFilterChain config(HttpSecurity http) throws Exception {"
                +"return http.authorizeHttpRequests(r -> r.anyRequest().permitAll()).build(); }}");
        write(root.resolve("Registration.java"),"import org.springframework.context.annotation.Bean; import org.springframework.boot.web.servlet.FilterRegistrationBean; "
                +"import org.springframework.web.servlet.HandlerInterceptor; import org.springframework.web.servlet.config.annotation.*; "
                +"import org.springframework.web.filter.OncePerRequestFilter; import jakarta.servlet.http.*; import jakarta.servlet.FilterChain; "
                +"import jakarta.servlet.annotation.WebFilter; import org.springframework.boot.web.servlet.ServletComponentScan; "
                +"@ServletComponentScan class Scan { } "
                +"class Registration implements WebMvcConfigurer { public void addInterceptors(InterceptorRegistry registry) { "
                +"registry.addInterceptor(new MvcGate()).addPathPatterns(\"/mvc/**\").excludePathPatterns(\"/mvc/public\"); "
                +"registry.addInterceptor(new OpaqueGate()).addPathPatterns(\"/unverified/**\"); } "
                +"@Bean FilterRegistrationBean<ServletGate> register() { FilterRegistrationBean<ServletGate> bean=new FilterRegistrationBean<>(new ServletGate()); "
                +"bean.addUrlPatterns(\"/servlet/*\"); return bean;} } "
                +"class MvcGate implements HandlerInterceptor { public boolean preHandle(HttpServletRequest req,HttpServletResponse res,Object handler) throws Exception { "
                +"if (!\"mvcFixtureOpaqueExample\".equals(req.getHeader(\"X-Mvc-Proof\"))) {res.sendError(401); return false;} return true; }} "
                +"class OpaqueGate implements HandlerInterceptor {} "
                +"class ServletGate extends OncePerRequestFilter { protected void doFilterInternal(HttpServletRequest req,HttpServletResponse res,FilterChain chain) "
                +"throws Exception { if (!\"servletFixtureOpaqueExample\".equals(req.getHeader(\"X-Servlet-Proof\"))) {res.sendError(401); return;} chain.doFilter(req,res); }} "
                +"@WebFilter(\"/boot/*\") class ScannedGate extends OncePerRequestFilter { protected void doFilterInternal(HttpServletRequest req,HttpServletResponse res,FilterChain chain) "
                +"throws Exception { if (!\"scanFixtureOpaqueExample\".equals(req.getHeader(\"X-Scan-Proof\"))) {res.sendError(401); return;} chain.doFilter(req,res); }}");
        Path out=temp.resolve("registered-access");
        check(cli("-s",root.toString(),"-o",out.toString(),"-f","xlsx,json","-b","http://localhost:8080")==3,"registered access publication");
        List<List<String>> rows=sheet(out.resolve("01-API-Analysis.xlsx"),1);
        check(rows.size()==7,"registered access does not split API rows");
        Map<String,List<String>> byPath=new HashMap<>();
        for(List<String> row:rows.subList(1,rows.size()))byPath.put(row.get(3),row);
        for(String path:Arrays.asList("/mvc/locked","/servlet/locked","/boot/locked")){
            List<String> row=byPath.get(path);
            check(row!=null&&row.get(10).equals("API Key")&&row.get(11).equals("인증 사용자")&&row.get(12).startsWith("생성 보류"),
                    "registered validation protects its API: "+path+" "+row);
        }
        for(String path:Arrays.asList("/mvc/public","/other")){
            List<String> row=byPath.get(path);
            check(row!=null&&row.get(10).equals("인증 불필요")&&row.get(11).equals("전체 허용")&&row.get(12).contains("curl"),
                    "exclusion and unrelated path retain explicit public access: "+path+" "+row);
        }
        List<String> unknown=byPath.get("/unverified/locked");
        check(unknown!=null&&unknown.get(10).equals("판단 불가")&&unknown.get(11).equals("판단 불가")&&unknown.get(12).startsWith("생성 보류"),
                "unresolved registered validation prevents false public access: "+unknown);
        String json=read(out.resolve("analysis-result.json"));
        check(!json.contains("FixtureOpaqueExample")&&json.contains("header.X-Mvc-Proof")&&json.contains("header.X-Servlet-Proof"),
                "only the registered header names are available as evidence");
        check(io.javaapplicationanalyzer.report.ReportLanguage.of("en").text("전체 허용").equals("Public access allowed"),"fixed public access label in English");
        implicitFilterFixture(temp);
    }

    private static void implicitFilterFixture(Path temp)throws Exception{
        Path root=Files.createDirectory(temp.resolve("implicit-filter-source"));
        FixtureAccess.publicRoutes(root);
        write(root.resolve("Api.java"),"import org.springframework.web.bind.annotation.*; @RestController class Api { @GetMapping(\"/registered\") void route(){} }");
        write(root.resolve("Option.java"),"import org.springframework.stereotype.Component; import org.springframework.web.filter.OncePerRequestFilter; "
                +"import jakarta.servlet.http.*; import jakarta.servlet.FilterChain; abstract class BaseGate extends OncePerRequestFilter { "
                +"protected void doFilterInternal(HttpServletRequest req,HttpServletResponse res,FilterChain chain) throws Exception { "
                +"if (!\"autoFilterFixtureValue\".equals(req.getHeader(\"X-Managed-Key\"))) {res.sendError(401);return;} chain.doFilter(req,res); }} "
                +"abstract class Transition extends BaseGate {} @Component class Option extends Transition {}");
        Path conditional=temp.resolve("implicit-possible");
        check(cli("-s",root.toString(),"-o",conditional.toString(),"-f","xlsx")==3,"possible registration report");
        List<String> possible=sheet(conditional.resolve("01-API-Analysis.xlsx"),1).get(1);
        check(possible.get(10).equals("판단 불가")&&possible.get(11).equals("판단 불가")&&possible.get(12).startsWith("생성 보류"),
                "component registration possibility blocks an unconditional public claim");
        write(root.resolve("Boot.java"),"import org.springframework.boot.autoconfigure.SpringBootApplication; @SpringBootApplication class Boot { }");
        Path observed=temp.resolve("implicit-observed");
        check(cli("-s",root.toString(),"-o",observed.toString(),"-f","xlsx")==3,"Boot registration report");
        List<String> verified=sheet(observed.resolve("01-API-Analysis.xlsx"),1).get(1);
        check(verified.get(4).contains("header.X-Managed-Key")&&verified.get(10).equals("API Key")&&verified.get(11).equals("인증 사용자"),
                "auto-registered standard filter and its actual key are connected: "+verified);
        String program=read(root.resolve("Option.java"));
        write(root.resolve("Option.java"),program.replace("!\"autoFilterFixtureValue\".equals(req.getHeader(\"X-Managed-Key\"))",
                "req.getHeader(\"X-Managed-Key\")==null").replace("res.sendError(401)","res.setStatus(401)"));
        Path presence=temp.resolve("implicit-presence");
        check(cli("-s",root.toString(),"-o",presence.toString(),"-f","xlsx")==3,"inherited required header report");
        List<String> required=sheet(presence.resolve("01-API-Analysis.xlsx"),1).get(1);
        check(required.get(4).contains("header.X-Managed-Key")&&required.get(10).equals("판단 불가")&&required.get(12).startsWith("생성 보류"),
                "required input keeps its wire name without assuming value validation: "+required);
        write(root.resolve("Option.java"),program.replace("class Option extends Transition {}",
                "class Option extends Transition { protected boolean shouldNotFilter(HttpServletRequest request){return true;} }"));
        Path excluded=temp.resolve("implicit-excluded");
        check(cli("-s",root.toString(),"-o",excluded.toString(),"-f","xlsx")==3,"excluded inherited filter report");
        List<String> bypass=sheet(excluded.resolve("01-API-Analysis.xlsx"),1).get(1);
        check(bypass.get(10).equals("인증 불필요")&&bypass.get(11).equals("전체 허용")&&!bypass.get(4).contains("X-Managed-Key"),"constant filter exclusion preserves explicit public route");
    }

    /** 기존 출력 형태에서 루트 전송, 확정 헤더 및 부분 SQL의 구조화된 사실을 함께 확인한다. */
    private static void recheckBoundaries(Path temp)throws Exception{
        Path root=Files.createDirectory(temp.resolve("recheck-source"));
        FixtureAccess.publicRoutes(root);
        write(root.resolve("Ledger.java"),"import org.springframework.web.bind.annotation.*; import java.util.List; import jakarta.servlet.http.HttpServletResponse; "
                +"import org.springframework.http.ResponseEntity; import io.swagger.v3.oas.annotations.Operation; import org.springframework.jdbc.core.JdbcTemplate; "
                +"@RestController class Ledger { JdbcTemplate sql; "
                +"@PostMapping(\"/grades\") int[] grades(@RequestBody int[] creditScore){return creditScore;} "
                +"@PostMapping(\"/history\") void history(@RequestBody List<Integer> creditScores){} "
                +"@PostMapping(\"/unknown-array\") int[] raw(@RequestBody int[] values){return values;} "
                +"@GetMapping(\"/rating\") @Operation(description=\"개인 신용등급 반환\") ResponseEntity<String> rating(){return ResponseEntity.ok(\"B\");} "
                +"@GetMapping(\"/numbers\") @Operation(description=\"개인 신용점수 배열 반환\") int[] scores(){return new int[]{7};} "
                +"@GetMapping(\"/payment\") @Operation(description=\"상환 예정액을 반환합니다\") int amount(){return 5;} "
                +"@GetMapping(\"/ordinary\") String ordinary(){return \"ready\";} "
                +"@GetMapping(\"/write\") void write(HttpServletResponse res) throws Exception { res.setContentType(\"application/json\"); "
                +"res.getWriter().write(\"{\\\"creditScore\\\":7,\\\"status\\\":\\\"syntheticPayloadOnly\\\"}\"); } "
                +"@GetMapping(\"/opaque\") void opaque(HttpServletResponse res) { External.write(res); } "
                +"@GetMapping(path=\"/batch\",headers=\"X-Region=EAST\") String east(){return \"ready\";} "
                +"@GetMapping(path=\"/batch\",headers=\"x-region=WEST\") String west(){return \"ready\";} "
                +"@PostMapping(\"/adjust\") void adjust(@RequestParam int delta,@RequestParam String sku){ "
                +"sql.update(\"UPDATE STOCK SET ON_HAND=(ON_HAND+?)*2 WHERE PRODUCT_ID=?\",delta,sku); }}");
        Path out=temp.resolve("recheck-output");
        check(cli("-s",root.toString(),"-o",out.toString(),"-f","xlsx,json,html,postman,openapi","-b","http://localhost:8080")==3,"recheck representative publication");
        Map<String,List<String>> rows=new HashMap<>();
        List<List<String>> batch=new ArrayList<>();
        List<List<String>> report=sheet(out.resolve("01-API-Analysis.xlsx"),1);
        check(report.size()==13,"one physical row per mapping");
        for(List<String> cells:report.subList(1,report.size())){
            if(cells.get(3).equals("/batch"))batch.add(cells);
            else rows.put(cells.get(3),cells);
        }
        check(rows.get("/grades").get(7).equals("요청: body.[]\n응답: []"),"credit root array in both directions: "+rows.get("/grades"));
        check(rows.get("/history").get(7).equals("요청: body.[]")&&rows.get("/unknown-array").get(6).equals("판단 불가"),"generic root and insufficient array meaning");
        check(rows.get("/rating").get(7).equals("응답: $")&&rows.get("/numbers").get(7).equals("응답: []"),"explicit scalar and array return meaning");
        check(rows.get("/payment").get(6).equals("판단 불가")&&rows.get("/ordinary").get(6).equals("N"),"documented ambiguous amount preserves uncertainty and ordinary literal remains excluded");
        check(rows.get("/write").get(5).contains("creditScore")&&rows.get("/write").get(7).equals("응답: creditScore")
                &&rows.get("/opaque").get(5).equals("판단 불가"),"Servlet writes retain keys and unknown effects: "+rows.get("/write"));
        check(rows.get("/adjust").get(8).contains("STOCK")&&rows.get("/adjust").get(9).contains("ON_HAND, PRODUCT_ID"),"SQL RHS and WHERE preserve names: "+rows.get("/adjust"));
        check(batch.size()==2&&batch.stream().anyMatch(c->c.get(12).contains("X-Region: EAST"))
                &&batch.stream().anyMatch(c->c.get(12).contains("x-region: WEST")),"cURL reflects each required header condition");
        String json=read(out.resolve("analysis-result.json"));
        String postman=read(out.resolve("postman_collection.json"));
        check(!json.contains("syntheticPayloadOnly")&&postman.contains("EAST")&&postman.contains("WEST")&&!postman.contains("header_x_region"),"no raw Servlet value and Postman uses confirmed values");
        Map<String,Object> spec=map(JsonReader.parse(read(out.resolve("openapi.json"))));
        check(list(spec.get("x-jaa-omitted")).stream().map(ReportContractTest::map).filter(row->"/batch".equals(row.get("path"))).count()==2,
                "two parametrized operations remain separately represented as omissions");
    }

    /** 게시 형식 경계를 모두 통과한 데이터 경로와 안전한 요청 집합을 원천 기대값과 대조한다. */
    private static void boundaryAndPublication(Path temp)throws Exception{
        Path root=Files.createDirectory(temp.resolve("boundary-source"));
        write(root.resolve("Api.java"),"import org.springframework.web.bind.annotation.*; import java.util.*; import java.sql.*; "
                +"import jakarta.servlet.http.*; import org.springframework.core.io.Resource; import org.springframework.stereotype.Controller; "
                +"import io.swagger.v3.oas.annotations.Operation; @RestController class Api { Statement sql; "
                +"@GetMapping(\"/ready\") @Operation(summary=\"Read status\",description=\"Read status\") String a(){return \"ok\";} "
                +"@GetMapping(\"/ambiguous\") String b(@RequestParam String id,@RequestParam int amount){return \"ok\";} "
                +"@PostMapping(\"/income\") CustomerFinance income(@RequestBody CustomerFinance data){return data;} "
                +"@GetMapping(\"/fixed\") int c(){final int creditScore=700;return creditScore;} "
                +"@GetMapping(\"/file\") Resource d(){return new org.springframework.core.io.ByteArrayResource(new byte[]{1});} @GetMapping(\"/scalar\") String e(){return External.value();} "
                +"@PostMapping(\"/array\") List<String> f(@RequestBody List<String> body){return body;} "
                +"@GetMapping(path=\"/lookup/{creditScore}\",params={\"kind=batch\",\"!tracking\",\"mode!=old\"},headers=\"X-Channel\") void g(){} "
                +"@GetMapping(\"/flow\") void h(@RequestHeader Map<String,String> headers,HttpServletRequest req,HttpServletResponse res) throws Exception { "
                +"headers.get(\"X-Region\");res.getWriter().write(req.getParameter(\"creditScore\")); } "
                +"@GetMapping(\"/write\") void write(HttpServletResponse res) throws Exception {res.getWriter().write(\"ok\");} "
                +"@GetMapping(\"/nothing\") void empty(){} @GetMapping(\"/indirect\") void j(HttpServletResponse res){External.write(res);} "
                +"@GetMapping(\"/star\") void k() throws Exception {sql.executeQuery(\"SELECT * FROM CUSTOMER\");} "
                +"@GetMapping(\"/oauth\") String l(){return \"ok\";} @RequestMapping(\"/any\") void any(){} } "
                +"class CustomerFinance { public int annualIncome; public int outstandingDebt; } "
                +"@Controller class Views { @GetMapping(\"/view\") String view(){return \"page\";} }");
        write(root.resolve("Security.java"),"import org.springframework.context.annotation.Bean; import org.springframework.core.annotation.Order; "
                +"import org.springframework.security.config.Customizer; import org.springframework.security.web.SecurityFilterChain; "
                +"import org.springframework.security.config.annotation.web.builders.HttpSecurity; class Security { "
                +"@Bean @Order(1) SecurityFilterChain ready(HttpSecurity http) throws Exception {return http.securityMatcher(\"/ready\")"
                +".authorizeHttpRequests(r->r.anyRequest().permitAll()).build();} "
                +"@Bean @Order(2) SecurityFilterChain oauth(HttpSecurity http) throws Exception {return http.securityMatcher(\"/oauth\")"
                +".oauth2ResourceServer(c->c.jwt(Customizer.withDefaults())).authorizeHttpRequests(r->r.anyRequest().hasAuthority(\"SCOPE_credit.read\")).build();}} ");
        write(root.resolve("schema.sql"),"CREATE TABLE CUSTOMER (ID INT, NAME VARCHAR(40), UNUSED VARCHAR(8));");
        write(root.resolve("openapi.json"),"{\"openapi\":\"3.0.3\",\"components\":{\"securitySchemes\":{\"access\":{\"type\":\"oauth2\",\"flows\":{"
                +"\"clientCredentials\":{\"tokenUrl\":\"https://issuer.invalid/token\",\"scopes\":{\"credit.read\":\"Read credit\"}}}}}},"
                +"\"paths\":{\"/oauth\":{\"get\":{\"security\":[{\"access\":[\"credit.read\"]}]}}}}");
        Path out=temp.resolve("boundary-publication");
        check(cli("-s",root.toString(),"-o",out.toString(),"-f","xlsx,json,html,postman,openapi","-b","http://localhost:8080")==3,"boundary publication");
        List<List<String>> rows=sheet(out.resolve("01-API-Analysis.xlsx"),1);
        Map<String,List<String>> paths=new HashMap<>();
        for(List<String> row:rows.subList(1,rows.size()))paths.put(row.get(3),row);
        check(paths.size()==16&&rows.size()==17,"exact boundary API count");
        check(paths.get("/ready").get(1).equals("Read status")&&paths.get("/ready").get(14).equals("Read status"),"preserve declared English name and equal description");
        check(paths.get("/ambiguous").get(6).equals("판단 불가")&&paths.get("/scalar").get(6).equals("판단 불가"),"unknown field meaning is not a negative");
        check(paths.get("/fixed").get(6).equals("Y")&&paths.get("/fixed").get(7).equals("응답: $"),"scalar credit origin remains at the root");
        check(paths.get("/income").get(7).equals("요청: body.annualIncome, body.outstandingDebt\n응답: annualIncome, outstandingDebt"),"personal income and debt on both API directions");
        check(paths.get("/file").get(5).contains("파일 본문")&&paths.get("/file").get(6).equals("판단 불가"),"binary body and content uncertainty");
        check(paths.get("/array").get(4).contains("body.[]")&&paths.get("/array").get(5).contains("[]"),"array root bodies are visible");
        List<String> conditions=paths.get("/lookup/{creditScore}");
        check(conditions.get(4).contains("path.creditScore")&&conditions.get(4).contains("query.kind")&&conditions.get(4).contains("header.X-Channel")
                &&conditions.get(4).contains("query.mode")&&!conditions.get(4).contains("tracking"),"positive, absent and unequal conditions retain their direction");
        List<String> servlet=paths.get("/flow");
        check(servlet.get(4).contains("header.X-Region")&&!servlet.get(4).contains("header.headers")&&servlet.get(4).contains("query.creditScore")
                &&servlet.get(7).contains("응답: $"),"actual servlet and aggregate keys and response origin: "+servlet);
        check(paths.get("/write").get(5).equals("$")&&paths.get("/nothing").get(5).equals("해당 없음")
                &&paths.get("/indirect").get(5).equals("판단 불가")&&!paths.get("/view").get(5).contains("$"),"body effects, absence, uncertainty and views");
        check(paths.get("/star").get(9).contains("CUSTOMER: ID, NAME, UNUSED"),"DDL star evidence reaches business columns: "+paths.get("/star"));
        check(paths.get("/oauth").get(10).equals("OAuth 2.0 (JWT)")&&paths.get("/oauth").get(11).equals("SCOPE_credit.read"),"compatible source OAuth survives spec comparison");
        Map<String,Object> result=map(JsonReader.parse(read(out.resolve("analysis-result.json"))));
        List<Map<String,Object>> apis=new ArrayList<>();
        for(Object item:list(result.get("records"))){Map<String,Object> record=map(item);if(record.containsKey("apiOverview"))apis.add(record);}
        Set<String> ids=new HashSet<>();
        for(Map<String,Object> record:apis){Map<String,Object> fields=map(record.get("fields"));String path=(String)fields.get("PATH");
            check(ids.add((String)fields.get("API_ID"))&&map(record.get("apiOverview")).get("displayId").equals(paths.get(path).get(0)),"stable and display identity "+path);
            if(!path.equals("/ready"))check(!"GENERATED".equals(record.get("requestStatus"))&&!fields.containsKey("CURL"),"unresolved or protected request is withheld: "+path);
        }
        Map<String,Object> manifest=map(JsonReader.parse(read(out.resolve("manifest.json"))));
        check(ids.size()==Integer.parseInt(manifest.get("apiCount").toString())&&"1".equals(manifest.get("requestCount").toString()),"shared inventory and single public request");
        Map<String,Object> open=map(JsonReader.parse(read(out.resolve("openapi.json"))));
        Set<String> openIds=new HashSet<>();
        for(Object group:map(open.get("paths")).values())for(Object operation:map(group).values())
            check(openIds.add((String)map(operation).get("operationId")),"unique OpenAPI operation");
        for(Object omission:list(open.get("x-jaa-omitted")))check(openIds.add((String)map(omission).get("apiId")),"disjoint OpenAPI omission");
        check(openIds.equals(ids),"OpenAPI operations and omission partition the same APIs");
        Set<String> unresolved=new HashSet<>();
        for(Object item:list(JsonReader.parse(read(out.resolve("postman-unresolved.json"))))){
            Map<String,Object> record=map(item);
            if("API".equals(record.get("rowType")))check(unresolved.add((String)record.get("apiId")),"no duplicate Postman omission");
        }
        String postman=read(out.resolve("postman_collection.json")),html=read(out.resolve("index.html"));
        check(unresolved.size()==ids.size()-1&&ids.stream().filter(id->!unresolved.contains(id)).allMatch(postman::contains)
                &&unresolved.stream().noneMatch(postman::contains)&&ids.stream().allMatch(html::contains),"Postman and HTML share the API identities");
    }
    /** 전체 분석 결과를 다시 읽고 마스터와 상세의 실제 항목·ID·값을 확인한다. */
    public static void main(String[] args)throws Exception{
        Path temp=Files.createTempDirectory("jaa-report-contract-");try{
            sourceSets(temp);
            overviewFixture(temp);
            boundaryAndPublication(temp);
            recheckBoundaries(temp);
            Path root=Files.createDirectory(temp.resolve("source"));
            write(root.resolve("Api.java"),"package example; import org.springframework.web.bind.annotation.*; import javax.validation.constraints.Size; import javax.net.ssl.HostnameVerifier; import javax.net.ssl.SSLSession; import javax.net.ssl.X509TrustManager; import java.security.cert.X509Certificate; import org.slf4j.Logger; @RestController class Api { Logger log; @PostMapping(\"/score\") Score score(@RequestBody Request req){return new Score();} @GetMapping(\"/decimal\") Decimal decimal(@RequestParam double amount){return new Decimal();} @GetMapping(\"/log\") String log(@RequestParam String phoneNo){log.info(phoneNo);return phoneNo;} } class Request { @Size(min=3,max=10) public String phoneNo; public int creditScore; } class Score { public double creditScore; public String accountNo; } class Decimal { public double amount; } class BadHost implements HostnameVerifier {public boolean verify(String host,SSLSession session){return true;}} class GoodHost implements HostnameVerifier {public boolean verify(String host,SSLSession session){return false;}} class BadTrust implements X509TrustManager {public void checkServerTrusted(X509Certificate[] chain,String authType){} public void checkClientTrusted(X509Certificate[] chain,String authType){throw new SecurityException();} public X509Certificate[] getAcceptedIssuers(){return null;}} class FakeHost {public boolean verify(String host,SSLSession session){return true;}} ");
            write(root.resolve("openapi.json"),"{\"openapi\":\"3.0.3\",\"paths\":{\"/score\":{\"post\":{\"summary\":\"신용 점수 조회\",\"requestBody\":{\"content\":{\"application/json\":{\"schema\":{\"type\":\"object\",\"properties\":{\"phoneNo\":{\"type\":\"string\"},\"creditScore\":{\"type\":\"integer\"}}}}}},\"responses\":{\"200\":{\"content\":{\"application/json\":{\"schema\":{\"type\":\"object\",\"properties\":{\"creditScore\":{\"type\":\"number\"},\"accountNo\":{\"type\":\"string\"}}}}}}}}}}}} ");
            Inventory inv=new SourceScanner().scan(root);Settings settings=Settings.defaults();JavaSourceAnalyzer.Result result=new JavaSourceAnalyzer(settings).analyze(inv,null);new SpecAnalyzer(settings).analyze(inv,result);
            Row score=api(result,"/score"),decimal=api(result,"/decimal");
            check(score.requestStructure instanceof Map&&((Map<?,?>)score.requestStructure).get("phoneNo").toString().length()>=3&&((Map<?,?>)score.requestStructure).get("phoneNo").toString().length()<=10,"supported size produces validated sample");
            check(score.fieldFacts.stream().anyMatch(f->f.direction.equals("REQ")&&f.path.equals("phoneNo")&&f.wireType.equals("string")),"field declaration independent of sample");
            check(score.fieldFacts.stream().anyMatch(f->f.direction.equals("RES")&&f.path.equals("creditScore")&&f.wireType.equals("number")),"actual floating declaration");
            check(!score.get("SPEC_DIFF").contains("명세 필드: REQ / body / phoneNo")&&!score.get("SPEC_DIFF").contains("타입 차이: RES/body/creditScore"),"cross compare actual types");
            check(decimal.get("RESPONSE_SAMPLE").contains("1.25"),"floating response sample numeric");
            check(decimal.get("POSTMAN_ID").startsWith("API-"),"floating query sample generated");
            List<Row> confirmed=new ArrayList<>();for(Row r:result.rows)if(r.confirmedIssue)confirmed.add(r);
            check(confirmed.size()==2,"only two explicit TLS bypass methods");
            check(confirmed.stream().anyMatch(r->r.issueRule.equals("TLS_HOSTNAME_ACCEPT_ALL"))&&confirmed.stream().anyMatch(r->r.issueRule.equals("TLS_TRUST_EMPTY")),"two distinct TLS rules");
            for(Row r:confirmed){SecurityRules.policy(r,settings,LocalDate.of(2026,11,28));SecurityRules.summarize(r);check(r.get("FINDING_COUNT").equals("1")&&r.get("SUSPECT_COUNT").isEmpty(),"confirmed not suspected");check(SecurityRules.policyFailed(r,"HIGH")&&!SecurityRules.policyFailed(r,"CRITICAL"),"policy threshold");}
            Row suspect=SecurityRules.candidate("WEAK_DIGEST","Other.java:1","example");SecurityRules.policy(suspect,settings,LocalDate.of(2026,11,28));check(!SecurityRules.policyFailed(suspect,"LOW"),"suspected not policy failure");
            Path out=temp.resolve("result");check(cli("--source",root.toString(),"--output",out.toString(),"--fail-on","high")==3,"partial exit priority");
            try(ZipFile book=new ZipFile(out.resolve("01-API-Analysis.xlsx").toFile())){
                DocumentBuilderFactory factory=DocumentBuilderFactory.newInstance();factory.setNamespaceAware(true);
                factory.setFeature("http://apache.org/xml/features/disallow-doctype-decl",true);
                Document sheet=factory.newDocumentBuilder().parse(book.getInputStream(book.getEntry("xl/worksheets/sheet1.xml")));
                NodeList columns=sheet.getElementsByTagNameNS("http://schemas.openxmlformats.org/spreadsheetml/2006/main","col");
                check(columns.getLength()==18,"physical spreadsheet columns");
                for(int i=0;i<columns.getLength();i++)check(!((Element)columns.item(i)).hasAttribute("hidden"),"no hidden column");
                String ns="http://schemas.openxmlformats.org/spreadsheetml/2006/main";
                NodeList rows=sheet.getElementsByTagNameNS(ns,"row");
                check(rows.getLength()==4,"header plus three declared API rows");
                check("C2".equals(((Element)sheet.getElementsByTagNameNS(ns,"pane").item(0)).getAttribute("topLeftCell")),"fixed header and two columns");
                check("A1:R4".equals(((Element)sheet.getElementsByTagNameNS(ns,"autoFilter").item(0)).getAttribute("ref")),"complete filter range");
                for(int i=1;i<rows.getLength();i++){
                    Element row=(Element)rows.item(i);
                    check(!row.hasAttribute("hidden")&&Integer.parseInt(row.getAttribute("ht"))<=48&&row.getElementsByTagNameNS(ns,"c").getLength()==18,
                            "bounded one-row API with styled blanks");
                }
            }
            Map<String,Object> manifest=map(JsonReader.parse(read(out.resolve("manifest.json"))));check(Boolean.TRUE.equals(manifest.get("policyFailed")),"manifest records known policy breach");check(map(manifest.get("physicalSheets")).size()==1,"physical sheets recorded");
            Map<String,Object> model=map(JsonReader.parse(read(out.resolve("analysis-result.json"))));List<Object> details=list(model.get("detailRecords"));
            Map<String,Object> projectRecord=list(model.get("records")).stream().map(ReportContractTest::map).filter(x->"PROJECT".equals(map(x.get("fields")).get("ENTRY_ID"))).findFirst().get();
            List<Object> evaluations=list(map(projectRecord.get("facts")).get("ruleEvaluations"));
            Map<String,Object> hostEval=evaluations.stream().map(ReportContractTest::map).filter(x->x.get("ruleId").equals("TLS_HOSTNAME_ACCEPT_ALL")).findFirst().get();
            check(hostEval.get("outcomes").equals(Collections.singletonList("FINDING"))&&list(hostEval.get("findingIds")).size()==1&&hostEval.get("coverage").equals("COMPLETE")&&((Number)hostEval.get("expectedSites")).intValue()==2&&((Number)hostEval.get("evaluatedSites")).intValue()==2,"two independent direct HostnameVerifier declarations evaluated; fake host excluded");
            Map<String,Object> logEval=evaluations.stream().map(ReportContractTest::map).filter(x->x.get("ruleId").equals("PRIVACY_LOG")).findFirst().get();
            check(logEval.get("outcomes").equals(Collections.singletonList("SUSPECTED"))&&list(logEval.get("findingIds")).size()==1,"project suspect not erased");
            Map<String,Object> absent=evaluations.stream().map(ReportContractTest::map).filter(x->x.get("ruleId").equals("WEAK_DIGEST")).findFirst().get();
            check(absent.get("outcomes").equals(Collections.singletonList("NOT_APPLICABLE"))&&absent.get("coverage").equals("COMPLETE")&&((Number)absent.get("expectedSites")).intValue()==0&&list(absent.get("findingIds")).isEmpty(),"independently enumerated zero static targets; not runtime safety");
            check(map(projectRecord.get("fields")).get("RULE_RESULTS").toString().contains("TLS_HOSTNAME_ACCEPT_ALL / FINDING"),"project display matches model");
            long fieldRows=details.stream().map(ReportContractTest::map).filter(d->d.get("sheet").equals("API 상세")&&d.get("kind").equals("필드 선언")&&d.get("entryId").equals(score.get("ENTRY_ID"))).count();check(fieldRows==5,"one row per declared body parameter and DTO field");
            List<List<String>> master=sheet(out.resolve("01-API-Analysis.xlsx"),1);
            check(master.get(0).equals(Arrays.asList("API ID","API 한글명","HTTP Method","API URI","요청 데이터","응답 데이터",
                    "개인신용정보 포함 여부","개인신용정보 항목명","DB 테이블명","DB 컬럼명","인증방식","API 권한","API 호출 예시 (cURL)",
                    "소스 위치","API 설명","비고1","비고2","비고3")),"fixed approved header order");
            for(List<String> row:master.subList(1,master.size()))check(row.subList(0,15).stream().noneMatch(v->v.trim().isEmpty()),"A through O required");
            List<String> credit=master.stream().filter(row->row.get(3).equals("/score")).findFirst().get();
            check(credit.get(4).contains("body.creditScore")&&credit.get(5).contains("creditScore")&&"Y".equals(credit.get(6))
                    &&credit.get(7).equals("요청: body.creditScore\n응답: creditScore"),"directional credit keys exclude unresolved account number");
            check(Files.notExists(out.resolve("02-Analysis-Details.xlsx")),"no detail workbook");
            check(details.stream().map(ReportContractTest::map).anyMatch(d->d.get("kind").equals("보안 이슈")&&d.toString().contains("TLS_HOSTNAME_ACCEPT_ALL")),"JSON details retain issue guidance");
            // 실제 행 상한보다 작은 시험 상한으로 논리 레코드의 경계를 검증한다.
            List<XlsxWriter.Column> cols=Arrays.asList(new XlsxWriter.Column("ID",20,0),new XlsxWriter.Column("내용",20,0));List<List<Object>> rows=new ArrayList<>();for(int i=0;i<9;i++)rows.add(Arrays.asList("ID-"+i,"한글 데이터 "+i));Path split=temp.resolve("split.xlsx");List<String> names=new XlsxWriter(7).write(split,Collections.singletonList(new XlsxWriter.Sheet("상한 시험","상한 시험","합성 데이터",cols,rows,1)));check(names.equals(Arrays.asList("상한 시험","상한 시험 (2)","상한 시험 (3)")),"physical sheet split");List<String> recovered=new ArrayList<>();for(int i=1;i<=names.size();i++){List<List<String>> data=sheet(split,i,2);check(data.size()<=5,"physical sheet capacity");for(int j=1;j<data.size();j++)recovered.add(data.get(j).get(0));}check(recovered.equals(Arrays.asList("ID-0","ID-1","ID-2","ID-3","ID-4","ID-5","ID-6","ID-7","ID-8")),"sheet split preserves every record");
            // 사용자 계약의 통합 파일 단일 시트를 지키며 물리 한도를 파일 파트로 넘긴다.
            Path fileParts=temp.resolve("parts.xlsx");Map<String,List<String>> physical=new XlsxWriter(7).writeParts(fileParts,Collections.singletonList(new XlsxWriter.Sheet("통합","통합","합성 데이터",cols,rows,1)));check(physical.keySet().equals(new LinkedHashSet<>(Arrays.asList("parts.xlsx","parts-part002.xlsx","parts-part003.xlsx"))),"physical file split recorded");recovered.clear();for(Map.Entry<String,List<String>> part:physical.entrySet()){check(part.getValue().equals(Collections.singletonList("통합")),"single sheet per master part");Path file=temp.resolve(part.getKey());try(ZipFile book=new ZipFile(file.toFile())){check(book.getEntry("xl/worksheets/sheet2.xml")==null,"no extra master sheet");}List<List<String>> data=sheet(file,1,2);for(int j=1;j<data.size();j++)recovered.add(data.get(j).get(0));}check(recovered.equals(Arrays.asList("ID-0","ID-1","ID-2","ID-3","ID-4","ID-5","ID-6","ID-7","ID-8")),"file parts preserve every record");

            // 독립 분석 결과는 여러 산출물 및 서로 다른 정책 평가에 재사용할 수 있어야 한다.
            List<String> stages=new ArrayList<>();AnalysisPipeline.Result pipeline=AnalysisPipeline.analyze(inv,settings,(stage,count)->stages.add(stage));
            check(stages.size()==5&&new HashSet<>(stages).size()==5,"pipeline stage contract");
            Row original=api(pipeline.analysis,"/score");Map<String,String> originalFields=new LinkedHashMap<>(original.cells);
            Path first=Files.createDirectory(temp.resolve("projection-first")),second=Files.createDirectory(temp.resolve("projection-second")),other=Files.createDirectory(temp.resolve("projection-other"));
            AnalysisReporter reporter=new AnalysisReporter();OutputPlan jsonOnly=new OutputPlan("json",null);
            check(reporter.write(first,pipeline.declarations,pipeline.analysis,jsonOnly,settings)==AnalysisOutcome.PARTIAL,"standalone pipeline output");
            check(reporter.write(second,pipeline.declarations,pipeline.analysis,jsonOnly,settings)==AnalysisOutcome.PARTIAL,"repeat same pipeline output");
            check(Arrays.equals(Files.readAllBytes(first.resolve("analysis-result.json")),Files.readAllBytes(second.resolve("analysis-result.json"))),"same analysis repeated projection byte equality");
            check(Arrays.equals(Files.readAllBytes(first.resolve("manifest.json")),Files.readAllBytes(second.resolve("manifest.json"))),"same analysis repeated manifest byte equality");
            check(original.cells.equals(originalFields)&&original.policyDecisions.isEmpty()&&original.get("RULE_RESULTS").isEmpty(),"renderer never changes original row");
            Path cfg=temp.resolve("override.yml");write(cfg,"security:\n  severityOverrides:\n    TLS_HOSTNAME_ACCEPT_ALL: CRITICAL\n");
            Settings override=Settings.load(root,Collections.singletonMap("--config",cfg.toString()));
            reporter.write(other,pipeline.declarations,pipeline.analysis,jsonOnly,override);
            check(!read(first.resolve("analysis-result.json")).contains("위험도 재정의 HIGH → CRITICAL")&&read(other.resolve("analysis-result.json")).contains("위험도 재정의 HIGH → CRITICAL"),"different policy isolated from original rendering");
            check(pipeline.analysis.rows.stream().noneMatch(r->r.get("POLICY").contains("HIGH → CRITICAL")),"changed policy does not contaminate analysis");
            Path postmanOnly=Files.createDirectory(temp.resolve("postman-only"));reporter.write(postmanOnly,pipeline.declarations,pipeline.analysis,new OutputPlan("postman",null),settings);
            check(!Files.exists(postmanOnly.resolve("analysis-result.json"))&&Files.isRegularFile(postmanOnly.resolve("postman_collection.json")),"selected format does not create unselected output");
            check(map(JsonReader.parse(read(postmanOnly.resolve("manifest.json")))).get("apiCount").equals(map(JsonReader.parse(read(first.resolve("manifest.json")))).get("apiCount")),"format selection preserves complete analysis count");
            Path enCfg=temp.resolve("english.yml");write(enCfg,"report:\n  language: en\n");
            Settings english=Settings.load(root,Collections.singletonMap("--config",enCfg.toString()));
            Path enDir=Files.createDirectory(temp.resolve("english"));reporter.write(enDir,pipeline.declarations,pipeline.analysis,new OutputPlan("xlsx,json,html,postman,openapi",null),english);
            Map<String,Object> koDoc=map(JsonReader.parse(read(first.resolve("analysis-result.json")))), enDoc=map(JsonReader.parse(read(enDir.resolve("analysis-result.json"))));
            List<Object> koRecords=list(koDoc.get("records")),enRecords=list(enDoc.get("records"));
            check(koRecords.size()==enRecords.size(),"language preserves record count");
            for(int i=0;i<koRecords.size();i++){Map<String,Object> k=map(koRecords.get(i)),e=map(enRecords.get(i));check(k.get("facts").equals(e.get("facts"))&&(map(k.get("fields")).get("ROW_TYPE").equals("PROJECT")||k.get("fields").equals(e.get("fields"))&&k.get("items").equals(e.get("items"))),"language preserves canonical model "+i);}
            check(sheet(enDir.resolve("01-API-Analysis.xlsx"),1).get(0).contains("Personal Credit Fields"),"English actual XLSX header");
            check(read(enDir.resolve("index.html")).contains("lang=\"en\"")&&read(enDir.resolve("index.html")).contains("JAA Analysis Report"),"English actual HTML");
            check(read(enDir.resolve("postman_collection.json")).contains("JAA API Test Samples")&&read(enDir.resolve("openapi.json")).contains("JAA Source Declaration Analysis"),"English request documentation");
            check(read(enDir.resolve("analysis-result.json")).contains("Use default hostname verification and remove bypass"),"English security guidance");
            List<Object> detailedRules=list(enDoc.get("ruleCatalogDetails"));
            check(detailedRules.size()==list(koDoc.get("ruleCatalog")).size()&&enDoc.get("diagnosticsFile").equals("diagnostics.json"),
                    "built-in catalog and diagnostic reference available without custom settings");
            Map<String,Object> authorization=detailedRules.stream().map(ReportContractTest::map)
                    .filter(rule->rule.get("id").equals("API_AUTHZ")).findFirst().get();
            check(authorization.get("evidenceType").equals("CORRELATION")&&authorization.get("technology").toString().contains("Spring Security"),
                    "rule technology and evidence category are specific to the detection");
            check(authorization.get("detection").toString().contains("public filter path")
                    &&list(enDoc.get("ruleCatalog")).stream().anyMatch(rule->rule.toString().contains("public filter path")),
                    "English rule summary and detailed guide agree");
            StringWriter ruleList=new StringWriter();
            int ruleCommand=JaaCli.run(new String[]{"--list-rules","-s",root.toString(),"-c",enCfg.toString()},new PrintWriter(ruleList),new PrintWriter(ruleList));
            check(ruleCommand==0&&ruleList.toString().contains("public filter path"),"CLI rule summary uses configured language");
            Row rate=SecurityRules.candidate("RATE_LIMIT","Example.java:1","rate-test");
            ReportLanguage en=ReportLanguage.of("en");
            for(String key:Arrays.asList("REASONS","IMPACTS","FIXES","ALTERNATIVES","SAFE_EXAMPLES","CHECKS")){
                String guide=rate.get(key);
                check(!guide.isEmpty()&&!en.text(guide).equals(guide),"English rate limit guidance "+key);
            }
            check(ReportIntegrity.verify(enDir).matches(),"English report integrity");
            Row shared=SecurityRules.candidate("WEAK_DIGEST","Other.java:1","shared");Row one=new Row("entry-one","API","API 상세"),two=new Row("entry-two","API","API 상세"),linked=new Row("sql-one","UNLINKED","DB·SQL");
            SecurityRules.link(one,shared);SecurityRules.link(two,shared);one.relatedSql.put("sql-one",linked);linked.relatedSql.put("entry-one",one);
            one.add("REQ_BODY","a\nb");one.add("REQ_BODY","c");one.mapperScopes.put("m",new TreeSet<>(Collections.singleton("a")));
            one.requestStructure=Json.object("values",new ArrayList<>(Collections.singletonList("first")));
            List<Row> copies=Row.projectionRows(Arrays.asList(one,two,linked));Row firstCopy=copies.get(0),secondCopy=copies.get(1);
            check(firstCopy!=one&&firstCopy.issueRecords.values().iterator().next()==secondCopy.issueRecords.values().iterator().next()&&firstCopy.issueRecords.values().iterator().next()!=shared,"shared issue graph identity preserved and isolated");
            check(firstCopy.relatedSql.get("sql-one")==copies.get(2)&&copies.get(2).relatedSql.get("entry-one")==firstCopy,"cyclic relation graph copy");
            check(firstCopy.items("REQ_BODY").equals(Arrays.asList("a\nb","c")),"contribution boundaries preserved in copied row");
            firstCopy.mapperScopes.get("m").add("b");list(map(firstCopy.requestStructure).get("values")).add("second");firstCopy.add("REQ_BODY","d");
            check(one.mapperScopes.get("m").size()==1&&list(map(one.requestStructure).get("values")).size()==1&&one.items("REQ_BODY").size()==2,"nested mutable containers isolated");
            Row.FrozenGraph graph=Row.freeze(Arrays.asList(one,two,linked));one.add("REQ_BODY","after");one.mapperScopes.get("m").add("after");
            List<Row> frozen=graph.project();check(frozen.get(0).items("REQ_BODY").equals(Arrays.asList("a\nb","c"))&&frozen.get(0).mapperScopes.get("m").size()==1,"snapshot isolated from original mutation");
            check(frozen.get(0).relatedSql.get("sql-one")==frozen.get(2)&&frozen.get(2).relatedSql.get("entry-one")==frozen.get(0),"snapshot cycle preserved");
            frozen.get(0).add("REQ_BODY","mutated projection");check(graph.project().get(0).items("REQ_BODY").size()==2,"fresh projection independent");
            Path snapDir=Files.createDirectory(temp.resolve("snapshot-projection"));check(reporter.write(snapDir,pipeline.snapshot,jsonOnly,settings)==AnalysisOutcome.PARTIAL,"snapshot output outcome");
            String legacyProjection=read(first.resolve("analysis-result.json"));
            String snapshotProjection=read(snapDir.resolve("analysis-result.json"));
            if(!snapshotProjection.equals(legacyProjection)){
                int difference=0,common=Math.min(legacyProjection.length(),snapshotProjection.length());
                while(difference<common&&legacyProjection.charAt(difference)==snapshotProjection.charAt(difference))difference++;
                throw new AssertionError("snapshot vs legacy projection at "+difference+" / "
                        +legacyProjection.substring(difference,Math.min(legacyProjection.length(),difference+145))+" / "
                        +snapshotProjection.substring(difference,Math.min(snapshotProjection.length(),difference+145)));
            }
            check(snapshotProjection.equals(legacyProjection),"snapshot vs legacy projection byte equality");
            check(Arrays.equals(Files.readAllBytes(first.resolve("manifest.json")),Files.readAllBytes(snapDir.resolve("manifest.json"))),"snapshot vs legacy manifest equality");
            Path ownedDir=Files.createDirectory(temp.resolve("owned-projection"));check(reporter.write(ownedDir,AnalysisPipeline.analyzeForPublication(inv,settings,(stage,count)->{}),jsonOnly,settings)==AnalysisOutcome.PARTIAL,"owned analysis output outcome");
            check(Arrays.equals(Files.readAllBytes(first.resolve("analysis-result.json")),Files.readAllBytes(ownedDir.resolve("analysis-result.json"))),"owned vs defensive analysis JSON equality");
            check(Arrays.equals(Files.readAllBytes(first.resolve("manifest.json")),Files.readAllBytes(ownedDir.resolve("manifest.json"))),"owned vs defensive manifest equality");
            try{pipeline.snapshot.coverage.clear();throw new AssertionError("mutable coverage");}catch(UnsupportedOperationException expected){checks++;}
            try{pipeline.snapshot.impact.relations.get(0).clear();throw new AssertionError("mutable relation");}catch(UnsupportedOperationException expected){checks++;}
            check(map(JsonReader.parse(read(snapDir.resolve("manifest.json")))).get("analysisCoverage").equals(map(JsonReader.parse(read(snapDir.resolve("analysis-result.json")))).get("analysisCoverage")),"shared coverage ledger");
            check(pipeline.snapshot.ledger.stages.size()==io.javaapplicationanalyzer.model.AnalysisCoverage.Stage.values().length,"distinct coverage stages");
            check(pipeline.snapshot.ledger.stages.stream().filter(e->e.stage==io.javaapplicationanalyzer.model.AnalysisCoverage.Stage.PUBLICATION).allMatch(e->e.state==io.javaapplicationanalyzer.model.AnalysisCoverage.State.NOT_RUN),"publication follows snapshot");
            check(read(snapDir.resolve("analysis.log")).contains("발견 파일 "+pipeline.declarations.inventory.files.size()),"project log uses overall project, not module row");
            Row project=new Row("PROJECT","PROJECT","분석 진단");SecurityRules.evaluations(project,Arrays.asList(one,two,shared),settings);
            RuleEvaluationFact sharedEval=project.ruleEvaluations.stream().filter(f->f.ruleId.equals("WEAK_DIGEST")).findFirst().get();
            check(sharedEval.findingIds.equals(Collections.singletonList(shared.finding.id)),"shared finding deduplicated in project rule evidence");
            try{project.ruleEvaluations.clear();throw new AssertionError("mutable rules");}catch(UnsupportedOperationException expected){checks++;}
            try{sharedEval.findingIds.clear();throw new AssertionError("mutable rule evidence");}catch(UnsupportedOperationException expected){checks++;}
            Row multiline=new Row("x","API","API 상세");multiline.add("REQ_BODY","a\nb");multiline.add("REQ_BODY","c");check(multiline.items("REQ_BODY").equals(Arrays.asList("a\nb","c")),"embedded newline is not item boundary");
        }finally{try(java.util.stream.Stream<Path> files=Files.walk(temp)){for(Path p:files.sorted(Comparator.reverseOrder()).toArray(Path[]::new))Files.deleteIfExists(p);}}
        System.out.println("Report contract checks: "+checks+" passed");
    }
}
