package io.javaapplicationanalyzer;

import io.javaapplicationanalyzer.analysis.*;
import io.javaapplicationanalyzer.analysis.JavaSourceAnalyzer.Row;
import io.javaapplicationanalyzer.config.*;
import io.javaapplicationanalyzer.discovery.SourceScanner;
import io.javaapplicationanalyzer.model.Inventory;
import io.javaapplicationanalyzer.cli.JaaCli;
import java.io.*;
import java.nio.charset.StandardCharsets;
import java.nio.file.*;
import java.util.*;

/** 실제 로컬 JSON·YAML 명세와 소스 선언의 교차 분석 회귀 검사. */
public final class SpecAnalysisTest {
    private static int checks;
    private static void check(boolean ok,String name){checks++;if(!ok)throw new AssertionError(name);}
    private static void put(Path p,String v)throws IOException{Files.write(p,v.getBytes(StandardCharsets.UTF_8));}
    private static Row route(JavaSourceAnalyzer.Result r,String path){return r.rows.stream().filter(x->x.get("PATH").equals(path)).findFirst().orElseThrow(()->new AssertionError(path));}
    private static boolean invalid(String s){try{JsonReader.parse(s);return false;}catch(IllegalArgumentException expected){return true;}}
    /** 동일 경로·서로 다른 필드·원격 참조 차단·비밀 예제 제외를 확인한다. */
    public static void main(String[] args)throws Exception{
        check(JsonReader.parse("{\"a\":[true,null,\"한글\\u0020값\",-1.2e3]}") instanceof Map,"JSON scalar array");
        check(invalid("{\"a\":1,\"a\":2}"),"duplicate keys");check(invalid("[1,]"),"trailing comma");check(invalid("01"),"leading zero");check(invalid("\"\\uD800\""),"unpaired surrogate");
        check(invalid("\"\\u１２３４\""),"non-ASCII JSON escape digits rejected");
        check(JsonReader.parse("\"\\uD83D\\uDE00\"").equals("😀"),"paired surrogate escape accepted");
        Path temp=Files.createTempDirectory("jaa-spec-");try{Path root=Files.createDirectory(temp.resolve("source"));
            put(root.resolve("Api.java"),"package sample; import org.springframework.web.bind.annotation.*; @RestController class Api { /** 원래 업무명 */ @GetMapping(\"/score\") Data score(@RequestParam int code){return new Data();} @GetMapping(\"/sourceOnly\") String sourceOnly(){return null;} @GetMapping(\"/page\") String page(@RequestParam int pageSize){return null;} } class Data { public int value; public String phone; }");
            put(root.resolve("openapi.json"),"{\"openapi\":\"3.0.3\",\"paths\":{\"/score\":{\"get\":{\"summary\":\"신용정보 조회\",\"description\":\"신용평가 결과 조회\",\"tags\":[\"회원 관리\"],\"parameters\":[{\"name\":\"code\",\"in\":\"query\",\"required\":false,\"schema\":{\"type\":\"integer\"},\"description\":\"신용점수\",\"example\":\"SEEDED_SECRET_SPEC_001\"}],\"responses\":{\"200\":{\"content\":{\"application/json\":{\"schema\":{\"$ref\":\"#/components/schemas/Data\"}}}}}}},\"/page\":{\"get\":{\"parameters\":[{\"name\":\"pageSize\",\"in\":\"query\",\"required\":true,\"schema\":{\"type\":\"string\"}},{\"name\":\"extra\",\"in\":\"query\",\"schema\":{\"type\":\"string\"}}],\"responses\":{\"200\":{\"$ref\":\"https://example.invalid/remote.json\"}}}},\"/only\":{\"post\":{\"summary\":\"계좌정보 등록\",\"requestBody\":{\"content\":{\"application/json\":{\"schema\":{\"type\":\"object\",\"properties\":{\"creditScore\":{\"type\":\"integer\"}}}}}},\"responses\":{\"201\":{}}}}},\"components\":{\"schemas\":{\"Data\":{\"type\":\"object\",\"properties\":{\"value\":{\"type\":\"integer\",\"description\":\"신용점수\"},\"extra\":{\"type\":\"string\"}}}}}}");
            put(root.resolve("swagger.yml"),"swagger: '2.0'\npaths:\n  /legacy:\n    get:\n      summary: 이전 API\n      parameters:\n        - name: email\n          in: query\n          type: string\n      responses:\n        '200':\n          description: 성공\n");
            // 상대 로컬 참조는 실제 소속 파일을 기준으로 해석하고 루트 밖 참조는 열지 않는다.
            Path schemas=Files.createDirectory(root.resolve("schemas"));
            put(schemas.resolve("outer.json"),"{\"Data\":{\"$ref\":\"inner.json#/Data\"},\"Cycle\":{\"$ref\":\"#/Cycle\"}}");
            put(schemas.resolve("inner.json"),"{\"Data\":{\"type\":\"object\",\"properties\":{\"creditScore\":{\"type\":\"integer\"},\"email\":{\"type\":\"string\"}}}}");
            put(temp.resolve("outside.json"),"{\"type\":\"object\",\"properties\":{\"SEEDED_OUTSIDE_SECRET\":{\"type\":\"string\"}}}");
            put(root.resolve("openapi-refs.json"),"{\"openapi\":\"3.0.3\",\"paths\":{\"/refs\":{\"get\":{\"responses\":{\"200\":{\"content\":{\"application/json\":{\"schema\":{\"$ref\":\"schemas/outer.json#/Data\"}}}}}}},\"/escape\":{\"get\":{\"responses\":{\"200\":{\"content\":{\"application/json\":{\"schema\":{\"$ref\":\"../outside.json\"}}}}}}},\"/cycle\":{\"get\":{\"responses\":{\"200\":{\"content\":{\"application/json\":{\"schema\":{\"$ref\":\"schemas/outer.json#/Cycle\"}}}}}}}}}");
            put(schemas.resolve("composed.json"),"{\"items\":[{\"type\":\"object\",\"properties\":{\"creditScore\":{\"type\":\"integer\"}}},{\"type\":\"object\",\"properties\":{\"email\":{\"type\":\"string\"}},\"required\":[\"email\"]}],\"route\":{\"get\":{\"responses\":{\"200\":{\"content\":{\"application/json\":{\"schema\":{\"allOf\":[{\"$ref\":\"#/items/0\"},{\"$ref\":\"#/items/1\"}]}}}}}}}}");
            put(root.resolve("openapi-composition.json"),"{\"openapi\":\"3.0.3\",\"paths\":{\"/composed\":{\"$ref\":\"schemas/composed.json#/route\"},\"/badpath\":{\"$ref\":\"schemas/composed.json#/not-found\"},\"/conflicting\":{\"get\":{\"responses\":{\"200\":{\"content\":{\"application/json\":{\"schema\":{\"allOf\":[{\"properties\":{\"creditScore\":{\"type\":\"integer\"}}},{\"properties\":{\"creditScore\":{\"type\":\"string\"}}}]}}}}}}}}}");
            Settings settings=Settings.defaults();Inventory inv=new SourceScanner().scan(root,settings);JavaSourceAnalyzer.Result r=new JavaSourceAnalyzer(settings).analyze(inv,null);int requests=r.requests.size();new SpecAnalyzer(settings).analyze(inv,r);
            Row score=route(r,"/score"),page=route(r,"/page"),only=route(r,"/only"),legacy=route(r,"/legacy");check(score.get("NAME_KO").equals("신용정보 조회")&&score.get("PURPOSE").equals("신용평가 결과 조회"),"spec summary and purpose");check(score.get("SPEC_DIFF").contains("원래 업무명"),"source label preserved");check(score.get("REQ_CREDIT").equals("Y")&&score.get("RES_CREDIT").equals("Y"),"matching field description classification");check(score.get("SPEC_DIFF").contains("필수 여부 차이")&&score.get("SPEC_DIFF").contains("extra")&&score.get("SPEC_DIFF").contains("phone"),"parameter and field differences");check(score.get("STATUS_ERRORS").contains("200"),"response status declaration");check(page.get("SPEC_DIFF").contains("타입 차이")&&page.get("REQ_PI").equals("U"),"mismatch not N");check(page.get("DIAGNOSTICS").contains("외부/다른 파일"),"remote ref blocked");check(only.get("ROW_TYPE").equals("SPEC_ONLY")&&only.get("REQ_CREDIT").equals("Y"),"spec only record");check(legacy.get("ROW_TYPE").equals("SPEC_ONLY")&&legacy.get("REQ_PI").equals("Y"),"Swagger YAML 2.0");check(route(r,"/sourceOnly").get("SPEC_DIFF").contains("미발견"),"source only");check(r.requests.size()==requests,"spec only no generated execution");
            Row refs=route(r,"/refs"),escape=route(r,"/escape"),cycle=route(r,"/cycle");
            check(refs.get("RES_CREDIT").equals("Y")&&refs.get("RES_PI").equals("Y")&&refs.get("RESPONSE").contains("email"),"nested relative file reference");
            check(escape.get("RES_PI").equals("U")&&escape.get("DIAGNOSTICS").contains("범위 밖"),"outside root blocked");
            check(cycle.get("DIAGNOSTICS").contains("순환"),"cross-document cyclic reference diagnosed");
            Row composition=route(r,"/composed"),conflict=route(r,"/conflicting"),badPath=route(r,"/badpath");
            check(composition.get("METHOD").equals("GET")&&composition.get("RES_CREDIT").equals("Y")&&composition.get("RES_PI").equals("Y"),"local path reference and allOf array pointer fields");
            check(composition.get("RESPONSE").contains("email : string / 필수 Y"),"allOf required field");
            check(conflict.get("RES_CREDIT").equals("U")&&conflict.get("DIAGNOSTICS").contains("충돌"),"conflicting allOf type not inferred");
            check(badPath.get("METHOD").equals("ANY")&&badPath.get("DIAGNOSTICS").contains("참조 미해결"),"unresolved path retained");
            Path output=temp.resolve("out");check(JaaCli.run(new String[]{"--source",root.toString(),"--output",output.toString()},new PrintWriter(new StringWriter()),new PrintWriter(new StringWriter()))==3,"spec integration partial");String json=new String(Files.readAllBytes(output.resolve("analysis-result.json")),StandardCharsets.UTF_8);check(!json.contains("SEEDED_SECRET_SPEC_001")&&!json.contains("https://example.invalid/remote.json")&&!json.contains("SEEDED_OUTSIDE_SECRET"),"example secret and URL not copied");String unresolved=new String(Files.readAllBytes(output.resolve("postman-unresolved.json")),StandardCharsets.UTF_8);check(unresolved.contains("SPEC_ONLY"),"spec only unresolved request manifest");
        }finally{try(java.util.stream.Stream<Path> stream=Files.walk(temp)){for(Path p:stream.sorted(Comparator.reverseOrder()).toArray(Path[]::new))Files.deleteIfExists(p);}}
        verifyAlternativesAndIsolation();
        verifyCredentialInputs();
        verifyRequestContracts();
        verifyMalformedRequestShapes();
        System.out.println("Spec analysis checks: "+checks+" passed");
    }
    @SuppressWarnings("unchecked")
    private static Map<String,Object> object(Object value){return (Map<String,Object>)value;}
    private static void verifyMalformedRequestShapes()throws Exception {
        Path temp=Files.createTempDirectory("jaa-spec-shapes-");
        try {
            Path src=Files.createDirectory(temp.resolve("input"));
            FixtureAccess.publicRoutes(src);
            put(src.resolve("Api.java"),"import org.springframework.web.bind.annotation.*; @RestController class Api {"
                    +"@GetMapping(\"/parameters\") String a(){return \"ok\";}"
                    +"@GetMapping(\"/parameter\") String b(){return \"ok\";}"
                    +"@GetMapping(\"/content\") String c(){return \"ok\";}"
                    +"@GetMapping(\"/schema\") String d(){return \"ok\";}"
                    +"@GetMapping(\"/healthy\") String e(){return \"ok\";} }");
            put(src.resolve("openapi.json"),"{\"openapi\":\"3.0.3\",\"paths\":{"
                    +"\"/parameters\":{\"get\":{\"parameters\":null}},"
                    +"\"/parameter\":{\"get\":{\"parameters\":[null]}},"
                    +"\"/content\":{\"get\":{\"requestBody\":{\"content\":null}}},"
                    +"\"/schema\":{\"get\":{\"requestBody\":{\"content\":{\"application/json\":{\"schema\":null}}}}},"
                    +"\"/healthy\":{\"get\":{\"responses\":{\"200\":{\"content\":{\"application/json\":{\"schema\":null}}}}}}}}");
            Path out=temp.resolve("reports");
            int status=JaaCli.run(new String[]{"-s",src.toString(),"-o",out.toString(),"-b","http://localhost:8080","-f","json"},
                    new PrintWriter(new StringWriter()),new PrintWriter(new StringWriter()));
            check(status==3,"malformed request schema does not abort reporting");
            Map<String,Object> report=object(JsonReader.parse(new String(Files.readAllBytes(out.resolve("analysis-result.json")),StandardCharsets.UTF_8)));
            Map<String,Map<String,Object>> routes=new HashMap<>();
            for(Object record:(List<?>)report.get("records")){
                Map<String,Object> row=object(record);
                Map<String,Object> fields=object(row.get("fields"));
                if("API".equals(fields.get("ROW_TYPE")))routes.put(fields.get("PATH").toString(),row);
            }
            for(String path:Arrays.asList("/parameters","/parameter","/content","/schema")){
                Map<String,Object> row=routes.get(path);
                check(row!=null&&!"GENERATED".equals(row.get("requestStatus"))
                        &&Objects.toString(object(row.get("fields")).get("CURL"),"").isEmpty(),"malformed request blocks executable cURL: "+path);
            }
            check(routes.containsKey("/healthy")&&"GENERATED".equals(routes.get("/healthy").get("requestStatus")),
                    "response-only schema failure does not block a healthy request");
        } finally {
            try(java.util.stream.Stream<Path> walk=Files.walk(temp)){
                for(Path path:walk.sorted(Comparator.reverseOrder()).toArray(Path[]::new))Files.deleteIfExists(path);
            }
        }
    }
    private static void verifyRequestContracts()throws Exception{
        Path temp=Files.createTempDirectory("jaa-request-contracts-");
        try{
            Path root=Files.createDirectory(temp.resolve("source"));
            FixtureAccess.publicRoutes(root);
            put(root.resolve("Api.java"),"import org.springframework.web.bind.annotation.*; import jakarta.validation.constraints.*;"
                    +"@RestController class Api {"
                    +"@GetMapping(\"/number\") String number(@RequestParam int count){return \"ok\";}"
                    +"@GetMapping(\"/conflict\") String conflict(@RequestParam @Max(20) int count){return \"ok\";}"
                    +"@GetMapping(\"/codes\") String codes(@RequestParam java.util.List<String> tag){return \"ok\";}"
                    +"@GetMapping(\"/agreement\") String agreement(){return \"ok\";}"
                    +"@GetMapping(\"/security\") String security(){return \"ok\";}"
                    +"@GetMapping(\"/missingRef\") String missingRef(@RequestParam String q){return q;}"
                    +"@GetMapping(\"/externalRef\") String externalRef(@RequestParam String q){return q;}"
                    +"@GetMapping(\"/responseRef\") String responseRef(@RequestParam String q){return q;}"
                    +"@PostMapping(value=\"/choice\",consumes=\"application/json\") String choice(@RequestBody String value){return value;}"
                    +"@PostMapping(value=\"/overlap\",consumes=\"application/json\") String overlap(@RequestBody String value){return value;}"
                    +"@PostMapping(value=\"/impossible\",consumes=\"application/json\") String impossible(@RequestBody String value){return value;}"
                    +"@GetMapping(\"/label\") @io.swagger.v3.oas.annotations.Operation(summary=\"PIN 1742\",description=\"OTP 8529\") String label(){return \"ok\";}"
                    +"@PostMapping(value=\"/dto\",consumes=\"application/json\",produces=\"application/json\") Dto dto(@RequestBody Dto input){return input;}"
                    +"} class Dto{private String phone;public String display;private String change;public void setChange(String value){change=value;}}");
            String absent="{\"get\":{}}";
            String required="{\"get\":{\"security\":[{\"key\":[]}]}}";
            String schemes="\"components\":{\"securitySchemes\":{\"key\":{\"type\":\"apiKey\",\"name\":\"X-Key\",\"in\":\"header\"}}}";
            String ref="{\"get\":{\"parameters\":[{\"$ref\":\"#/components/parameters/Count\"}]}}";
            put(root.resolve("openapi.json"),"{\"openapi\":\"3.0.3\",\"components\":{\"parameters\":{\"Count\":{"
                    +"\"name\":\"count\",\"in\":\"query\",\"required\":true,\"schema\":{\"type\":\"integer\",\"minimum\":50}}}},\"paths\":{" 
                    +"\"/number\":"+ref+",\"/conflict\":"+ref+",\"/security\":"+absent+",\"/agreement\":"+absent
                    +",\"/codes\":{\"get\":{\"parameters\":[{\"name\":\"tag\",\"in\":\"query\",\"schema\":{\"type\":\"array\","
                    +"\"minItems\":2,\"items\":{\"type\":\"string\",\"pattern\":\"^[A-Z]{2}$\",\"enum\":[\"AA\",\"BB\"]}}}]}}}}");
            put(root.resolve("openapi-extra.json"),"{\"openapi\":\"3.0.3\","+schemes+",\"paths\":{\"/security\":"+required+",\"/agreement\":"+absent+"}}");
            String alpha="{\"type\":\"string\",\"enum\":[\"alpha\"]}";
            String beta="{\"type\":\"string\",\"enum\":[\"beta\"]}";
            String both="{\"type\":\"string\",\"enum\":[\"alpha\",\"beta\"]}";
            String missing="{\"$ref\":\"#/components/parameters/Missing\"}";
            put(root.resolve("openapi-references.json"),"{\"openapi\":\"3.0.3\",\"paths\":{"
                    +"\"/missingRef\":{\"get\":{\"parameters\":["+missing+"]}},"
                    +"\"/externalRef\":{\"get\":{\"parameters\":[{\"$ref\":\"https://example.invalid/parameter.json\"}]}},"
                    +"\"/responseRef\":{\"get\":{\"responses\":{\"200\":"+missing+"}}},"
                    +"\"/choice\":"+choiceBody(alpha,beta)+","
                    +"\"/overlap\":"+choiceBody(alpha,both)+","
                    +"\"/impossible\":"+choiceBody(alpha,alpha)+"}}");
            Path out=temp.resolve("report");
            check(JaaCli.run(new String[]{"-s",root.toString(),"-o",out.toString(),"-b","http://localhost:8080"},
                    new PrintWriter(new StringWriter()),new PrintWriter(new StringWriter()))==3,"combined request contract CLI produces safe partial report");
            String result=new String(Files.readAllBytes(out.resolve("analysis-result.json")),StandardCharsets.UTF_8);
            Map<String,Map<String,Object>> routes=new HashMap<>();
            for(Object raw:(List<?>)object(JsonReader.parse(result)).get("records")){
                Map<String,Object> row=object(raw),fields=object(row.get("fields"));
                if("API".equals(fields.get("ROW_TYPE")))routes.put((String)fields.get("PATH"),row);
            }
            check(object(routes.get("/number").get("fields")).get("CALL_URL").toString().endsWith("count=50"),"local ref minimum is applied before output");
            check(!"GENERATED".equals(routes.get("/conflict").get("requestStatus"))&&!"GENERATED".equals(routes.get("/security").get("requestStatus")),
                    "incompatible numeric and authentication contracts cannot generate executable samples");
            check(object(routes.get("/codes").get("fields")).get("CALL_URL").toString().endsWith("tag=AA&tag=AA"),"array, enum and pattern constraints combine");
            check("GENERATED".equals(routes.get("/agreement").get("requestStatus")),"identical security declarations retain request generation");
            for(String path:Arrays.asList("/missingRef","/externalRef")){
                Map<String,Object> row=routes.get(path),fields=object(row.get("fields"));
                check(!"GENERATED".equals(row.get("requestStatus"))&&Objects.toString(fields.get("CURL"),"").isEmpty()
                        &&fields.get("CALL_READY").toString().contains("참조 미해결"),"unresolved request references block runnable samples: "+path+" "+row.get("requestStatus")+" "+fields.get("CALL_READY"));
            }
            check("GENERATED".equals(routes.get("/responseRef").get("requestStatus"))
                    &&object(routes.get("/responseRef").get("fields")).get("DIAGNOSTICS").toString().contains("로컬 $ref"),"response-only gap keeps request generation");
            Map<String,Object> choice=routes.get("/choice"),overlap=routes.get("/overlap"),impossible=routes.get("/impossible");
            check("GENERATED".equals(choice.get("requestStatus"))&&object(choice.get("fields")).get("CALL_BODY").toString().matches("(?s).*\"(alpha|beta)\".*"),
                    "a scalar oneOf sample belongs to exactly one declared alternative");
            check("GENERATED".equals(overlap.get("requestStatus"))&&object(overlap.get("fields")).get("CALL_BODY").toString().contains("\"beta\""),
                    "a value shared by oneOf alternatives is excluded");
            check(!"GENERATED".equals(impossible.get("requestStatus"))&&object(impossible.get("fields")).get("CALL_READY").toString().contains("공통 합성값 없음"),
                    "unsatisfiable finite oneOf is distinct from unresolved references");
            Map<String,Object> security=object(object(routes.get("/security").get("facts")).get("specSecurity"));
            check(security.get("status").equals("UNRESOLVED")&&((List<?>)security.get("declarations")).size()==2,"conflicting authentication evidence remains separately visible");
            List<?> specDeclarations=(List<?>)object(routes.get("/security").get("facts")).get("localSpecDeclarations");
            check(specDeclarations.size()==2&&!object(specDeclarations.get(0)).get("evidence").equals(object(specDeclarations.get(1)).get("evidence")),
                    "each declaration keeps its own source and structure");
            check(!result.contains("PIN 1742")&&!result.contains("OTP 8529"),"short credential values are masked in descriptive text");
            String openapi=new String(Files.readAllBytes(out.resolve("openapi.json")),StandardCharsets.UTF_8);
            check(openapi.contains("\"minimum\":50")&&openapi.contains("x-jaa-local-spec-security"),"contract projection uses the same declared range and security sources");
            Map<String,Object> dto=object(routes.get("/dto").get("fields"));
            check(dto.get("CALL_BODY").toString().contains("display")&&dto.get("CALL_BODY").toString().contains("change")
                    &&!dto.get("CALL_BODY").toString().contains("phone")&&!dto.get("RESPONSE_SAMPLE").toString().contains("change"),
                    "Jackson default visibility and setter direction are preserved");
        }finally{try(java.util.stream.Stream<Path> files=Files.walk(temp)){for(Path path:files.sorted(Comparator.reverseOrder()).toArray(Path[]::new))Files.deleteIfExists(path);}}
    }
    private static String choiceBody(String left,String right){
        return "{\"post\":{\"requestBody\":{\"required\":true,\"content\":{\"application/json\":{\"schema\":{\"oneOf\":["+left+","+right+"]}}}}}}";
    }
    private static void verifyCredentialInputs()throws Exception{
        Path temp=Files.createTempDirectory("jaa-credential-inputs-");
        try{
            Path root=Files.createDirectory(temp.resolve("source"));
            List<String> synthetic=Arrays.asList("QaCheckA9vG3","QaCheckB7cZ5","QaCheckC6rW9","QaCheckD5xU7","QaCheckE4sT6",
                    "QAVouch8xZ2","QaHdr7xN4","QaCookie6yP","QaSpec4vM6");
            FixtureAccess.publicRoutes(root);
            put(root.resolve("Api.java"),"import org.springframework.web.bind.annotation.*;"
                    +"import io.swagger.v3.oas.annotations.Operation;"
                    +"@RestController class Api {"
                    +"@GetMapping(path=\"/voucher\",params=\"voucher="+synthetic.get(5)+"\") "
                    +"@Operation(summary=\"voucher="+synthetic.get(5)+"\",description=\"확인 "+synthetic.get(5)+"\",tags={\"업무 "+synthetic.get(6)+"\"}) String voucher(){return \"ok\";}"
                    +"@GetMapping(path=\"/header-meta\",headers=\"X-Coupon="+synthetic.get(6)+"\") "
                    +"@Operation(summary=\"예약 "+synthetic.get(6)+"\",tags=\""+synthetic.get(7)+"\") String protectedHeader(){return \"ok\";}"
                    +"@GetMapping(\"/cookie-meta\") @Operation(description=\"교환 "+synthetic.get(7)+"\") "
                    +"String protectedCookie(@CookieValue(name=\"receipt\",defaultValue=\""+synthetic.get(7)+"\") String receipt){return \"ok\";}"
                    +"@GetMapping(value=\"/query\",params=\"gate="+synthetic.get(0)+"\") String query(@RequestParam(defaultValue=\""+synthetic.get(0)+"\") String gate){return \"ok\";}"
                    +"@GetMapping(value=\"/header\",headers=\"X-Auth="+synthetic.get(1)+"\") String header(){return \"ok\";}"
                    +"@GetMapping(\"/cookie\") String cookie(@CookieValue(name=\"gate\",defaultValue=\""+synthetic.get(2)+"\") String c){return \"ok\";}"
                    +"@PostMapping(value=\"/form\",consumes=\"application/x-www-form-urlencoded\") String form(@RequestParam(defaultValue=\""+synthetic.get(3)+"\") String otp){return \"ok\";}"
                    +"@GetMapping(\"/code/{p}\") String path(@PathVariable Key p){return \"ok\";}"
                    +"@PostMapping(value=\"/body\",consumes=\"application/json\") String body(@RequestBody Payload value){return \"ok\";}"
                    +"@GetMapping(\"/auth\") String auth(@RequestParam String password){return password;}"
                    +"@GetMapping(value=\"/mode\",params=\"mode=full\") @Operation(summary=\"mode=full\") "
                    +"String ordinary(@RequestParam(defaultValue=\"5\") @io.swagger.v3.oas.annotations.Parameter(description=\"참조 "+synthetic.get(8)+"\") int limit){return \"ok\";}"
                    +"} enum Key {"+synthetic.get(4)+"} class Payload {public Key p;}");
            put(root.resolve("openapi.json"),"{\"openapi\":\"3.0.3\",\"components\":{\"securitySchemes\":{"
                    +"\"q\":{\"type\":\"apiKey\",\"in\":\"query\",\"name\":\"gate\"},"
                    +"\"c\":{\"type\":\"apiKey\",\"in\":\"cookie\",\"name\":\"gate\"}}},\"paths\":{"
                    +"\"/query\":{\"get\":{\"security\":[{\"q\":[]}]}},\"/cookie\":{\"get\":{\"security\":[{\"c\":[]}]}},"
                    +"\"/form\":{\"post\":{\"requestBody\":{\"content\":{\"application/x-www-form-urlencoded\":{\"schema\":{\"properties\":{\"otp\":{\"type\":\"string\",\"format\":\"password\"}}}}}}}},"
                    +"\"/code/{p}\":{\"get\":{\"parameters\":[{\"name\":\"p\",\"in\":\"path\",\"schema\":{\"type\":\"string\",\"format\":\"password\"}}]}},"
                    +"\"/body\":{\"post\":{\"requestBody\":{\"content\":{\"application/json\":{\"schema\":{\"properties\":{\"p\":{\"type\":\"string\",\"format\":\"password\"}}}}}}}}}}");
            put(root.resolve("openapi-metadata.json"),"{\"openapi\":\"3.0.3\",\"components\":{\"securitySchemes\":{"
                    +"\"voucher\":{\"type\":\"apiKey\",\"in\":\"query\",\"name\":\"voucher\"},"
                    +"\"receipt\":{\"type\":\"apiKey\",\"in\":\"cookie\",\"name\":\"receipt\"},"
                    +"\"coupon\":{\"type\":\"apiKey\",\"in\":\"header\",\"name\":\"x-coupon\"}}},\"paths\":{"
                    +"\"/voucher\":{\"get\":{\"security\":[{\"voucher\":[]}],\"summary\":\"voucher="+synthetic.get(5)+"\","
                    +"\"description\":\"검토 "+synthetic.get(5)+"\",\"tags\":[\""+synthetic.get(7)+"\"]}},"
                    +"\"/header-meta\":{\"get\":{\"security\":[{\"coupon\":[]}],\"description\":\"X-Coupon: "+synthetic.get(6)+"\"}},"
                    +"\"/cookie-meta\":{\"get\":{\"security\":[{\"receipt\":[]}],\"description\":\"receipt="+synthetic.get(7)+"\"}},"
                    +"\"/spec-meta\":{\"get\":{\"security\":[{\"voucher\":[]}],\"description\":\"voucher="+synthetic.get(8)+"\",\"tags\":[\"이관 "+synthetic.get(8)+"\"]}}}}");
            Path out=temp.resolve("result");
            StringWriter console=new StringWriter();
            int code=JaaCli.run(new String[]{"-s",root.toString(),"-o",out.toString(),"-f","xlsx,json,postman,openapi,html",
                    "--base-url","http://localhost:8080"},new PrintWriter(console),new PrintWriter(console));
            check(code==3,"credential fixture remains partially analyzed");
            try(java.util.stream.Stream<Path> files=Files.walk(out)){
                for(Path path:(Iterable<Path>)files.filter(Files::isRegularFile)::iterator){
                    if(path.toString().endsWith(".xlsx")){
                        try(java.util.zip.ZipFile archive=new java.util.zip.ZipFile(path.toFile())){
                            for(java.util.zip.ZipEntry entry:Collections.list(archive.entries()))if(!entry.isDirectory()){
                                try(InputStream data=archive.getInputStream(entry)){
                                    java.io.ByteArrayOutputStream buffer=new java.io.ByteArrayOutputStream();
                                    byte[] chunk=new byte[8192];int size;
                                    while((size=data.read(chunk))!=-1)buffer.write(chunk,0,size);
                                    String value=buffer.toString("UTF-8");
                                    check(synthetic.stream().noneMatch(value::contains),"credential absent from archive entry "+entry.getName());
                                }
                            }
                        }
                    }else {
                        String value=new String(Files.readAllBytes(path),StandardCharsets.UTF_8);
                        for(int i=0;i<synthetic.size();i++){
                            int index=value.indexOf(synthetic.get(i));
                            check(index<0,"credential "+i+" absent from "+path.getFileName());
                        }
                    }
                }
            }
            check(synthetic.stream().noneMatch(console.toString()::contains),"credential absent from CLI streams");
            String model=new String(Files.readAllBytes(out.resolve("analysis-result.json")),StandardCharsets.UTF_8);
            check(model.contains("mode=full")&&model.contains("\"defaultValue\":5")&&model.contains("\"state\":\"PROTECTED\""),
                    "ordinary condition/default and protected mapping state are retained");
            List<?> records=(List<?>)((Map<?,?>)JsonReader.parse(model)).get("records");
            Map<String,Map<String,Object>> protectedRoutes=new HashMap<>();
            for(Object record:records){
                Map<String,Object> data=object(record);
                protectedRoutes.put(Objects.toString(object(data.get("fields")).get("PATH"),""),data);
            }
            for(String route:Arrays.asList("/voucher","/header-meta","/cookie-meta"))
                check("PARTIAL".equals(protectedRoutes.get(route).get("requestStatus")),route+" needs user credentials");
            check("GENERATED".equals(protectedRoutes.get("/mode").get("requestStatus"))
                    &&object(protectedRoutes.get("/mode").get("fields")).get("PURPOSE").equals("mode=full"),"ordinary source metadata stays usable");
            Map<?,?> auth=records.stream().map(record->(Map<?,?>)record)
                    .filter(record->"/auth".equals(((Map<?,?>)record.get("fields")).get("PATH"))).findFirst().get();
            Map<?,?> fields=(Map<?,?>)auth.get("fields");
            check("Y".equals(fields.get("REQ_AUTH"))&&!"GENERATED".equals(auth.get("requestStatus"))
                    &&Objects.toString(fields.get("CURL"),"").isEmpty()&&!model.contains("password=sample"),
                    "credential query requires user setup and never produces a runnable cURL");
        }finally{try(java.util.stream.Stream<Path> files=Files.walk(temp)){for(Path path:files.sorted(Comparator.reverseOrder()).toArray(Path[]::new))Files.deleteIfExists(path);}}
    }
    /** 실제 소스와 명세의 모듈 격리, 대안 스키마, 위험한 식별자 원문 비출력을 검증한다. */
    private static void verifyAlternativesAndIsolation()throws Exception{
        Path temp=Files.createTempDirectory("jaa-spec-boundary-");
        try{
            Path root=Files.createDirectory(temp.resolve("input")),a=Files.createDirectory(root.resolve("a")),b=Files.createDirectory(root.resolve("b"));
            for(Path m:Arrays.asList(a,b))put(m.resolve("pom.xml"),"<project><groupId>fixture</groupId><artifactId>"+m.getFileName()+"</artifactId><version>1</version></project>");
            put(a.resolve("Api.java"),"import org.springframework.web.bind.annotation.*; @RestController class Api { @GetMapping(\"/scalar\") String read(){return null;} @GetMapping(\"/isolated\") String isolated(){return null;} }");
            String secret="SEEDED_SYNTHETIC_PRIVATE_VALUE_12345678901234567890";
            put(a.resolve("openapi.json"),"{\"openapi\":\"3.0.3\",\"paths\":{\"/scalar\":{\"get\":{\"responses\":{\"200\":{\"content\":{\"application/json\":{\"schema\":{\"type\":\"string\"}}}}}}},\"/alternatives\":{\"get\":{\"responses\":{\"200\":{\"content\":{\"application/json\":{\"schema\":{\"oneOf\":[{\"type\":\"object\",\"required\":[\"phoneNo\",\"code\"],\"properties\":{\"phoneNo\":{\"type\":\"string\"},\"code\":{\"type\":\"string\"}}},{\"type\":\"object\",\"required\":[\"creditScore\",\"code\"],\"properties\":{\"creditScore\":{\"type\":\"integer\"},\"code\":{\"type\":\"string\"}}}]}}}}}}},\"/"+secret+"\":{\"get\":{}},\"/field\":{\"get\":{\"parameters\":[{\"name\":\""+secret+"\",\"in\":\"query\",\"schema\":{\"type\":\"string\"}}]}}}}");
            put(b.resolve("openapi.json"),"{\"openapi\":\"3.0.3\",\"paths\":{\"/isolated\":{\"get\":{\"summary\":\"다른 모듈 명세\",\"responses\":{\"200\":{\"content\":{\"application/json\":{\"schema\":{\"properties\":{\"creditScore\":{\"type\":\"integer\"}}}}}}}}}}}");
            Inventory inv=new SourceScanner().scan(root);Settings settings=Settings.defaults();JavaSourceAnalyzer.Result r=new JavaSourceAnalyzer(settings).analyze(inv,null);new SpecAnalyzer(settings).analyze(inv,r);
            Row scalar=route(r,"/scalar"),alt=route(r,"/alternatives");
            check(!scalar.get("SPEC_DIFF").contains("명세 필드:"),"scalar root comparison");
            check(alt.get("RES_PI").equals("Y")&&alt.get("RES_CREDIT").equals("Y"),"alternative fields preserved");
            check(alt.get("RESPONSE").contains("phoneNo : string / 필수 N")&&alt.get("RESPONSE").contains("creditScore : integer / 필수 N")&&alt.get("RESPONSE").contains("code : string / 필수 Y"),"alternative mandatory intersection");
            check(alt.get("DIAGNOSTICS").contains("oneOf"),"alternative selection remains unknown");
            check(r.rows.stream().filter(x->x.get("PATH").equals("/isolated")).count()==2,"separate module declarations");
            check(r.rows.stream().filter(x->x.get("PATH").equals("/isolated")&&x.get("ROW_TYPE").equals("API")).noneMatch(x->x.get("NAME_KO").equals("다른 모듈 명세")||x.get("RES_CREDIT").equals("Y")),"cross-module metadata not merged");
            check(r.rows.stream().anyMatch(x->x.get("PATH").contains("보호 또는 미지원 경로")),"redacted operation retained");
            Path output=temp.resolve("out");check(JaaCli.run(new String[]{"-s",root.toString(),"-o",output.toString(),"-f","xlsx,json,postman,openapi,html"},new PrintWriter(new StringWriter()),new PrintWriter(new StringWriter()))==3,"boundary integration");
            try(DirectoryStream<Path> files=Files.newDirectoryStream(output)){
                for(Path file:files){if(file.toString().endsWith(".xlsx")){try(java.util.zip.ZipFile zip=new java.util.zip.ZipFile(file.toFile())){Enumeration<? extends java.util.zip.ZipEntry> entries=zip.entries();while(entries.hasMoreElements()){java.util.zip.ZipEntry entry=entries.nextElement();if(entry.getName().endsWith(".xml"))try(InputStream in=zip.getInputStream(entry)){ByteArrayOutputStream buf=new ByteArrayOutputStream();byte[] block=new byte[8192];int n;while((n=in.read(block))!=-1)buf.write(block,0,n);check(!buf.toString("UTF-8").contains(secret),"XLSX secret not copied");}}}}else check(!new String(Files.readAllBytes(file),StandardCharsets.UTF_8).contains(secret),"text output secret not copied");}
            }
            Path declarations=Files.createDirectory(temp.resolve("api-declarations"));
            put(declarations.resolve("Routes.java"),"import org.springframework.web.bind.annotation.*;\n"
                    +"import io.swagger.v3.oas.annotations.Operation;\n"
                    +"@RestController class Routes {\n"
                    +"// 고객 조회 업무\n@GetMapping(\"/items\") String items(@RequestParam(defaultValue=\"10\") int limit){return \"ok\";}\n"
                    +"/* 계좌 공개 목록 */\n@GetMapping(\"/public\") String publicList(){return \"ok\";}\n"
                    +"@BusinessName(\"상세 계좌\") @Operation(tags={\"계좌 업무\",\"상세\"}) @GetMapping(value=\"/account\",params=\"mode=detail\") Dto detail(){return null;}\n"
                    +"@GetMapping(value=\"/account\",params=\"mode=summary\") Dto summary(){return null;}}\n"
                    +"@interface BusinessName {String value();}\nclass Dto {\n// 고객 표시용 별칭\npublic String alias;\npublic String CUST_ACCT;}");
            put(declarations.resolve("openapi.json"),"{\"openapi\":\"3.0.3\",\"security\":[{\"local\":[]}],"
                    +"\"components\":{\"securitySchemes\":{\"local\":{\"type\":\"http\",\"scheme\":\"bearer\"}}},"
                    +"\"paths\":{\"/items\":{\"get\":{\"responses\":{\"200\":{}}}},\"/public\":{\"get\":{\"security\":[],\"responses\":{\"200\":{}}}}}}");
            put(declarations.resolve("application.properties"),"server.port=8123\nserver.servlet.context-path=/billing\n");
            Settings defaults=Settings.defaults();
            JavaSourceAnalyzer.Result integrated=AnalysisPipeline.analyze(new SourceScanner().scan(declarations),defaults).analysis;
            Row items=route(integrated,"/items"),publicList=route(integrated,"/public");
            check(items.get("NAME_KO").equals("고객 조회 업무")&&publicList.get("NAME_KO").equals("계좌 공개 목록"),"adjacent line and block comments");
            check(items.fieldFacts.stream().anyMatch(field->field.path.equals("limit")&&Integer.valueOf(10).equals(field.wireShape.defaultValue)
                    &&field.required.equals("N")),"typed request default is independent of synthetic value");
            check(items.specSecurity.requiresAuthentication()&&publicList.specSecurity.alternatives.isEmpty()
                    &&items.get("AUTHN").equals("U"),"local security override without claiming runtime authentication");
            check(items.get("CALL_READY").contains("8123")&&items.get("CALL_READY").contains("/billing")
                    &&!items.get("CALL_URL").contains("/billing"),"source address candidate stays separate from request base");
            List<Row> accounts=new ArrayList<>();
            for(Row row:integrated.rows)if(row.get("PATH").equals("/account"))accounts.add(row);
            check(accounts.size()==2&&!accounts.get(0).get("API_ID").equals(accounts.get(1).get("API_ID"))
                    &&accounts.stream().allMatch(row->row.routeConditions.size()==1),"distinct query conditions and identifiers");
            check(accounts.stream().anyMatch(row->row.get("NAME_KO").equals("상세 계좌")&&row.get("CATEGORY").equals("계좌 업무, 상세")
                    &&row.get("RESPONSE").contains("고객 표시용 별칭")&&row.get("RESPONSE").contains("고객 계좌")),
                    "declared custom naming, operation tags, and compound dictionary labels");
        }finally{try(java.util.stream.Stream<Path> stream=Files.walk(temp)){for(Path p:stream.sorted(Comparator.reverseOrder()).toArray(Path[]::new))Files.deleteIfExists(p);}}
    }
}
