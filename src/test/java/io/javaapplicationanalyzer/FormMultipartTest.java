package io.javaapplicationanalyzer;

import io.javaapplicationanalyzer.analysis.*;
import io.javaapplicationanalyzer.analysis.JavaSourceAnalyzer.Row;
import io.javaapplicationanalyzer.cli.JaaCli;
import io.javaapplicationanalyzer.config.*;
import io.javaapplicationanalyzer.discovery.SourceScanner;
import io.javaapplicationanalyzer.request.*;
import java.io.*;
import java.nio.charset.StandardCharsets;
import java.nio.file.*;
import java.util.*;

/** 실제 Form/Multipart 출력 계약과 잘못된 파일/명령 생성을 방지하는 정답 시험이다. */
public final class FormMultipartTest {
    private static int checks;
    private static void check(boolean value,String label){if(!value)throw new AssertionError(label);checks++;}
    @SuppressWarnings("unchecked") private static Map<String,Object> map(Object value){return (Map<String,Object>)value;}
    @SuppressWarnings("unchecked") private static List<Map<String,Object>> list(Object value){return (List<Map<String,Object>>)value;}
    private static String text(Path path)throws Exception{return new String(Files.readAllBytes(path),StandardCharsets.UTF_8);}
    private static Map<String,Object> request(PostmanSamples.Result result,String id){return map(list(result.collection.get("item")).stream().filter(item->item.get("name").toString().startsWith(id+" - ")).findFirst().orElseThrow(()->new AssertionError(id)).get("request"));}

    /** 배포용 JSON에서 API ID, 환경 변수, 합성 파일의 참조가 함께 보존되는지 확인한다. */
    private static void verifyPostmanOutput(Path output,List<PostmanSamples.Request> requests)throws Exception{
        Map<String,Object> collection=map(JsonReader.parse(text(output.resolve("postman_collection.json"))));
        Map<String,Object> environment=map(JsonReader.parse(text(output.resolve("postman_environment.json"))));
        check(map(collection.get("info")).get("schema").equals("https://schema.getpostman.com/json/collection/v2.1.0/collection.json"),"Postman collection schema identifier");
        check(!collection.containsKey("event")&&!collection.containsKey("auth"),"collection has no scripts or embedded auth");
        List<Map<String,Object>> items=new ArrayList<>();
        for(Map<String,Object> module:list(collection.get("item"))){
            check(!module.containsKey("request"),"module folder");
            for(Map<String,Object> business:list(module.get("item"))){
                check(!business.containsKey("request"),"business folder");
                items.addAll(list(business.get("item")));
            }
        }
        check(items.size()==requests.size(),"published collection has one item per resolved API");
        Set<Object> collectionKeys=new HashSet<>(),environmentKeys=new HashSet<>();
        for(Map<String,Object> variable:list(collection.get("variable")))
            check(collectionKeys.add(variable.get("key"))&&"".equals(variable.get("value")),"unique empty collection variable");
        for(Map<String,Object> variable:list(environment.get("values")))
            check(environmentKeys.add(variable.get("key"))&&"".equals(variable.get("value"))&&Boolean.TRUE.equals(variable.get("enabled")),"unique enabled environment placeholder");
        check(collectionKeys.equals(environmentKeys)&&collectionKeys.containsAll(Arrays.asList("baseUrl","header_authorization")),
                "collection and environment agree on every placeholder");
        for(PostmanSamples.Request expected:requests){
            Map<String,Object> item=items.stream().filter(candidate->map(candidate.get("request")).get("description").toString().startsWith("API ID: "+expected.id+" /"))
                    .findFirst().orElseThrow(()->new AssertionError(expected.id));
            Map<String,Object> request=map(item.get("request")),body=map(request.get("body"));
            check(item.get("name").toString().startsWith(expected.method+" /")&&!item.get("name").toString().contains(expected.id),"readable route name and stable ID in description");
            check(!item.containsKey("event")&&!request.containsKey("auth")&&expected.method.equals(request.get("method"))&&expected.url.value.equals(request.get("url")),
                    "published API method and URL "+expected.id);
            String mode=RequestPayload.FORM.equals(expected.payload.mediaType)?"urlencoded":"formdata";
            check(mode.equals(body.get("mode"))&&list(body.get(mode)).size()==expected.payload.parts.size(),"published body mode and part count");
            for(int i=0;i<expected.payload.parts.size();i++){
                RequestPayload.Part expectedPart=expected.payload.parts.get(i);
                Map<String,Object> part=list(body.get(mode)).get(i);
                check(expectedPart.name.equals(part.get("key")),"published part order and name");
                if(expectedPart.file){
                    String file=expected.payload.fileName(expected.id,i);
                    check("file".equals(part.get("type"))&&file.equals(part.get("src"))&&Files.isRegularFile(output.resolve(file)),"published part points to its synthetic file");
                }else check("text".equals(part.get("type"))&&expectedPart.value.equals(part.get("value")),"published text part value");
            }
        }
    }

    public static void main(String[] args)throws Exception{
        Path root=Files.createTempDirectory("jaa-form-parts").toRealPath(),input=Files.createDirectory(root.resolve("src"));
        try{
            String source="package example; import org.springframework.web.bind.annotation.*; import org.springframework.web.multipart.MultipartFile; import javax.validation.constraints.*; import java.util.List; import com.fasterxml.jackson.annotation.JsonProperty; @RestController class Api {"
                +"@PostMapping(path=\"/form\",consumes=\"application/x-www-form-urlencoded\") String form(@RequestParam @Email String email,@RequestParam @Size(min=2) List<Integer> sizes,@RequestParam(required=false) String label){return null;}"
                +"@PostMapping(path=\"/model\",consumes=\"application/x-www-form-urlencoded\") String model(@ModelAttribute MemberForm form){return null;}"
                +"@PostMapping(path=\"/upload\",consumes=\"multipart/form-data\") String upload(@RequestPart(\"document\") MultipartFile doc,@RequestParam String memberId){return null;}"
                +"@PostMapping(path=\"/auth-upload\",consumes=\"multipart/form-data\") String authUpload(@RequestParam MultipartFile file,@RequestHeader(\"Authorization\") String auth){return null;}"
                +"@PostMapping(path=\"/duplicate\",consumes=\"multipart/form-data\") String duplicate(@RequestPart(\"file\") MultipartFile file,@RequestParam(\"file\") String other){return null;}"
                +"@PostMapping(path=\"/unsafe\",consumes=\"multipart/form-data\") String unsafe(@RequestPart(\"name;type=x\") MultipartFile file){return null;}"
                +"@PostMapping(path=\"/complex\",consumes=\"multipart/form-data\") String complex(@RequestPart MemberForm data){return null;}"
                +"@PostMapping(path=\"/mixed\",consumes=\"application/x-www-form-urlencoded\") String mixed(@RequestBody MemberForm data,@RequestParam String field){return null;}"
                +"@GetMapping(path=\"/get-form\",consumes=\"application/x-www-form-urlencoded\") String getForm(@RequestParam String field){return null;}"
                +"@PostMapping(path=\"/model-unwritable\",consumes=\"application/x-www-form-urlencoded\") String noWrite(@ModelAttribute NoWrite form){return null;}"
                +"} class MemberForm { @JsonProperty(\"json_name\") @NotBlank String memberId; @Min(18) int age; public void setMemberId(String v){memberId=v;} public void setAge(int v){age=v;} } class NoWrite { String phoneNo; }";
            Files.write(input.resolve("Api.java"),source.getBytes(StandardCharsets.UTF_8));
            FixtureAccess.publicRoutes(input);
            String spec="{\"openapi\":\"3.0.3\",\"paths\":{\"/form\":{\"post\":{\"requestBody\":{\"content\":{\"application/x-www-form-urlencoded\":{\"schema\":{\"type\":\"object\",\"required\":[\"email\",\"sizes\"],\"properties\":{\"email\":{\"type\":\"string\"},\"sizes\":{\"type\":\"array\",\"items\":{\"type\":\"integer\"}},\"label\":{\"type\":\"string\"}}}}}}}}}";
            Files.write(input.resolve("openapi.json"),spec.getBytes(StandardCharsets.UTF_8));
            JavaSourceAnalyzer.Result r=new JavaSourceAnalyzer().analyze(new SourceScanner().scan(input),"http://localhost:8080");
            new SpecAnalyzer(Settings.defaults()).analyze(new SourceScanner().scan(input),r);
            Map<String,Row> routes=new HashMap<>();for(Row row:r.rows)if(row.get("ROW_TYPE").equals("API"))routes.put(row.get("PATH"),row);
            check(routes.size()==10&&r.requests.size()==4,"valid and unresolved request counts");
            Row form=routes.get("/form"),model=routes.get("/model"),upload=routes.get("/upload"),auth=routes.get("/auth-upload");
            check(form.get("CALL_URL").equals("http://localhost:8080/form"),"form data not duplicated as query");
            check(form.fieldFacts.stream().anyMatch(f->f.path.equals("email")&&f.location.equals("form")),"form location evidence");
            check(form.get("REQ_PI").equals("Y"),"form request privacy");
            check(!form.get("SPEC_DIFF").contains("명세 필드:")&&!form.get("SPEC_DIFF").contains("타입 차이"),"form spec field matching");
            check(form.requestPayload.encodedForm().equals("email=user%40example.com&sizes=1&sizes=1&label=sample"),"encoded repeated form values");
            check(form.get("CURL").contains("--data-binary 'email=user%40example.com&sizes=1&sizes=1&label=sample'")&&form.get("CURL").contains("-request.form"),"both cURL form formats");
            check(model.get("CALL_BODY").contains("memberId = xxxxxx")&&model.get("CALL_BODY").contains("age = 18")&&!model.get("CALL_BODY").contains("json_name"),"Bean binding not JSON naming");
            check(model.fieldFacts.stream().anyMatch(f->f.path.equals("memberId")&&f.location.equals("form")),"model child field fact");
            check(upload.get("CURL").contains("--form-string 'memberId=sample'")&&upload.get("CURL").contains("--form 'document=@"),"safe multipart curl options");
            check(!upload.get("CURL").contains("--header 'Content-Type: multipart"),"multipart boundary delegated to curl");
            check(auth.get("CURL").contains("# curl")&&auth.get("CURL").contains("Authorization: {{header_authorization}}"),"auth template not executable");
            check(upload.fieldFacts.stream().anyMatch(f->f.location.equals("multipart")&&f.path.equals("document")&&f.wireType.equals("string")),"file declaration evidence");
            for(String p:Arrays.asList("/duplicate","/unsafe","/complex","/mixed","/get-form","/model-unwritable"))check(routes.get(p).get("POSTMAN_ID").isEmpty()&&routes.get(p).get("CURL").isEmpty(),"unresolved blocked "+p);
            PostmanSamples.Result pm=PostmanSamples.build(r.requests);
            Map<String,Object> formBody=map(request(pm,form.get("API_ID")).get("body"));check(formBody.get("mode").equals("urlencoded")&&list(formBody.get("urlencoded")).size()==4,"Postman form mode");
            Map<String,Object> uploadBody=map(request(pm,upload.get("API_ID")).get("body"));check(uploadBody.get("mode").equals("formdata"),"Postman multipart mode");
            Map<String,Object> filePart=list(uploadBody.get("formdata")).get(0);check(filePart.get("type").equals("file")&&filePart.get("src").equals(upload.requestPayload.fileName(upload.get("API_ID"),0)),"same synthetic upload filename");
            Map<String,Object> paths=map(OpenApiSamples.build(r.rows).get("paths"));Map<String,Object> formSchema=map(map(map(map(map(paths.get("/form")).get("post")).get("requestBody")).get("content")).get(RequestPayload.FORM));
            Map<String,Object> fields=map(map(formSchema.get("schema")).get("properties"));
            check(map(fields.get("sizes")).get("type").equals("array"),"OpenAPI form array schema");
            check(map(fields.get("sizes")).get("minItems").equals(2)&&map(fields.get("email")).get("format").equals("email"),"form constraints use wire type");
            Map<String,Object> multipartSchema=map(map(map(map(map(paths.get("/upload")).get("post")).get("requestBody")).get("content")).get(RequestPayload.MULTIPART));
            check(map(map(map(multipartSchema.get("schema")).get("properties")).get("document")).get("format").equals("binary"),"OpenAPI binary schema");
            Path out=root.resolve("out");int code=JaaCli.run(new String[]{"-s",input.toString(),"-o",out.toString(),"-b","http://localhost:8080"},new PrintWriter(new StringWriter()),new PrintWriter(new StringWriter()));
            check(code==3,"CLI real output partial status");
            check(text(out.resolve(form.requestPayload.fileName(form.get("API_ID"),0))).equals(form.requestPayload.encodedForm()),"form file round trip");
            check(text(out.resolve(upload.requestPayload.fileName(upload.get("API_ID"),0))).equals("JAA synthetic upload sample\n"),"synthetic file only");
            check(text(out.resolve("manifest.json")).contains(upload.requestPayload.fileName(upload.get("API_ID"),0)),"manifest includes sample file");
            check(text(out.resolve("postman-unresolved.json")).contains(routes.get("/unsafe").get("API_ID")),"unresolved inventory retained");
            verifyPostmanOutput(out,r.requests);
            Map<String,Object> manifest=map(JsonReader.parse(text(out.resolve("manifest.json"))));
            Map<String,Object> outputModel=map(JsonReader.parse(text(out.resolve("analysis-result.json"))));
            Map<String,Object> counts=map(manifest.get("requestCounts"));
            check(counts.equals(outputModel.get("requestCounts")),"request statistics shared with JSON");
            check(Integer.parseInt(counts.get("generated").toString())+Integer.parseInt(counts.get("partial").toString())
                    +Integer.parseInt(counts.get("unavailable").toString())==Integer.parseInt(manifest.get("apiCount").toString()),"request states partition source inventory");
            check(Integer.parseInt(counts.get("partial").toString())>0,"input-dependent requests are partial");
            boolean rejected=false;try{new RequestPayload.Part("x;type=bad","",true,true,Collections.emptyMap());}catch(IllegalArgumentException expected){rejected=true;}check(rejected,"curl form injection name rejected");
            rejected=false;try{new RequestPayload.Part("file","/etc/passwd",true,true,Collections.emptyMap());}catch(IllegalArgumentException expected){rejected=true;}check(rejected,"original file path prohibited");
            rejected=false;try{upload.requestPayload.fileName("-unsafe",0);}catch(IllegalArgumentException expected){rejected=true;}check(rejected,"unsafe generated filename rejected");
            Map<String,String> duplicateHeaders=new LinkedHashMap<>();duplicateHeaders.put("Authorization","header_a");duplicateHeaders.put("authorization","header_b");
            rejected=false;try{PostmanSamples.Request.withPayload("safe","test","POST",r.requests.get(0).url,null,duplicateHeaders);}catch(IllegalArgumentException expected){rejected=true;}check(rejected,"case insensitive duplicate headers rejected");
            RequestPayload quoted=RequestPayload.multipart(Collections.singletonList(new RequestPayload.Part("text","a\"b",false,true,Collections.emptyMap())));
            rejected=false;try{RequestSample.curlPayload("POST",r.requests.get(0).url,quoted,Collections.emptyMap(),"safe",true);}catch(IllegalArgumentException expected){rejected=true;}check(rejected,"native PowerShell ambiguous quotes rejected");
            System.out.println("Form and multipart checks: "+checks+" passed");
        }finally{try(java.util.stream.Stream<Path> walk=Files.walk(root)){for(Path p:walk.sorted(Comparator.reverseOrder()).toArray(Path[]::new))Files.deleteIfExists(p);}}
    }
}
