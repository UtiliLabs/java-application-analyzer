package io.javaapplicationanalyzer;

import io.javaapplicationanalyzer.analysis.JavaSourceAnalyzer;
import io.javaapplicationanalyzer.analysis.JavaSourceAnalyzer.Row;
import io.javaapplicationanalyzer.discovery.SourceScanner;
import java.nio.charset.StandardCharsets;
import java.nio.file.*;
import java.util.*;

/** 구형 통신 프로토콜 및 XML 외부 접근의 양성·음성·사용자 타입 경계를 검증한다. */
public final class TransportXmlSecurityTest {
    private static int checks;
    /** 실제 소스 분석 결과만 검사하며 단순 규칙 등록을 합격으로 처리하지 않는다. */
    private static void check(boolean condition,String label){if(!condition)throw new AssertionError(label);checks++;}
    /** API 단위의 동일 규칙 발생 건수를 확인한다. */
    private static long count(Row row,String rule){return row.items("ISSUES").stream().filter(x->x.contains(" / "+rule+" / ")).count();}
    /** 대상 코드·XML·네트워크를 실행하지 않는 합성 입력의 정답 시험이다. */
    public static void main(String[] args)throws Exception{
        Path root=Files.createTempDirectory("jaa-transport-xml").toRealPath();
        try{
            String code="package fixture; import org.springframework.web.bind.annotation.*; import javax.net.ssl.*; import javax.xml.*; import javax.xml.parsers.*; import javax.xml.transform.*; import javax.xml.stream.*; import javax.xml.validation.*; import org.springframework.web.client.RestTemplate; "
                +"@RestController class Api { RestTemplate rest; "
                +"@GetMapping(\"/tls\") void tls(){SSLContext.getInstance(\"TLSv1.1\"); SSLContext.getInstance(\"SSLv3\"); SSLContext.getInstance(\"TLSv1.2\"); SSLContext.getInstance(\"TLS\");} "
                +"@GetMapping(\"/xml\") void xml(DocumentBuilderFactory db, TransformerFactory tx, SchemaFactory sc, XMLInputFactory st){"
                +"db.setFeature(\"http://apache.org/xml/features/nonvalidating/load-external-dtd\",true); db.setAttribute(XMLConstants.ACCESS_EXTERNAL_DTD,\"all\");"
                +"tx.setAttribute(XMLConstants.ACCESS_EXTERNAL_STYLESHEET,\"file\"); sc.setProperty(XMLConstants.ACCESS_EXTERNAL_SCHEMA,\"http\");"
                +"st.setProperty(\"javax.xml.stream.isSupportingExternalEntities\",true); db.setFeature(XMLConstants.FEATURE_SECURE_PROCESSING,false); } "
                +"@GetMapping(\"/safe\") void safe(DocumentBuilderFactory db, TransformerFactory tx, SchemaFactory sc, XMLInputFactory st){"
                +"db.setFeature(\"http://apache.org/xml/features/nonvalidating/load-external-dtd\",false); db.setAttribute(XMLConstants.ACCESS_EXTERNAL_DTD,\"\");"
                +"tx.setAttribute(XMLConstants.ACCESS_EXTERNAL_STYLESHEET,\"\"); sc.setProperty(XMLConstants.ACCESS_EXTERNAL_SCHEMA,\"\");"
                +"st.setProperty(\"javax.xml.stream.isSupportingExternalEntities\",false); db.setFeature(XMLConstants.FEATURE_SECURE_PROCESSING,true); } "
                +"@GetMapping(\"/http\") void http(){rest.getForObject(\"http://example.invalid/SYNTHETIC_URL_NEVER_EXPORT\",String.class);rest.getForObject(\"https://example.invalid/secure\",String.class);} "
                +"@GetMapping(\"/shadow\") void shadow(Fake SSLContext, Fake XMLConstants, Fake rest, DocumentBuilderFactory db){SSLContext.getInstance(\"SSLv3\");db.setAttribute(XMLConstants.ACCESS_EXTERNAL_DTD,\"all\");rest.getForObject(\"http://example.invalid\",String.class);} "
                +"@GetMapping(\"/dynamic\") void dynamic(DocumentBuilderFactory db,@RequestParam String config){db.setAttribute(XMLConstants.ACCESS_EXTERNAL_DTD,config);SSLContext.getInstance(config);} } "
                +"class Fake {String ACCESS_EXTERNAL_DTD; void getInstance(String v){} void getForObject(String s, Class<?> c){}}";
            Files.write(root.resolve("Api.java"),code.getBytes(StandardCharsets.UTF_8));
            JavaSourceAnalyzer.Result result=new JavaSourceAnalyzer().analyze(new SourceScanner().scan(root),null);
            Map<String,Row> rows=new HashMap<>();for(Row row:result.rows)if(row.get("ROW_TYPE").equals("API"))rows.put(row.get("PATH"),row);
            check(result.failed==0&&rows.size()==6,"fixture parsed");
            check(count(rows.get("/tls"),"TLS_LEGACY_PROTOCOL")==2,"only explicit legacy TLS");
            check(count(rows.get("/xml"),"XML_EXTERNAL")==6,"six explicit risky XML declarations");
            check(count(rows.get("/safe"),"XML_EXTERNAL")==0,"restrictive XML settings");
            check(count(rows.get("/http"),"HTTP_CLEAR")==1,"HTTP only");
            check(count(rows.get("/shadow"),"TLS_LEGACY_PROTOCOL")==0,"shadowed SSLContext");
            check(count(rows.get("/shadow"),"XML_EXTERNAL")==0,"shadowed XMLConstants");
            check(count(rows.get("/shadow"),"HTTP_CLEAR")==0,"user HTTP type");
            check(count(rows.get("/dynamic"),"XML_EXTERNAL")==0&&count(rows.get("/dynamic"),"TLS_LEGACY_PROTOCOL")==0,"dynamic values not inferred");
            check(rows.get("/xml").get("FINDING_YNU").equals("U")&&rows.get("/xml").get("SUSPECT_YNU").equals("Y"),"candidate not confirmed");
            check(!rows.get("/http").get("ISSUES").contains("SYNTHETIC_URL_NEVER_EXPORT")&&!rows.get("/http").get("REASONS").contains("SYNTHETIC_URL_NEVER_EXPORT"),"literal URL excluded from finding");
            check(rows.get("/tls").get("FIXES").contains("TLS")&&rows.get("/tls").get("STANDARDS").contains("CWE-326"),"action and standard");
            Files.write(root.resolve("Readers.java"),("package fixture; import javax.xml.parsers.*; import java.io.*; "+
                    "import org.springframework.web.bind.annotation.*; @RestController class Readers {\n"+
                    "@GetMapping(\"/default-xml\") void parse(InputStream in) throws Exception {DocumentBuilderFactory.newInstance().newDocumentBuilder().parse(in);}\n"+
                    "@GetMapping(\"/objects\") Object read(ObjectInputStream in) throws Exception {return in.readObject();}\n"+
                    "@GetMapping(\"/primitive\") int readInt(ObjectInputStream in) throws Exception {return in.readInt();}\n"+
                    "@GetMapping(\"/fake-reader\") Object fake(FakeReader in){return in.readObject();} } class FakeReader {Object readObject(){return null;}}")
                    .getBytes(StandardCharsets.UTF_8));
            Files.write(root.resolve("Extra.java"),("package fixture; import org.springframework.web.bind.annotation.*; import org.springframework.web.multipart.MultipartFile; import org.springframework.web.client.RestTemplate; import java.io.File; @RestController class Extra {RestTemplate http; @PostMapping(\"/send\") void send(@RequestParam String phoneNo){http.postForObject(\"https://example.invalid\",phoneNo,String.class);} @GetMapping(\"/urlOnly\") void url(@RequestParam String phoneNo){http.getForObject(phoneNo,String.class);} @PostMapping(\"/upload\") void upload(@RequestPart MultipartFile file){file.transferTo(new File(\"fixed\"));} @PostMapping(\"/fakeUpload\") void fake(FakeFile file){file.transferTo(null);} } class FakeFile {void transferTo(Object arg){}} @RestControllerAdvice class Advice { @ExceptionHandler(Exception.class) String error(Exception e){return e.getMessage();} @ExceptionHandler(RuntimeException.class) String safe(RuntimeException e){return \"fixed\";} }").getBytes(StandardCharsets.UTF_8));
            result=new JavaSourceAnalyzer().analyze(new SourceScanner().scan(root),null);rows.clear();for(Row row:result.rows)if(row.get("ROW_TYPE").equals("API"))rows.put(row.get("PATH"),row);
            check(result.ruleSites().stream().anyMatch(s->s.ruleId.equals("XML_EXTERNAL")&&s.evidence.equals("Readers.java:2")&&s.state.name().equals("UNRESOLVED")),"direct standard XML parse is an unresolved applicable site");
            check(result.ruleSites().stream().anyMatch(s->s.ruleId.equals("DESERIALIZATION")&&s.evidence.equals("Readers.java:3")&&s.state.name().equals("UNRESOLVED")),"standard object reader on an incoming stream is applicable");
            check(count(rows.get("/objects"),"DESERIALIZATION")==1&&count(rows.get("/primitive"),"DESERIALIZATION")==0
                    &&count(rows.get("/fake-reader"),"DESERIALIZATION")==0,"primitive and unrelated object readers excluded");
            check(count(rows.get("/send"),"PRIVACY_TRANSFER")==1&&rows.get("/send").get("EXT_PRIV").equals("Y"),"classified HTTP body candidate");
            check(count(rows.get("/urlOnly"),"PRIVACY_TRANSFER")==0&&count(rows.get("/urlOnly"),"SSRF_DESTINATION")==1,"URL not body");
            check(count(rows.get("/upload"),"FILE_UPLOAD")==1&&count(rows.get("/fakeUpload"),"FILE_UPLOAD")==0,"standard multipart receiver only");
            check(result.rows.stream().filter(x->x.get("ISSUES").contains(" / ERROR_LEAK / ")).count()==1,"exception direct error message only");
            Files.write(root.resolve("application.properties"),"server.servlet.session.cookie.secure=false\nserver.servlet.session.cookie.http-only=true\n".getBytes(StandardCharsets.UTF_8));
            check(new io.javaapplicationanalyzer.analysis.ConfigRiskAnalyzer(io.javaapplicationanalyzer.config.Settings.defaults()).analyze(new SourceScanner().scan(root),new ArrayList<>()).stream().filter(x->x.issueRule.equals("SESSION_COOKIE")).count()==1,"cookie negative flag only");
            Files.write(root.resolve("application.properties"),"server.servlet.session.cookie.secure=false\nserver.servlet.session.cookie.http-only=false\n".getBytes(StandardCharsets.UTF_8));
            List<Row> cookieFindings=new io.javaapplicationanalyzer.analysis.ConfigRiskAnalyzer(io.javaapplicationanalyzer.config.Settings.defaults())
                    .analyze(new SourceScanner().scan(root),new ArrayList<>());
            check(cookieFindings.stream().filter(x->x.issueRule.equals("SESSION_COOKIE")).count()==2
                    &&cookieFindings.stream().anyMatch(x->x.get("REASONS").contains("HttpOnly")&&x.get("STANDARDS").contains("CWE-1004")&&!x.get("STANDARDS").contains("CWE-614"))
                    &&cookieFindings.stream().anyMatch(x->x.get("REASONS").contains("Secure")&&x.get("STANDARDS").contains("CWE-614")&&!x.get("STANDARDS").contains("CWE-1004")),"cookie standards follow each setting independently");
            Files.write(root.resolve("Fluent.java"),("package fixture; import org.springframework.web.bind.annotation.*; import org.springframework.web.client.RestClient; import org.springframework.web.reactive.function.client.WebClient; @RestController class Fluent {RestClient rest; WebClient web; FakeClient fake; @PostMapping(\"/restClient\") void rest(@RequestParam String phoneNo){rest.post().uri(\"https://example.invalid\").body(phoneNo).retrieve();} @PostMapping(\"/webClient\") void web(@RequestParam String phoneNo,@RequestParam String destination){web.post().uri(destination).bodyValue(phoneNo).retrieve();} @GetMapping(\"/clearClient\") void clear(){web.get().uri(\"http://example.invalid/SEEDED_PRIVATE_URL\").retrieve();} @PostMapping(\"/fakeClient\") void fake(@RequestParam String phoneNo){fake.post().uri(\"https://example.invalid\").body(phoneNo).retrieve();}} class FakeClient {FakeClient post(){return this;} FakeClient uri(String x){return this;} FakeClient body(String x){return this;} Object retrieve(){return null;}}").getBytes(StandardCharsets.UTF_8));
            result=new JavaSourceAnalyzer().analyze(new SourceScanner().scan(root),null);rows.clear();for(Row row:result.rows)if(row.get("ROW_TYPE").equals("API"))rows.put(row.get("PATH"),row);
            check(rows.get("/restClient").get("EXT_PRIV").equals("Y")&&rows.get("/restClient").get("EXT_OUT").contains("HTTP 본문"),"RestClient fluent body");
            check(rows.get("/webClient").get("EXT_PRIV").equals("Y")&&count(rows.get("/webClient"),"SSRF_DESTINATION")==1&&count(rows.get("/webClient"),"PRIVACY_TRANSFER")==1,"WebClient URI and body separation");
            check(count(rows.get("/clearClient"),"HTTP_CLEAR")==1&&!rows.get("/clearClient").cells.toString().contains("SEEDED_PRIVATE_URL"),"fluent plaintext URL candidate with literal excluded");
            check(!rows.get("/fakeClient").get("EXT_PRIV").equals("Y")&&count(rows.get("/fakeClient"),"PRIVACY_TRANSFER")==0,"same name custom fluent chain excluded");
            // JDK 요청 객체의 생성과 실제 전송 선언을 별개로 검증한다.
            Files.write(root.resolve("Jdk.java"),("package fixture; import org.springframework.web.bind.annotation.*; import java.net.URI; import java.net.http.*; @RestController class Jdk { HttpClient client; "
                +"@PostMapping(\"/jdkDirect\") void direct(@RequestParam String phoneNo,@RequestParam String destination){client.send(HttpRequest.newBuilder(URI.create(destination)).POST(HttpRequest.BodyPublishers.ofString(phoneNo)).build(),HttpResponse.BodyHandlers.ofString());} "
                +"@PostMapping(\"/jdkLocal\") void local(@RequestParam String phoneNo){HttpRequest req=HttpRequest.newBuilder().uri(URI.create(\"http://example.invalid/SEEDED_JDK_URL\")).POST(HttpRequest.BodyPublishers.ofString(phoneNo)).build();HttpRequest alias=req;phoneNo=\"fixed\";client.sendAsync(alias,HttpResponse.BodyHandlers.ofByteArray());} "
                +"@PostMapping(\"/jdkOverwrite\") void overwrite(@RequestParam String phoneNo){HttpRequest req=HttpRequest.newBuilder(URI.create(\"https://example.invalid\")).POST(HttpRequest.BodyPublishers.ofString(phoneNo)).build();req=HttpRequest.newBuilder(URI.create(\"https://example.invalid\")).GET().build();client.send(req,HttpResponse.BodyHandlers.discarding());} "
                +"@PostMapping(\"/jdkBuildOnly\") void buildOnly(@RequestParam String phoneNo){HttpRequest req=HttpRequest.newBuilder(URI.create(\"https://example.invalid\")).POST(HttpRequest.BodyPublishers.ofString(phoneNo)).build();} "
                +"@GetMapping(\"/jdkFixed\") void fixed(){client.send(HttpRequest.newBuilder(URI.create(\"HTTP://example.invalid/SEEDED_JDK_URL\")).build(),HttpResponse.BodyHandlers.ofString());} }").getBytes(StandardCharsets.UTF_8));
            Files.write(root.resolve("FakeJdk.java"),("package custom; import org.springframework.web.bind.annotation.*; import java.net.URI; import java.net.http.HttpClient; import java.net.http.HttpResponse; @RestController class FakeJdk {HttpClient client; @PostMapping(\"/jdkFake\") void fake(@RequestParam String phoneNo){client.send(HttpRequest.newBuilder(URI.create(\"https://example.invalid\")).POST(HttpRequest.BodyPublishers.ofString(phoneNo)).build(),HttpResponse.BodyHandlers.ofString());}} class HttpRequest { static HttpRequest newBuilder(Object x){return null;} HttpRequest POST(Object x){return null;} HttpRequest build(){return null;} static class BodyPublishers {static Object ofString(String x){return null;}} }").getBytes(StandardCharsets.UTF_8));
            result=new JavaSourceAnalyzer().analyze(new SourceScanner().scan(root),null);rows.clear();for(Row row:result.rows)if(row.get("ROW_TYPE").equals("API"))rows.put(row.get("PATH"),row);
            check(rows.get("/jdkDirect").get("EXT_PRIV").equals("Y")&&count(rows.get("/jdkDirect"),"SSRF_DESTINATION")==1&&count(rows.get("/jdkDirect"),"PRIVACY_TRANSFER")==1,"JDK direct body and URI");
            check(rows.get("/jdkDirect").get("EXT_IN").contains("BodyHandler String"),"JDK response declaration");
            check(rows.get("/jdkLocal").get("EXT_PRIV").equals("Y")&&count(rows.get("/jdkLocal"),"HTTP_CLEAR")==1&&rows.get("/jdkLocal").get("EXT_IN").contains("byte[]"),"JDK immutable request alias retains earlier origin");
            check(!rows.get("/jdkOverwrite").get("EXT_PRIV").equals("Y")&&count(rows.get("/jdkOverwrite"),"PRIVACY_TRANSFER")==0,"JDK overwritten request no old body");
            check(!rows.get("/jdkBuildOnly").get("EXT_USED").equals("Y")&&count(rows.get("/jdkBuildOnly"),"PRIVACY_TRANSFER")==0,"creation is not transmission");
            check(count(rows.get("/jdkFixed"),"HTTP_CLEAR")==1&&count(rows.get("/jdkFixed"),"SSRF_DESTINATION")==0,"fixed scheme case insensitive");
            check(!rows.get("/jdkFake").get("EXT_PRIV").equals("Y")&&count(rows.get("/jdkFake"),"PRIVACY_TRANSFER")==0,"custom builder excluded");
            check(rows.values().stream().noneMatch(x->x.cells.toString().contains("SEEDED_JDK_URL")),"JDK URL literal not exported");
            Files.write(root.resolve("Resource.java"),("package fixture; import org.springframework.web.bind.annotation.*; import java.io.*; import javax.crypto.Cipher; @RestController class Resource {"
                +"@CrossOrigin(origins=\"*\") @GetMapping(\"/resourceLeak\") void leak() throws Exception{FileInputStream f=new FileInputStream(\"SEEDED_RESOURCE_PATH\");f.read();}"
                +"@CrossOrigin(origins=\"https://trusted.example\") @GetMapping(\"/resourceClose\") void close() throws Exception{FileInputStream f=new FileInputStream(\"fixed\");f.close();}"
                +"@GetMapping(\"/resourceTry\") void managed() throws Exception{try(FileInputStream f=new FileInputStream(\"fixed\")){f.read();}}"
                +"@GetMapping(\"/resourceEscape\") FileInputStream escape() throws Exception{FileInputStream f=new FileInputStream(\"fixed\");return f;}"
                +"@GetMapping(\"/resourceBranch\") void branch(boolean x) throws Exception{FileInputStream f=new FileInputStream(\"fixed\");if(x)f.close();}"
                +"@GetMapping(\"/cipherDefault\") void cipher() throws Exception{Cipher.getInstance(\"AES\");Cipher.getInstance(\"AES/GCM/NoPadding\");}}"
                +"class FakeFileInputStream { FakeFileInputStream(String path){} }").getBytes(StandardCharsets.UTF_8));
            result=new JavaSourceAnalyzer().analyze(new SourceScanner().scan(root),null);rows.clear();for(Row row:result.rows)if(row.get("ROW_TYPE").equals("API"))rows.put(row.get("PATH"),row);
            check(count(rows.get("/resourceLeak"),"RESOURCE_LEAK")==1&&count(rows.get("/resourceLeak"),"CORS_OPEN")==1,"straight-line resource and CORS candidate");
            check(count(rows.get("/resourceClose"),"RESOURCE_LEAK")==0&&count(rows.get("/resourceClose"),"CORS_OPEN")==0,"explicit close and restricted origin");
            check(count(rows.get("/resourceTry"),"RESOURCE_LEAK")==0,"try-with-resources not candidate");
            check(count(rows.get("/resourceEscape"),"RESOURCE_LEAK")==0,"returned ownership unresolved");
            check(count(rows.get("/resourceBranch"),"RESOURCE_LEAK")==0,"branch ownership unresolved");
            check(count(rows.get("/cipherDefault"),"WEAK_CIPHER")==1,"default AES mode candidate not GCM");
            check(rows.values().stream().noneMatch(x->x.cells.toString().contains("SEEDED_RESOURCE_PATH")),"resource literal not exported");
            Files.write(root.resolve("application.properties"),"debug=true\ndebug=false\nspring.datasource.password=PRIVATE_SENTINEL_A\nspring.datasource.password=PRIVATE_SENTINEL_B\n".getBytes(StandardCharsets.UTF_8));
            Files.write(root.resolve("application-test.yml"),"management:\n  endpoints:\n    web:\n      exposure:\n        include: [health, \"*\"]\n".getBytes(StandardCharsets.UTF_8));
            List<io.javaapplicationanalyzer.model.Diagnostic> diagnostics=new ArrayList<>();
            List<Row> config=new io.javaapplicationanalyzer.analysis.ConfigRiskAnalyzer(io.javaapplicationanalyzer.config.Settings.defaults()).analyze(new SourceScanner().scan(root),diagnostics);
            check(config.stream().filter(x->x.issueRule.equals("CONFIG_DEBUG")).count()==1,"overwritten unsafe declaration retained as candidate");
            check(config.stream().filter(x->x.issueRule.equals("SECRET_HARDCODE")).count()==1,"duplicate secret declaration deduplicated");
            check(config.stream().filter(x->x.issueRule.equals("CONFIG_ACTUATOR")).count()==1,"actuator YAML list wildcard");
            check(!diagnostics.isEmpty()&&config.stream().noneMatch(x->x.cells.toString().contains("PRIVATE_SENTINEL")),"duplicate diagnostic and no secret values");
            System.out.println("Transport/XML security checks: "+checks+" passed");
        }finally{try(java.util.stream.Stream<Path> walk=Files.walk(root)){for(Path p:walk.sorted(Comparator.reverseOrder()).toArray(Path[]::new))Files.deleteIfExists(p);}}
    }
}
