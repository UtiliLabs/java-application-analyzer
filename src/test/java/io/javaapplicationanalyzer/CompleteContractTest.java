package io.javaapplicationanalyzer;

import io.javaapplicationanalyzer.analysis.*;
import io.javaapplicationanalyzer.analysis.JavaSourceAnalyzer.Row;
import io.javaapplicationanalyzer.discovery.SourceScanner;
import io.javaapplicationanalyzer.model.*;
import java.nio.charset.StandardCharsets;
import java.nio.file.*;
import java.util.*;

/** 제약 합성, JPA 명시 매핑과 Repository 경로를 실제 Java 소스로 검증한다. */
public final class CompleteContractTest {
    private static int checks;
    private static void check(boolean value,String label){checks++;if(!value)throw new AssertionError(label);}
    private static void write(Path root,String name,String text)throws Exception{Files.write(root.resolve(name),text.getBytes(StandardCharsets.UTF_8),StandardOpenOption.CREATE_NEW);}
    /** 양성, 음성 및 충돌 사례가 서로 섞이지 않는지 확인한다. */
    public static void main(String[] args)throws Exception{
        Path root=Files.createTempDirectory("jaa-contract-r6-한글 ");
        try{
            write(root,"Api.java","package fixture; import org.springframework.web.bind.annotation.*; import jakarta.validation.constraints.*; import jakarta.persistence.*; import org.springframework.data.jpa.repository.*; import org.springframework.transaction.annotation.Transactional; @RestController class Api { CustomerRepo repo; FakeRepo fake; Worker worker; @GetMapping(\"/find\") Object find(@RequestParam Long id){return repo.findById(id);} @GetMapping(\"/jpql\") String jpql(@RequestParam Long id){return repo.lookup(id);} @GetMapping(\"/native\") String nativeQuery(@RequestParam Long id){return worker.nativeQuery(id);} @GetMapping(\"/unknown\") String unknown(@RequestParam Long id){return repo.complex(id);} @GetMapping(\"/fake\") Object fake(@RequestParam Long id){return fake.findById(id);} @PostMapping(\"/save\") Object save(@RequestBody Customer req){return repo.save(req);} @GetMapping(\"/validate\") void validate(@RequestParam @Min(100) @Max(105) int score, @RequestParam @Size(min=8,max=10) String code, @RequestParam @Email String email, @RequestParam @Negative long debt){} @GetMapping(\"/bad\") void bad(@RequestParam @Min(9) @Max(2) int score){} @GetMapping(\"/regex\") void regex(@RequestParam @Pattern(regexp=\".*PRIVATE_SENTINEL_8273.*\") String code){} @GetMapping(\"/overflow\") void overflow(@RequestParam @Min(300) byte code){} @GetMapping(\"/decimal\") void decimal(@RequestParam @DecimalMin(value=\"2.5\",inclusive=false) double price){} } @Entity(name=\"CustomerEntity\") @Table(name=\"CUSTOMER\",schema=\"CRM\") class Customer { @Id @Column(name=\"ID\") public Long id; @Column(name=\"CUSTOMER_NAME\") @Size(min=4,max=5) public String customerName; @Column(name=\"SCORE\") @Min(10) public int creditScore; @Transient public String ignored; } interface CustomerRepo extends JpaRepository<Customer,Long> { @Query(\"SELECT c.customerName FROM CustomerEntity c WHERE c.id = :id\") String lookup(@org.springframework.data.repository.query.Param(\"id\") Long id); @Query(value=\"SELECT SCORE FROM CRM.CUSTOMER WHERE ID = :id\",nativeQuery=true) String nativeLookup(@org.springframework.data.repository.query.Param(\"id\") Long id); @Query(\"SELECT c FROM Other c WHERE c.id = :id\") String complex(Long id); } interface FakeRepo { Object findById(Long id); } class Worker { CustomerRepo repo; @Transactional String nativeQuery(Long id){return repo.nativeLookup(id);} }");
            Inventory inventory=new SourceScanner().scan(root);JavaSourceAnalyzer.Result result=new JavaSourceAnalyzer().analyze(inventory,"http://localhost:8080");
            check(result.parsed==1&&result.failed==0,"synthetic source parsed");
            List<Row> sql=new SqlSourceAnalyzer().analyze(inventory,result.diagnostics);sql.addAll(result.sqlRows);new SqlSourceAnalyzer().link(result.rows,sql);
            Map<String,Row> routes=new HashMap<>();for(Row row:result.rows)if(row.get("ROW_TYPE").equals("API"))routes.put(row.get("PATH"),row);
            check(routes.size()==11,"all API declarations");
            check(routes.get("/find").get("DB_TABLES").contains("CRM.CUSTOMER / R"),"repository findById table");
            check(routes.get("/find").get("DB_READ").contains("CRM.CUSTOMER.ID / ID 조건 후보"),"repository ID column");
            check(routes.get("/find").get("DB_READ").contains("CRM.CUSTOMER.CUSTOMER_NAME"),"entity explicit column");
            check(routes.get("/find").get("SQL").contains("기본 연산 후보")&&!routes.get("/find").get("SQL").contains("SELECT"),"no fabricated ORM SQL");
            check(routes.get("/jpql").get("DB_MAPPING").contains("CRM.CUSTOMER.ID ← :id"),"JPQL binding");
            check(routes.get("/jpql").get("DB_READ").contains("CRM.CUSTOMER.CUSTOMER_NAME / JPQL 조회"),"JPQL projection");
            check(routes.get("/native").get("DB_READ").contains("CRM.CUSTOMER.SCORE")&&routes.get("/native").get("DB_MAPPING").contains("CRM.CUSTOMER.ID ← #{id}"),"native query bind normalization");
            check(routes.get("/native").get("CONTEXT").contains("Transactional"),"transaction declaration traced");
            check(routes.get("/unknown").get("DB_TABLES").isEmpty()&&routes.get("/unknown").get("SQL").contains("@Query"),"wrong entity not fabricated");
            check(routes.get("/fake").get("DB_TABLES").isEmpty(),"custom repository not inferred");
            check(routes.get("/save").get("DB_TABLES").contains("C/U 조건부")&&routes.get("/save").get("DB_WRITE").contains("CRM.CUSTOMER.SCORE"),"save conditional CRUD");
            check(routes.get("/save").get("REQ_CREDIT").equals("Y")&&routes.get("/save").get("CALL_BODY").contains("\"creditScore\":10"),"validated DTO and privacy");
            String url=routes.get("/validate").get("CALL_URL");
            check(url.contains("score=100")&&url.contains("debt=-1")&&url.contains("code=xxxxxxxx")&&url.contains("email=user%40example.com"),"validated scalar URL");
            check(!routes.get("/validate").get("CURL").isEmpty()&&!routes.get("/validate").get("POSTMAN_ID").isEmpty(),"validated request outputs");
            check(routes.get("/bad").get("POSTMAN_ID").isEmpty()&&routes.get("/bad").get("CALL_READY").contains("충돌"),"contradictory constraints no request");
            check(routes.get("/regex").get("POSTMAN_ID").isEmpty()&&routes.get("/regex").get("CALL_READY").contains("정규식"),"untrusted regex not executed");
            check(routes.get("/overflow").get("POSTMAN_ID").isEmpty()&&routes.get("/overflow").get("CALL_READY").contains("범위"),"byte overflow not silently converted");
            check(routes.get("/decimal").get("CALL_URL").contains("price=2.51"),"exclusive decimal bound");
            check(result.rows.stream().noneMatch(r->r.cells.toString().contains("PRIVATE_SENTINEL")),"sensitive regex literal not exported");
            check(result.rows.stream().filter(r->r.get("ENTRY_ID").startsWith("ENTITY-")).anyMatch(r->r.get("DB_MAPPING").contains("Customer.creditScore ↔ CRM.CUSTOMER.SCORE")),"standalone explicit entity mapping preserved");
            check(sql.stream().anyMatch(r->r.get("CALL_PATH").contains(routes.get("/native").get("API_ID"))),"reverse SQL to API");
            Files.createDirectories(root.resolve("group/a"));Files.createDirectories(root.resolve("other/a"));
            write(root,"pom.xml","<project xmlns=\"http://maven.apache.org/POM/4.0.0\"><groupId>fixture</groupId><artifactId>root</artifactId><version>1.0</version><modules><module>group/a</module><module>other/a</module><module>../outside</module></modules><dependencies><dependency><groupId>org.example</groupId><artifactId>lib</artifactId><version>${lib.version}</version></dependency></dependencies></project>");
            write(root.resolve("group/a"),"pom.xml","<project><artifactId>a</artifactId><version>1</version></project>");
            write(root.resolve("other/a"),"build.gradle","dependencies {\n implementation 'org.example:component:1.0'\n // implementation 'wrong:secret:1'\n}\n");
            write(root,"schema.sql","-- CREATE TABLE BAD (NOPE VARCHAR(40));\nCREATE TABLE CRM.CUSTOMER (ID BIGINT PRIMARY KEY, CUSTOMER_NAME VARCHAR(100) DEFAULT 'PRIVATE_SENTINEL_919', SCORE INTEGER, CONSTRAINT CK CHECK (SCORE >= 0));\nINSERT INTO CRM.CUSTOMER VALUES (1, 'CREATE TABLE FAKE (X INT)', 2);\nCREATE TABLE DUP (ID INT); CREATE TABLE DUP (OTHER INT);");
            write(root,"Mapper.xml","<mapper namespace=\"fixture.Mapper\"><select id=\"all\">SELECT * FROM CRM.CUSTOMER</select><select id=\"duplicate\">SELECT * FROM DUP</select><select id=\"other\">SELECT * FROM OTHER.CUSTOMER</select></mapper>");
            inventory=new SourceScanner().scan(root);List<Diagnostic> diagnostics=new ArrayList<>();ProjectStructure project=new ProjectStructure(io.javaapplicationanalyzer.config.Settings.defaults());List<Row> projectRows=project.analyze(inventory,diagnostics);
            check(!project.module("group/a/src/X.java").equals(project.module("other/a/src/X.java")),"same named modules distinct");
            check(projectRows.stream().anyMatch(r->r.get("CONTEXT").contains("fixture:root:1.0")&&r.get("CONTEXT").contains("org.example:lib:미확인")),"Maven declaration without variable expansion");
            check(projectRows.stream().anyMatch(r->r.get("CONTEXT").contains("org.example:component:1.0")),"Gradle literal dependency");
            check(projectRows.stream().noneMatch(r->r.cells.toString().contains("wrong:secret")||r.cells.toString().contains("../outside")),"comment and path escape not exported");
            DdlCatalog ddl=new DdlCatalog(io.javaapplicationanalyzer.config.Settings.defaults());List<Row> ddlRows=ddl.analyze(inventory,diagnostics);List<Row> xmlSql=new SqlSourceAnalyzer().analyze(inventory,diagnostics);ddl.enrich(xmlSql);
            Row all=xmlSql.stream().filter(r->r.get("SQL").startsWith("fixture.Mapper.all / ")).findFirst().get();
            check(all.get("DB_READ").contains("CRM.CUSTOMER.CUSTOMER_NAME")&&all.get("DB_READ").contains("CRM.CUSTOMER.SCORE")&&all.get("DIAGNOSTICS").contains("DDL 선언 기반"),"SELECT star expands only DDL evidence");
            check(xmlSql.stream().filter(r->r.get("SQL").startsWith("fixture.Mapper.duplicate / ")).allMatch(r->r.get("DB_READ").isEmpty()&&r.get("DIAGNOSTICS").contains("복수 정의")),"duplicate DDL not expanded");
            check(xmlSql.stream().filter(r->r.get("SQL").startsWith("fixture.Mapper.other / ")).allMatch(r->r.get("DB_READ").isEmpty()),"different schema not expanded");
            check(ddlRows.size()==3&&ddlRows.stream().noneMatch(r->r.cells.toString().contains("PRIVATE_SENTINEL")||r.cells.toString().contains("BAD")||r.cells.toString().contains("FAKE")),"unused SQL literals and DML values not exported");
            Path namedDdl=Files.createDirectory(root.resolve("named-ddl"));
            write(namedDdl,"schema.sql","CREATE TABLE billing.client (attr VARCHAR(100), email VARCHAR(100) COMMENT '고객전자우편') COMMENT='고객 관리';"
                    +"COMMENT ON COLUMN billing.client.attr IS '고객별칭'; COMMENT ON TABLE billing.client IS '업무 고객';"
                    +"CREATE TABLE other.client (attr VARCHAR(100));");
            List<Row> namedDdlRows=ddl.analyze(new SourceScanner().scan(namedDdl),new ArrayList<>());
            Row billing=namedDdlRows.stream().filter(r->r.get("CONTEXT").contains("billing.client")).findFirst().get();
            check(billing.get("DB_MAPPING").contains("고객전자우편")&&billing.get("DB_MAPPING").contains("고객별칭")
                    &&billing.get("DB_MAPPING").contains("업무 고객")&&billing.get("DIAGNOSTICS").contains("설명 불일치"),"inline and separate DDL comments retain source and conflicts");
            check(namedDdlRows.stream().filter(row->row.get("CONTEXT").contains("other.client"))
                    .noneMatch(row->row.get("DB_MAPPING").contains("고객별칭")),"DDL comments never cross schemas");
            Files.delete(namedDdl.resolve("schema.sql"));
            Files.delete(namedDdl);
            // 실제 선언 타입과 원천을 사용하고 동명 사용자 객체 및 고정 인자는 위험 입력으로 분류하지 않는다.
            write(root,"Sinks.java","package fixture; import org.springframework.web.bind.annotation.*; import org.springframework.web.client.RestTemplate; import org.springframework.jdbc.core.JdbcTemplate; import org.springframework.kafka.core.KafkaTemplate; import org.springframework.cache.Cache; import org.springframework.mail.MailSender; import java.nio.file.Files; import java.nio.file.Paths; import java.nio.file.Path; @RestController class Sinks { RestTemplate http; JdbcTemplate jdbc; KafkaTemplate<String,String> kafka; Cache cache; MailSender mail; FakeHttp fake; SinkWorker worker; @GetMapping(\"/ssrf\") Object ssrf(@RequestParam String url){return http.getForObject(url,String.class);} @GetMapping(\"/sql\") Object sql(@RequestParam String sql){return jdbc.queryForList(sql);} @GetMapping(\"/file\") Object file(@RequestParam String fileName){Path path=Paths.get(fileName);return Files.readAllBytes(path);} @GetMapping(\"/command\") Object command(@RequestParam String cmd){return Runtime.getRuntime().exec(cmd);} @GetMapping(\"/builder\") Object builder(@RequestParam String cmd){return new ProcessBuilder(cmd);} @PostMapping(\"/sinks\") void sinks(@RequestParam String phoneNo){kafka.send(\"test\",phoneNo);cache.put(\"key\",phoneNo);mail.send(phoneNo);} @GetMapping(\"/fixed\") Object fixed(@RequestParam String value){jdbc.queryForList(\"SELECT X FROM T WHERE X = ?\",value);return http.getForObject(\"http://localhost:8080/fixture\",String.class);} @GetMapping(\"/fake-http\") Object fake(@RequestParam String url){return fake.getForObject(url,String.class);} @GetMapping(\"/service-http\") Object service(@RequestParam String url){return worker.forward(url);} @GetMapping(\"/excess\") CreditResponse excess(){return new CreditResponse();} } class FakeHttp { Object getForObject(String a,Class b){return null;} } class SinkWorker { RestTemplate http; Object forward(String url){return http.getForObject(url,String.class);} } class CreditResponse { public int creditScore; }");
            write(root,"UnsupportedDdl.sql","DO $$ BEGIN PERFORM 'x'; CREATE TABLE FALSE_TABLE (ID INT); END $$;");
            inventory=new SourceScanner().scan(root);result=new JavaSourceAnalyzer().analyze(inventory,"http://localhost:8080");
            sql=new SqlSourceAnalyzer().analyze(inventory,result.diagnostics);sql.addAll(result.sqlRows);new SqlSourceAnalyzer().link(result.rows,sql);routes.clear();for(Row row:result.rows)if(row.get("ROW_TYPE").equals("API"))routes.put(row.get("PATH"),row);
            check(routes.get("/ssrf").get("ISSUES").contains("SSRF_DESTINATION")&&routes.get("/ssrf").get("EXT_USED").equals("Y"),"actual HTTP input and direct declaration");
            check(routes.get("/sql").get("ISSUES").contains("SQL_INPUT")&&routes.get("/sql").get("DB_USED").equals("Y"),"actual JDBC statement input");
            check(routes.get("/file").get("ISSUES").contains("PATH_INPUT")&&routes.get("/file").get("OTHER_SINKS").contains("java.nio.file.Files.readAllBytes"),"Path source and typed sink");
            check(routes.get("/command").get("ISSUES").contains("COMMAND_INPUT"),"Runtime command input");
            check(routes.get("/builder").get("ISSUES").contains("COMMAND_INPUT"),"ProcessBuilder input");
            check(routes.get("/sinks").get("OTHER_SINKS").contains("phoneNo / ORIGINAL → org.springframework.kafka.core.KafkaTemplate.send")&&routes.get("/sinks").get("OTHER_SINKS").contains("org.springframework.cache.Cache.put")&&routes.get("/sinks").get("EXTERNAL").contains("org.springframework.mail.MailSender.send"),"message/cache/mail declaration candidates");
            check(!routes.get("/fixed").get("ISSUES").contains("SQL_INPUT")&&!routes.get("/fixed").get("ISSUES").contains("SSRF_DESTINATION"),"fixed destination and bound SQL negative");
            check(!routes.get("/fake-http").get("ISSUES").contains("SSRF_DESTINATION")&&!routes.get("/fake-http").get("EXT_USED").equals("Y"),"same name custom receiver negative");
            check(routes.get("/service-http").get("ISSUES").contains("SSRF_DESTINATION"),"request source across service to HTTP");
            check(routes.get("/excess").get("ISSUES").contains("API_EXCESS_DATA")&&!routes.get("/excess").get("FINDING_YNU").equals("Y"),"sensitive response is manual policy check");
            check(routes.get("/save").get("ISSUES").contains("API_MASS_ASSIGNMENT")&&!routes.get("/save").get("FINDING_YNU").equals("Y"),"entity direct binding manual check");
            check(routes.get("/jpql").get("ISSUES").contains("API_OBJECT_ACCESS")&&!routes.get("/jpql").get("FINDING_YNU").equals("Y"),"object identifier and SQL binding candidate only");
            check(new DdlCatalog(io.javaapplicationanalyzer.config.Settings.defaults()).analyze(inventory,result.diagnostics).stream().noneMatch(r->r.get("CONTEXT").contains("FALSE_TABLE")),"unsupported dollar quote cannot fabricate DDL");
            write(root,"Dynamic.xml","<mapper namespace=\"fixture.Dynamic\"><select id=\"conditions\">SELECT ID FROM MEMBER <where><if test=\"name != null\">AND NAME = #{name}</if><choose><when test=\"type == &apos;PRIVATE_SENTINEL_1222&apos;\">AND TYPE = #{type}</when><otherwise>AND STATUS = #{status}</otherwise></choose></where></select><update id=\"conditionalUpdate\">UPDATE MEMBER <set><if test=\"name != null\">NAME = #{name},</if></set><where><if test=\"id != null\">AND ID = #{id}</if></where></update><select id=\"repeated\">SELECT ID FROM MEMBER WHERE ID IN <foreach collection=\"ids\" item=\"id\" open=\"(\" close=\")\" separator=\",\">#{id}</foreach></select></mapper>");
            List<Row> dynamic=new SqlSourceAnalyzer().analyze(new SourceScanner().scan(root),new ArrayList<Diagnostic>());
            Row conditions=dynamic.stream().filter(r->r.get("SQL").startsWith("fixture.Dynamic.conditions")).findFirst().get();
            check(conditions.items("DB_TABLES").size()==4&&conditions.get("DB_READ").contains("MEMBER.NAME / 조건")&&conditions.get("DB_READ").contains("MEMBER.TYPE / 조건")&&conditions.get("DB_READ").contains("MEMBER.STATUS / 조건"),"if and choose conditional alternatives");
            check(conditions.get("SQL").contains("미포함 후보")&&conditions.get("SQL").contains("when")&&conditions.get("SQL").contains("otherwise")&&conditions.get("DIAGNOSTICS").contains("실제 분기 및 실행 SQL 미확인"),"condition identities preserved");
            Row changed=dynamic.stream().filter(r->r.get("SQL").startsWith("fixture.Dynamic.conditionalUpdate")).findFirst().get();
            check(changed.items("DB_TABLES").size()==2&&changed.get("ISSUES").contains("SQL_UNBOUNDED")&&changed.get("DB_WRITE").contains("MEMBER.NAME"),"set and where produce conditional unbounded risk candidate");
            check(dynamic.stream().filter(r->r.get("SQL").startsWith("fixture.Dynamic.repeated")).allMatch(r->r.get("DIAGNOSTICS").contains("foreach")&&r.get("DB_TABLES").contains("MEMBER / R")&&r.get("DB_MAPPING").contains("MEMBER.ID ← ?")&&!r.get("DB_MAPPING").contains("#{id}")),"bounded foreach structure without fabricated item binding");
            check(dynamic.stream().noneMatch(r->r.cells.toString().contains("PRIVATE_SENTINEL")),"OGNL raw values not exported");
            // 동명 FQN/Mapper/DDL을 독립 모듈에서 선언해도 다른 모듈의 근거를 혼합하지 않는다.
            for(String module:Arrays.asList("iso-a","iso-b","iso-c")){
                Files.createDirectories(root.resolve(module));
                String dep=module.equals("iso-c")?"<dependencies><dependency><groupId>fixture</groupId><artifactId>iso-a</artifactId><version>1</version></dependency></dependencies>":"";
                write(root,module+"/pom.xml","<project><groupId>fixture</groupId><artifactId>"+module+"</artifactId><version>1</version>"+dep+"</project>");
                write(root,module+"/Api.java","package isolation; import org.springframework.web.bind.annotation.*; @RestController class Api {Mapper mapper; @GetMapping(\"/"+module+"\") Contact all(){mapper.all();return null;}} "+(module.equals("iso-c")?"": "class Contact {public String "+(module.equals("iso-a")?"phoneNo":"displayCode")+";} interface Mapper {Contact all();}"));
                if(!module.equals("iso-c")){
                    write(root,module+"/Mapper.xml","<mapper namespace=\"isolation.Mapper\"><select id=\"all\">SELECT * FROM SHARED</select></mapper>");
                    write(root,module+"/Schema.sql","CREATE TABLE SHARED ("+(module.equals("iso-a")?"PHONE":"CODE")+" VARCHAR(20));");
                }
            }
            inventory=new SourceScanner().scan(root);result=new JavaSourceAnalyzer().analyze(inventory,null);SqlSourceAnalyzer isolatedSql=new SqlSourceAnalyzer();sql=isolatedSql.analyze(inventory,result.diagnostics);sql.addAll(result.sqlRows);ddl=new DdlCatalog(io.javaapplicationanalyzer.config.Settings.defaults());ddl.analyze(inventory,result.diagnostics);ddl.enrich(sql);isolatedSql.link(result.rows,sql);
            routes.clear();for(Row row:result.rows)if(row.get("ROW_TYPE").equals("API"))routes.put(row.get("PATH"),row);
            Row a=routes.get("/iso-a"),b=routes.get("/iso-b"),c=routes.get("/iso-c");
            check(a.get("RESPONSE").contains("phoneNo")&&!a.get("RESPONSE").contains("displayCode"),"module A own DTO");
            check(b.get("RESPONSE").contains("displayCode")&&!b.get("RESPONSE").contains("phoneNo"),"module B own DTO");
            check(c.get("RESPONSE").contains("phoneNo")&&!c.get("RESPONSE").contains("displayCode"),"explicit direct Maven module DTO");
            check(a.get("DB_READ").contains("SHARED.PHONE")&&!a.get("DB_READ").contains("SHARED.CODE"),"module A DDL and mapper");
            check(b.get("DB_READ").contains("SHARED.CODE")&&!b.get("DB_READ").contains("SHARED.PHONE"),"module B DDL and mapper");
            check(c.get("DB_READ").contains("SHARED.PHONE")&&!c.get("DB_READ").contains("SHARED.CODE"),"direct Maven mapper uses declaring module DDL");
            // Gradle settings의 기본 project 경로와 직접 compile 의존성을 실제 DTO/SQL 귀속까지 확인한다.
            Path gradle=Files.createDirectory(root.resolve("gradle-fixture"));
            write(gradle,"settings.gradle.kts","rootProject.name = \"fixture\"\ninclude(\":core\", \":app\", \":other\", \":testOnly\")\n");
            for(String mod:Arrays.asList("core","app","other","testOnly")){
                Path folder=Files.createDirectory(gradle.resolve(mod));
                String build=mod.equals("app")?"dependencies {\n implementation(project(\":core\"))\n}\n":mod.equals("testOnly")?"dependencies {\n testImplementation(project(\":core\"))\n}\n":"plugins {\n id(\"java\")\n}\n";
                write(folder,"build.gradle.kts",build);
                if(mod.equals("core")||mod.equals("other")){
                    write(folder,"Contact.java","package gtest; class Contact {public String "+(mod.equals("core")?"phoneNo":"displayCode")+";} interface Mapper {Contact read();}");
                    write(folder,"Mapper.xml","<mapper namespace=\"gtest.Mapper\"><select id=\"read\">SELECT "+(mod.equals("core")?"PHONE":"CODE")+" FROM CONTACT</select></mapper>");
                }else write(folder,"Api.java","package gtest; import org.springframework.web.bind.annotation.*; @RestController class Api {Mapper mapper; @GetMapping(\"/gradle-"+mod+"\") Contact get(){return mapper.read();}}");
            }
            Inventory gi=new SourceScanner().scan(gradle);ProjectStructure gp=new ProjectStructure(io.javaapplicationanalyzer.config.Settings.defaults());gp.analyze(gi,new ArrayList<>());
            check(gp.visible("app","core")&&!gp.visible("app","other")&&!gp.visible("testOnly","core"),"direct compile Gradle only");
            JavaSourceAnalyzer.Result gr=new JavaSourceAnalyzer().analyze(gi,null,gp);
            SqlSourceAnalyzer gs=new SqlSourceAnalyzer(io.javaapplicationanalyzer.config.Settings.defaults(),gp);List<Row> grows=gs.analyze(gi,gr.diagnostics);grows.addAll(gr.sqlRows);gs.link(gr.rows,grows);
            Row app=gr.rows.stream().filter(x->x.get("PATH").equals("/gradle-app")).findFirst().get(), test=gr.rows.stream().filter(x->x.get("PATH").equals("/gradle-testOnly")).findFirst().get();
            check(app.get("RESPONSE").contains("phoneNo")&&!app.get("RESPONSE").contains("displayCode"),"Gradle direct module DTO scope");
            check(app.get("DB_READ").contains("CONTACT.PHONE")&&!app.get("DB_READ").contains("CONTACT.CODE"),"Gradle direct module SQL scope");
            check(test.responseStructure==null&&test.get("DB_TABLES").isEmpty(),"test dependency not production dependency");
            Files.write(gradle.resolve("settings.gradle.kts"),"project(\":core\").projectDir = file(\"other\")\n".getBytes(StandardCharsets.UTF_8),StandardOpenOption.APPEND);
            gp.analyze(new SourceScanner().scan(gradle),new ArrayList<>());check(!gp.visible("app","core"),"custom Gradle directory mapping not guessed");
            // 중복 scope는 Maven 기본 compile로 간주하지 않는다.
            Path malformed=Files.createDirectory(root.resolve("iso-invalid"));write(malformed,"pom.xml","<project><groupId>fixture</groupId><artifactId>bad</artifactId><version>1</version><dependencies><dependency><groupId>fixture</groupId><artifactId>iso-a</artifactId><version>1</version><scope>test</scope><scope>compile</scope></dependency></dependencies></project>");
            project.analyze(new SourceScanner().scan(root),new ArrayList<>());check(!project.visible("iso-invalid","iso-a"),"duplicate Maven scope rejected");
            write(root,"PatternApi.java","import org.springframework.web.bind.annotation.*; import jakarta.validation.constraints.*; @RestController class PatternApi { @GetMapping(\"/patternSafe\") void safe(@RequestParam @Pattern(regexp=\"^[A-Z]{2}[0-9]{3}$\") String code){} @GetMapping(\"/patternSize\") void size(@RequestParam @Pattern(regexp=\"[a-z]+[0-9]?\") @Size(min=5,max=5) String code){} @GetMapping(\"/patternConflict\") void conflict(@RequestParam @Pattern(regexp=\"[A-Z]{3}\") @Size(max=2) String code){} @GetMapping(\"/patternUntrusted\") void unsafe(@RequestParam @Pattern(regexp=\"(a+)+$\") String code){} @GetMapping(\"/patternZero\") void zero(@RequestParam @Pattern(regexp=\"[0-9]{0,2}\") @NotBlank String code){} @GetMapping(\"/patternFlags\") void flags(@RequestParam @Pattern(regexp=\"[A-Z]{2}\", flags=Pattern.Flag.CASE_INSENSITIVE) String code){} }");
            JavaSourceAnalyzer.Result patterns=new JavaSourceAnalyzer().analyze(new SourceScanner().scan(root),"http://localhost:8080");
            Map<String,Row> patternRoutes=new HashMap<>();for(Row row:patterns.rows)if(row.get("PATH").startsWith("/pattern"))patternRoutes.put(row.get("PATH"),row);
            check(patternRoutes.get("/patternSafe").get("CALL_URL").endsWith("code=AA000")&&!patternRoutes.get("/patternSafe").get("POSTMAN_ID").isEmpty(),"safe bounded pattern generated");
            check(patternRoutes.get("/patternSize").get("CALL_URL").endsWith("code=aaaaa")&&!patternRoutes.get("/patternSize").get("POSTMAN_ID").isEmpty(),"pattern and length intersection");
            for(String path:Arrays.asList("/patternConflict","/patternUntrusted","/patternFlags"))check(patternRoutes.get(path).get("POSTMAN_ID").isEmpty(),"unsupported or contradictory pattern blocks request");
            check(patternRoutes.get("/patternZero").get("CALL_URL").endsWith("code=0"),"NotBlank with optional range");
            System.out.println("Contract r6 checks: "+checks+" passed");
        }finally{try(java.util.stream.Stream<Path> walk=Files.walk(root)){for(Path p:walk.sorted(Comparator.reverseOrder()).toArray(Path[]::new))Files.deleteIfExists(p);}}
    }
}
