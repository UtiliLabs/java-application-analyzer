package io.javaapplicationanalyzer;

import io.javaapplicationanalyzer.analysis.*;
import io.javaapplicationanalyzer.analysis.JavaSourceAnalyzer.Row;
import io.javaapplicationanalyzer.config.Settings;
import io.javaapplicationanalyzer.discovery.SourceScanner;
import io.javaapplicationanalyzer.model.*;
import io.javaapplicationanalyzer.report.OutputDirectory;
import java.nio.charset.StandardCharsets;
import java.nio.file.*;
import java.util.*;

/** 실제 분석기에 입력되는 합성 소스로 r4 변경의 양성·음성·경계를 검증한다. */
public final class ReleaseHardeningTest {
    private static int checks;
    private static void check(boolean result, String description) { checks++; if (!result) throw new AssertionError(description); }
    private static void write(Path root, String name, String text) throws Exception { Files.write(root.resolve(name), text.getBytes(StandardCharsets.UTF_8), StandardOpenOption.CREATE_NEW); }
    /** 테스트용 유효 manifest를 독립적으로 계산한다. 실제 생성기를 호출하여 기대값을 얻지 않는다. */
    private static void validStage(Path stage)throws Exception{
        write(stage,"data.json","{}");write(stage,"analysis.log","fixture");write(stage,"diagnostics.json","[]");
        List<String> files=new ArrayList<>();for(String name:Arrays.asList("data.json","analysis.log","diagnostics.json")){
            byte[] digest=java.security.MessageDigest.getInstance("SHA-256").digest(Files.readAllBytes(stage.resolve(name)));
            StringBuilder hex=new StringBuilder();for(byte b:digest)hex.append(String.format(Locale.ROOT,"%02x",b&255));
            files.add("{\"name\":\""+name+"\",\"sha256\":\""+hex+"\"}");
        }
        write(stage,"manifest.json","{\"status\":\"PARTIAL\",\"outputs\":["+String.join(",",files)+"]}");
    }
    /** 매핑 상수, 설정 후보 및 중복 이슈 연결을 독립적으로 확인한다. */
    public static void main(String[] args) throws Exception {
        Path root=Files.createTempDirectory("jaa-r4-검증 ");
        try {
            write(root,"Routes.java","package test; import org.springframework.web.bind.annotation.*; class Paths { static final String ROOT=\"/root\"; } @RestController @RequestMapping(path=Paths.ROOT,method=RequestMethod.GET) class Routes { static final String CHILD=\"/\"+\"child\"; static final String CYCLE=CYCLE; @PostMapping(CHILD) void child(){} @RequestMapping(\"/any\") void any(){} @GetMapping(CYCLE) void cycle(){} @GetMapping(\"${endpoint}\") void dynamic(){} }");
            write(root,"application-prod.properties","debug=true\nserver.error.include-stacktrace=always\nmanagement.endpoints.web.exposure.include=health,*\nspring.datasource.password=PRIVATE_SENTINEL_82901733\nfeign.httpclient.disable-ssl-validation=true\n");
            write(root,"application-test.properties","debug=false\nserver.error.include-stacktrace=never\nmanagement.endpoints.web.exposure.include=health,info\nspring.datasource.password=${DB_PASSWORD}\nfeign.httpclient.disable-ssl-validation=false\n");
            write(root,"application-dev.yml","server:\n  error:\n    include-message: always\nmanagement:\n  endpoints:\n    web:\n      exposure:\n        include: '*'\n");
            write(root,"application-bad.yml","debug: true\ndebug: false\n");
            write(root,"Mapper.xml","<mapper namespace=\"test.Mapper\"><delete id=\"all\">DELETE FROM MEMBER</delete><delete id=\"one\">DELETE FROM MEMBER WHERE ID = #{id}</delete><update id=\"allUpdate\">UPDATE MEMBER SET NAME = #{name}</update></mapper>");
            Inventory inventory=new SourceScanner().scan(root); JavaSourceAnalyzer.Result result=new JavaSourceAnalyzer().analyze(inventory,null);
            List<Row> routes=new ArrayList<>(); for(Row row:result.rows)if(row.get("ROW_TYPE").equals("API"))routes.add(row);
            check(routes.size()==3,"constant/class method combinations");
            check(routes.stream().anyMatch(r->r.get("PATH").equals("/root/child")&&r.get("METHOD").equals("POST")),"method mapping");
            check(routes.stream().anyMatch(r->r.get("PATH").equals("/root/child")&&r.get("METHOD").equals("GET")),"method condition union");
            check(routes.stream().anyMatch(r->r.get("PATH").equals("/root/any")&&r.get("METHOD").equals("GET")),"class method inherited");
            check(result.diagnostics.stream().filter(d->d.code.equals("ROUTE_UNRESOLVED")).count()==2,"cycle and placeholder rejected");
            List<Row> config=new ConfigRiskAnalyzer(Settings.defaults()).analyze(inventory,result.diagnostics);
            check(config.size()==7,"config candidate count");
            check(config.stream().filter(r->r.issueRule.equals("CONFIG_DEBUG")).count()==3,"debug and error settings");
            check(config.stream().filter(r->r.issueRule.equals("CONFIG_ACTUATOR")).count()==2,"actuator wildcard");
            check(config.stream().filter(r->r.issueRule.equals("CONFIG_TLS")).count()==1,"TLS disable flag");
            check(config.stream().filter(r->r.issueRule.equals("SECRET_HARDCODE")).count()==1,"secret and placeholder separation");
            check(config.stream().noneMatch(r->r.cells.toString().contains("PRIVATE_SENTINEL")),"secret redaction");
            check(config.stream().noneMatch(r->r.get("EVIDENCE").contains("application-test")),"negative config");
            check(result.diagnostics.stream().anyMatch(d->d.code.equals("CONFIG_RISK_PARTIAL")),"duplicate YAML diagnostic");
            List<Row> sql=new SqlSourceAnalyzer().analyze(inventory,result.diagnostics);
            check(sql.size()==3,"SQL count");
            check(sql.stream().filter(r->r.get("ISSUES").contains("SQL_UNBOUNDED")).count()==2,"unbounded update/delete");
            check(sql.stream().filter(r->r.get("SQL").startsWith("test.Mapper.one")).allMatch(r->r.get("ISSUES").isEmpty()),"bounded delete");
            Row a=SecurityRules.candidate("WEAK_CIPHER","a.java:1","a"), b=SecurityRules.candidate("WEAK_DIGEST","b.java:1","b");
            Row aggregate=new Row("SQL-X","UNLINKED","DB·SQL"), api=new Row("API-X","API","API 상세");
            SecurityRules.link(aggregate,a); SecurityRules.link(aggregate,b); SecurityRules.link(api,b); SecurityRules.link(api,aggregate); SecurityRules.summarize(api);
            check(api.issueIds.size()==2&&api.issueRecords.size()==2,"aggregate dedup");
            check(api.get("ISSUES").split("\n").length==2,"aggregate issue lines");
            check(api.get("SUSPECT_COUNT").equals("2"),"aggregate count");
            write(root,"DataFlows.java","package flow; import org.springframework.web.bind.annotation.*; import org.slf4j.Logger; import java.util.Base64; import java.security.MessageDigest; import javax.crypto.Cipher; import com.fasterxml.jackson.annotation.JsonProperty; @RestController class Api { Worker worker; @GetMapping(\"/service\") String service(@RequestParam(\"phoneNo\") String input){String out=worker.handle(input);return out;} @PostMapping(\"/body\") String body(@RequestBody Customer body){String number=body.getPhone();String out=worker.handle(number);return out;} @GetMapping(\"/overload\") String overload(@RequestParam String phone){return worker.ambiguous(phone);} @GetMapping(\"/overloadUnknown\") String overloadUnknown(@RequestParam String phone){return worker.ambiguous(phone.trim());} @GetMapping(\"/overloadNull\") String overloadNull(@RequestParam String phone){return worker.ambiguous(null);} @GetMapping(\"/hash\") byte[] hash(@RequestParam String phone){byte[] bytes=phone.getBytes();return worker.hash(bytes);} @GetMapping(\"/cipher\") byte[] cipher(@RequestParam String phone){byte[] bytes=phone.getBytes();return worker.cipher(bytes);} @GetMapping(\"/neutral\") void neutral(@RequestParam boolean creditScoreEnabled){worker.unrelated(creditScoreEnabled);} } class Customer { @JsonProperty(\"phone_no\") String phone; String getPhone(){return this.phone;} } class Worker { Logger logger; MessageDigest md; Cipher cipher; String handle(String value){byte[] bytes=value.getBytes();String encoded=Base64.getEncoder().encodeToString(bytes);logger.info(encoded);return encoded;} String ambiguous(String x){logger.info(x);return x;} String ambiguous(Integer x){return null;} byte[] hash(byte[] b){return md.digest(b);} byte[] cipher(byte[] b){return cipher.doFinal(b);} void unrelated(boolean b){logger.info(b);} }");
            JavaSourceAnalyzer.Result flows=new JavaSourceAnalyzer().analyze(new SourceScanner().scan(root),null);
            Map<String,Row> flowRoutes=new HashMap<>();for(Row r:flows.rows)if(r.get("ROW_TYPE").equals("API"))flowRoutes.put(r.get("PATH"),r);
            Row service=flowRoutes.get("/service"),body=flowRoutes.get("/body"),overload=flowRoutes.get("/overload"),hash=flowRoutes.get("/hash"),cipher=flowRoutes.get("/cipher"),neutral=flowRoutes.get("/neutral");
            check(service.get("DATA_FLOW").contains("phoneNo")&&service.get("DATA_FLOW").contains("Worker.handle(value)"),"source binding alias to service");
            check(service.get("TRANSFORMS").contains("ENCODED")&&!service.get("TRANSFORMS").contains("ENCRYPTED"),"Base64 not encryption");
            check(service.get("OTHER_SINKS").contains("phoneNo / ENCODED")&&service.get("ISSUES").contains("PRIVACY_LOG"),"cross method encoded data in log");
            check(body.get("DATA_FLOW").contains("body.phone_no")&&body.get("OTHER_SINKS").contains("body.phone_no / ENCODED"),"DTO getter alias flow");
            check(overload.get("OTHER_SINKS").contains("phone")&&overload.get("RES_PI").equals("Y"),"unique exact static argument overload selected");
            for(String path:Arrays.asList("/overloadUnknown","/overloadNull"))check(flowRoutes.get(path).get("OTHER_SINKS").isEmpty()&&flowRoutes.get(path).get("DIAGNOSTICS").contains("오버로드"),path+" unresolved overload not selected");
            check(hash.get("TRANSFORMS").contains("HASHED")&&!hash.get("TRANSFORMS").contains("ENCRYPTED"),"standard hash transform");
            check(cipher.get("TRANSFORMS").contains("UNKNOWN")&&!cipher.get("TRANSFORMS").contains("ENCRYPTED"),"cipher mode unresolved");
            check(neutral.get("ISSUES").isEmpty(),"technical name not a privacy log finding");
            Path outputParent=Files.createTempDirectory("jaa-r4-out-");try{
                Path output=outputParent.resolve("report");
                try(OutputDirectory.Transaction tx=OutputDirectory.begin(root.toRealPath(),output)){
                    write(tx.stage(),"data.json","{}");check(!Files.exists(output.resolve("data.json")),"staging hides unfinished output");
                    boolean blocked=false;try{OutputDirectory.begin(root.toRealPath(),output).close();}catch(java.io.IOException|IllegalArgumentException ex){blocked=true;}check(blocked,"same output reservation rejected");
                }
                check(Files.isDirectory(output)&&!Files.exists(output.resolve(".jaa-staging"))&&!Files.exists(output.resolve("data.json")),"uncommitted stage cleaned");
                // manifest 누락이나 외부 파일 유입 시 미완료 결과를 게시하지 않고 외부 파일을 보존한다.
                boolean missingManifest=false;
                try(OutputDirectory.Transaction tx=OutputDirectory.begin(root.toRealPath(),output)) {
                    write(tx.stage(),"data.json","{}");tx.commit();
                }catch(java.io.IOException ex){missingManifest=true;}
                check(missingManifest&&!Files.exists(output.resolve("data.json"))&&!Files.exists(output.resolve(".jaa-staging")),"missing manifest prevents publication");
                boolean foreignBlocked=false;
                try(OutputDirectory.Transaction tx=OutputDirectory.begin(root.toRealPath(),output)) {
                    validStage(tx.stage());
                    write(output,"external.txt","keep");tx.commit();
                }catch(java.io.IOException ex){foreignBlocked=true;}
                check(foreignBlocked&&!Files.exists(output.resolve("manifest.json"))&&!Files.exists(output.resolve("data.json"))&&!Files.exists(output.resolve(".jaa-staging")),"foreign file blocks publication");
                check(new String(Files.readAllBytes(output.resolve("external.txt")),StandardCharsets.UTF_8).equals("keep"),"foreign file preserved");
                Files.delete(output.resolve("external.txt"));
                for(String failure:Arrays.asList("bad-manifest","changed","missing","unexpected")){
                    boolean rejected=false;
                    try(OutputDirectory.Transaction tx=OutputDirectory.begin(root.toRealPath(),output)){
                        validStage(tx.stage());
                        if(failure.equals("bad-manifest"))Files.write(tx.stage().resolve("manifest.json"),"{}".getBytes(StandardCharsets.UTF_8),StandardOpenOption.TRUNCATE_EXISTING);
                        if(failure.equals("changed"))Files.write(tx.stage().resolve("data.json"),"changed".getBytes(StandardCharsets.UTF_8),StandardOpenOption.TRUNCATE_EXISTING);
                        if(failure.equals("missing"))Files.delete(tx.stage().resolve("data.json"));
                        if(failure.equals("unexpected"))write(tx.stage(),"foreign.txt","foreign");
                        tx.commit();
                    }catch(java.io.IOException ex){rejected=true;}
                    check(rejected&&!Files.exists(output.resolve("manifest.json"))&&!Files.exists(output.resolve("data.json")),"invalid stage not published "+failure);
                }
                try(OutputDirectory.Transaction tx=OutputDirectory.begin(root.toRealPath(),output)){validStage(tx.stage());tx.commit();}
                check(Files.exists(output.resolve("manifest.json"))&&Files.exists(output.resolve("data.json"))&&!Files.exists(output.resolve(".jaa-staging")),"committed output complete");
                boolean blocked=false;try{OutputDirectory.begin(root.toRealPath(),output).close();}catch(java.io.IOException|IllegalArgumentException ex){blocked=true;}check(blocked&&Files.exists(output.resolve("data.json")),"existing result preserved");
            }finally{try(java.util.stream.Stream<Path> stream=Files.walk(outputParent)){for(Path p:stream.sorted(Comparator.reverseOrder()).toArray(Path[]::new))Files.deleteIfExists(p);}}
            write(root,"Joins.xml","<mapper namespace=\"test.Join\"><select id=\"joined\">SELECT a.ID, b.SCORE, COUNT(b.ID) AS CNT FROM CRM.MEMBER a LEFT JOIN CREDIT b ON a.ID = b.MEMBER_ID WHERE a.ID = #{memberId} GROUP BY a.ID, b.SCORE ORDER BY b.SCORE DESC</select><select id=\"ambiguous\">SELECT ID, b.SCORE FROM MEMBER a JOIN CREDIT b ON a.ID = b.MEMBER_ID</select><select id=\"unsupported\">SELECT a.ID FROM MEMBER a WHERE a.ID IN (SELECT ID FROM CREDIT WHERE CREDIT.ID = a.ID)</select><select id=\"subquery\">SELECT a.ID FROM MEMBER a WHERE a.ID IN (SELECT ID FROM CREDIT WHERE SCORE = #{score})</select><select id=\"range\">SELECT ID FROM MEMBER WHERE SCORE BETWEEN #{lo} AND #{hi} AND ID IN (#{a},#{b})</select><select id=\"cte\">WITH C AS (SELECT ID AS MEMBER_ID, SCORE FROM CREDIT) SELECT c.MEMBER_ID FROM C c WHERE c.SCORE = #{score}</select><select id=\"cteBad\">WITH C AS (SELECT ID FROM C) SELECT ID FROM C</select><update id=\"merge\">MERGE INTO MEMBER t USING STAGE s ON (t.ID = s.ID) WHEN MATCHED THEN UPDATE SET t.PHONE = #{phone} WHEN NOT MATCHED THEN INSERT (ID, PHONE) VALUES (s.ID, #{phone})</update><update id=\"mergeBad\">MERGE INTO MEMBER t USING STAGE s ON (t.ID = t.ID) WHEN MATCHED THEN UPDATE SET t.PHONE = #{phone}</update><select id=\"orderAlias\">SELECT ID AS OUT_ID FROM MEMBER ORDER BY OUT_ID</select><select id=\"orderAggregate\">SELECT COUNT(ID) AS CNT FROM MEMBER ORDER BY CNT</select><select id=\"star\">SELECT a.* FROM MEMBER a JOIN CREDIT b ON a.ID = b.MEMBER_ID</select></mapper>");
            List<Row> joins=new SqlSourceAnalyzer().analyze(new SourceScanner().scan(root),new ArrayList<>());Map<String,Row> byName=new HashMap<>();for(Row item:joins)byName.put(item.get("SQL").split(" / ",2)[0],item);
            Row joined=byName.get("test.Join.joined"),ambiguous=byName.get("test.Join.ambiguous"),unsupported=byName.get("test.Join.unsupported"),star=byName.get("test.Join.star");
            check(joined.get("DB_TABLES").contains("CRM.MEMBER / R")&&joined.get("DB_TABLES").contains("CREDIT / R"),"join table aliases");
            check(joined.get("DB_READ").contains("CREDIT.MEMBER_ID / JOIN 조건")&&joined.get("DB_READ").contains("CREDIT.SCORE / ORDER BY"),"join and order roles");
            check(joined.get("DB_MAPPING").contains("CRM.MEMBER.ID ← #{memberId}"),"where binding");
            check(joined.get("DB_READ").contains("CREDIT.ID / 조회 COUNT"),"aggregate column");
            check(ambiguous.get("DIAGNOSTICS").contains("컬럼 귀속 미확인: ID")&&!ambiguous.get("DB_READ").contains("MEMBER.ID / 조회"),"ambiguous unqualified column");
            check(unsupported.get("DB_TABLES").isEmpty(),"correlated unsupported subquery not guessed");
            Row subquery=byName.get("test.Join.subquery"),range=byName.get("test.Join.range"),cte=byName.get("test.Join.cte");
            check(subquery.get("DB_TABLES").contains("CREDIT / R")&&subquery.get("DB_TABLES").contains("MEMBER / R")&&subquery.get("DB_MAPPING").contains("CREDIT.SCORE ← #{score}"),"independent subquery scope");
            check(range.get("DB_MAPPING").contains("MEMBER.SCORE ← #{lo}")&&range.get("DB_MAPPING").contains("MEMBER.SCORE ← #{hi}")&&range.get("DB_MAPPING").contains("MEMBER.ID ← #{b}"),"range and IN bindings");
            check(cte.get("DB_TABLES").equals("CREDIT / R")&&cte.get("DB_READ").contains("CREDIT.ID / 조회")&&cte.get("DB_MAPPING").contains("CREDIT.SCORE ← #{score}"),"CTE alias to physical column");
            check(byName.get("test.Join.cteBad").get("DB_TABLES").isEmpty(),"recursive CTE rejected");
            Row merge=byName.get("test.Join.merge");
            check(merge.get("DB_TABLES").contains("MEMBER / U")&&merge.get("DB_TABLES").contains("MEMBER / C")&&merge.get("DB_TABLES").contains("STAGE / R"),"MERGE branch CRUD");
            check(merge.get("DB_READ").contains("STAGE.ID / MERGE ON 조건")&&merge.get("DB_MAPPING").contains("MEMBER.ID ← STAGE.ID")&&merge.get("DB_WRITE").contains("MEMBER.PHONE / 수정"),"MERGE target source roles");
            check(!merge.get("ISSUES").contains("SQL_UNBOUNDED")&&byName.get("test.Join.mergeBad").get("DB_TABLES").isEmpty(),"MERGE ON boundary and invalid match rejected");
            check(byName.get("test.Join.orderAlias").get("DB_READ").contains("MEMBER.ID / ORDER BY")&&!byName.get("test.Join.orderAlias").get("DB_READ").contains("MEMBER.OUT_ID"),"order alias maps to actual column");
            check(!byName.get("test.Join.orderAggregate").get("DB_READ").contains("MEMBER.CNT")&&byName.get("test.Join.orderAggregate").get("DIAGNOSTICS").contains("별칭 귀속 미확인"),"aggregate alias no fabricated column");
            check(star.get("DIAGNOSTICS").contains("SELECT * 컬럼 미확인"),"wildcard not expanded");
            write(root,"Changes.xml","<mapper namespace=\"test.Change\"><update id=\"range\">UPDATE MEMBER m SET m.PHONE = #{phone}, m.SCORE = m.OLD_SCORE WHERE m.ID IN (#{a},#{b}) AND m.SCORE BETWEEN #{lo} AND #{hi}</update><delete id=\"sub\">DELETE FROM MEMBER WHERE ID IN (SELECT ID FROM CREDIT WHERE SCORE = #{score})</delete><insert id=\"copy\">INSERT INTO ARCHIVE (ID, PHONE) SELECT ID, PHONE FROM MEMBER WHERE ID = #{id}</insert><select id=\"exists\">SELECT ID FROM MEMBER WHERE EXISTS (SELECT ID FROM CREDIT WHERE SCORE = #{score})</select><update id=\"bad\">UPDATE MEMBER m SET z.PHONE = #{phone} WHERE m.ID = #{id}</update><insert id=\"badCount\">INSERT INTO ARCHIVE (ID, PHONE) SELECT ID FROM MEMBER</insert><update id=\"all\">UPDATE MEMBER m SET m.PHONE = #{phone}</update></mapper>");
            Map<String,Row> changes=new HashMap<>();for(Row item:new SqlSourceAnalyzer().analyze(new SourceScanner().scan(root),new ArrayList<>()))changes.put(item.get("SQL").split(" / ",2)[0],item);
            Row changed=changes.get("test.Change.range"),deleted=changes.get("test.Change.sub"),copied=changes.get("test.Change.copy");
            check(changed.get("DB_TABLES").equals("MEMBER / U")&&changed.get("DB_WRITE").contains("MEMBER.PHONE / 수정")&&changed.get("DB_READ").contains("MEMBER.OLD_SCORE / 수정 원천"),"aliased update write and source roles");
            check(changed.get("DB_MAPPING").contains("MEMBER.SCORE ← MEMBER.OLD_SCORE")&&changed.get("DB_MAPPING").contains("MEMBER.ID ← #{b}")&&changed.get("DB_MAPPING").contains("MEMBER.SCORE ← #{hi}"),"range update mappings");
            check(deleted.get("DB_TABLES").contains("MEMBER / D")&&deleted.get("DB_TABLES").contains("CREDIT / R")&&deleted.get("DB_WRITE").contains("MEMBER.ID / 삭제 조건")&&!deleted.get("DB_WRITE").contains("CREDIT.SCORE"),"delete subquery roles");
            check(copied.get("DB_TABLES").contains("ARCHIVE / C")&&copied.get("DB_TABLES").contains("MEMBER / R")&&copied.get("DB_MAPPING").contains("ARCHIVE.PHONE ← MEMBER.PHONE"),"insert select mapping");
            check(changes.get("test.Change.exists").get("DB_MAPPING").contains("CREDIT.SCORE ← #{score}"),"independent exists query");
            check(changes.get("test.Change.bad").get("DB_TABLES").isEmpty()&&changes.get("test.Change.badCount").get("DB_TABLES").isEmpty(),"bad qualifier or arity rejected");
            check(changes.get("test.Change.all").get("ISSUES").contains("SQL_UNBOUNDED"),"aliased unbounded change candidate");
            Row before=SecurityRules.candidate("WEAK_DIGEST","stable.java:12","method:1"),after=SecurityRules.candidate("WEAK_DIGEST","stable.java:28","method:1");
            check(before.get("ENTRY_ID").equals(after.get("ENTRY_ID"))&&!before.get("EVIDENCE").equals(after.get("EVIDENCE")),"line movement keeps finding identity");
            check(!before.get("ENTRY_ID").equals(SecurityRules.candidate("WEAK_DIGEST","stable.java:12","method:2").get("ENTRY_ID")),"different occurrence distinct");
            write(root,"AnnotationSql.java","package sqljava; import org.springframework.web.bind.annotation.*; import org.apache.ibatis.annotations.*; import org.springframework.jdbc.core.JdbcTemplate; @RestController class Api { Mapper mapper; Worker worker; @GetMapping(\"/annotation\") String ann(@RequestParam String id){return mapper.read(id);} @GetMapping(\"/jdbc\") String jdbc(@RequestParam String id){return worker.read(id);} @GetMapping(\"/conflict\") String conflict(@RequestParam String id){return mapper.conflict(id);} } interface Mapper { @Select({\"SELECT NAME\",\"FROM CUSTOMER WHERE ID = #{id}\"}) String read(String id); @Update(\"UPDATE CUSTOMER SET NAME = #{name}\") int update(String name); @Select(\"SELECT ID FROM CUSTOMER\") String conflict(String id); @Select(\"SELECT ID FROM CUSTOMER WHERE NAME = 'PRIVATE_SENTINEL'\") String unsafe(); } class Worker { JdbcTemplate jdbc; Fake fake; String read(String id){fake.queryForObject(\"SELECT SECRET FROM WRONG_TABLE\",id);return jdbc.queryForObject(\"SELECT SCORE FROM CREDIT WHERE ID = ?\",String.class,id);} } class Fake { String queryForObject(String sql,String id){return null;} }");
            write(root,"Conflict.xml","<mapper namespace=\"sqljava.Mapper\"><select id=\"conflict\">SELECT ID FROM OTHER_TABLE</select></mapper>");
            Inventory javaSqlInventory=new SourceScanner().scan(root);JavaSourceAnalyzer.Result javaSql=new JavaSourceAnalyzer().analyze(javaSqlInventory,null);
            check(javaSql.sqlRows.size()==5,"explicit Java SQL declarations only");
            List<Row> allSql=new SqlSourceAnalyzer().analyze(javaSqlInventory,javaSql.diagnostics);allSql.addAll(javaSql.sqlRows);new SqlSourceAnalyzer().link(javaSql.rows,allSql);
            Map<String,Row> sqlRoutes=new HashMap<>();for(Row r:javaSql.rows)if(r.get("ROW_TYPE").equals("API"))sqlRoutes.put(r.get("PATH"),r);
            check(sqlRoutes.get("/annotation").get("DB_READ").contains("CUSTOMER.NAME")&&!sqlRoutes.get("/annotation").get("DB_READ").contains("CREDIT.SCORE"),"annotation links only its own route");
            check(sqlRoutes.get("/jdbc").get("DB_READ").contains("CREDIT.SCORE")&&sqlRoutes.get("/jdbc").get("DB_MAPPING").contains("CREDIT.ID ← ?"),"JDBC positional binding and route");
            check(javaSql.sqlRows.stream().noneMatch(r->r.cells.toString().contains("WRONG_TABLE")||r.cells.toString().contains("PRIVATE_SENTINEL")),"fake JDBC and raw SQL literal not exported");
            check(javaSql.sqlRows.stream().anyMatch(r->r.get("ISSUES").contains("SQL_UNBOUNDED")),"annotation update candidate");
            check(sqlRoutes.get("/conflict").get("DB_TABLES").isEmpty()&&sqlRoutes.get("/conflict").get("DIAGNOSTICS").contains("복수 Mapper"),"XML and annotation conflict unresolved");
            System.out.println("Release hardening checks: "+checks+" passed");
        } finally {try(java.util.stream.Stream<Path> stream=Files.walk(root)){for(Path p:stream.sorted(Comparator.reverseOrder()).toArray(Path[]::new))Files.deleteIfExists(p);}}
    }
}
