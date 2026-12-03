package io.javaapplicationanalyzer;

import io.javaapplicationanalyzer.analysis.JavaSourceAnalyzer;
import io.javaapplicationanalyzer.analysis.JavaSourceAnalyzer.Row;
import io.javaapplicationanalyzer.analysis.SqlSourceAnalyzer;
import io.javaapplicationanalyzer.discovery.SourceScanner;
import io.javaapplicationanalyzer.model.Inventory;
import java.nio.charset.StandardCharsets;
import java.nio.file.*;
import java.util.*;

/** 실제 원천, 명시 MyBatis @Param, SQL 컬럼의 3단계 정답 및 오연결 방지 시험. */
public final class MapperFlowTest {
    private static int checks;
    private static void check(boolean yes,String label){if(!yes)throw new AssertionError(label);checks++;}
    private static void write(Path root,String name,String value)throws Exception{Files.write(root.resolve(name),value.getBytes(StandardCharsets.UTF_8));}
    /** 전체 실제 분석 경로와 동일한 순서로 소스/SQL 관계를 연결한다. */
    private static Map<String,Row> analyze(Path root)throws Exception{
        Inventory inventory=new SourceScanner().scan(root);JavaSourceAnalyzer.Result result=new JavaSourceAnalyzer().analyze(inventory,null);
        SqlSourceAnalyzer sql=new SqlSourceAnalyzer();List<Row> rows=sql.analyze(inventory,result.diagnostics);rows.addAll(result.sqlRows);sql.link(result.rows,rows);
        Map<String,Row> routes=new HashMap<>();for(Row row:result.rows)if(row.get("ROW_TYPE").equals("API"))routes.put(row.get("PATH"),row);return routes;
    }
    public static void main(String[] args)throws Exception{
        Path root=Files.createTempDirectory("jaa-mapper-flow").toRealPath();
        try{
            String code="package sample; import org.springframework.web.bind.annotation.*; import org.apache.ibatis.annotations.*; import org.slf4j.Logger; import org.springframework.web.client.RestTemplate; import java.util.Base64; "
                +"@RestController class Api { Mapper mapper; Worker worker; Logger logger; RestTemplate http; "
                +"@PostMapping(\"/insert\") void insert(@RequestParam(\"phoneNo\") String value){worker.save(value);} "
                +"@GetMapping(\"/read\") void read(@RequestParam int customerId){mapper.find(customerId);} "
                +"@PostMapping(\"/update\") void update(@RequestParam String phoneNo,@RequestParam int customerId){mapper.change(phoneNo,customerId);} "
                +"@PostMapping(\"/dynamic\") void dynamic(@RequestParam String phoneNo,@RequestParam boolean flag){if(flag)mapper.dynamic(phoneNo);} "
                +"@PostMapping(\"/encoded\") void encoded(@RequestParam String phoneNo){mapper.save(Base64.getEncoder().encodeToString(phoneNo.getBytes()));} "
                +"@PostMapping(\"/fixed\") void fixed(@RequestParam String phoneNo){mapper.save(\"fixed\");} "
                +"@PostMapping(\"/mismatch\") void mismatch(@RequestParam String phoneNo){mapper.mismatch(phoneNo);} "
                +"@PostMapping(\"/noParam\") void noParam(@RequestParam String phoneNo){mapper.noParam(phoneNo);} "
                +"@PostMapping(\"/dupAlias\") void dupAlias(@RequestParam String phoneNo){mapper.dupAlias(phoneNo,phoneNo);} "
                +"@PostMapping(\"/anno\") void anno(@RequestParam String phoneNo){mapper.annotated(phoneNo);} "
                +"@GetMapping(\"/join\") void join(@RequestParam int customerId){mapper.joined(customerId);} "
                +"@GetMapping(\"/delete\") void delete(@RequestParam int customerId){mapper.remove(customerId);} "
                +"@GetMapping(\"/log\") void log(@RequestParam String phoneNo){logger.info(phoneNo);} "
                +"@GetMapping(\"/httpBody\") void httpBody(@RequestParam String phoneNo){http.postForObject(\"http://localhost:8080/fixture\",phoneNo,String.class);} "
                +"@GetMapping(\"/httpDest\") void httpDest(@RequestParam String phoneNo){http.getForObject(phoneNo,String.class);} "
                +"@GetMapping(\"/noSink\") void noSink(@RequestParam String phoneNo){} } "
                +"class Worker {Mapper mapper;void save(String value){mapper.save(value);}} "
                +"interface Mapper {void save(@Param(\"number\") String arg);void find(@Param(\"key\") int arg);void change(@Param(\"number\") String a,@Param(\"key\") int b);void dynamic(@Param(\"number\") String arg);void mismatch(@Param(\"other\") String arg);void noParam(String number);void dupAlias(@Param(\"number\") String a,@Param(\"number\") String b);@Insert(\"INSERT INTO MEMBER (PHONE) VALUES (#{number})\") void annotated(@Param(\"number\") String arg);void joined(@Param(\"key\") int arg);void remove(@Param(\"key\") int arg);}";
            write(root,"Api.java",code);
            String xml="<mapper namespace=\"sample.Mapper\">"
                +"<insert id=\"save\">INSERT INTO MEMBER (PHONE) VALUES (#{number})</insert>"
                +"<select id=\"find\">SELECT NAME FROM MEMBER WHERE ID = #{key}</select>"
                +"<update id=\"change\">UPDATE MEMBER SET PHONE = #{number} WHERE ID = #{key}</update>"
                +"<update id=\"dynamic\">UPDATE MEMBER <set><if test=\"number != null\">PHONE = #{number},</if></set></update>"
                +"<insert id=\"mismatch\">INSERT INTO MEMBER (PHONE) VALUES (#{number})</insert>"
                +"<insert id=\"noParam\">INSERT INTO MEMBER (PHONE) VALUES (#{number})</insert>"
                +"<insert id=\"dupAlias\">INSERT INTO MEMBER (PHONE) VALUES (#{number})</insert>"
                +"<select id=\"joined\">SELECT M.NAME FROM MEMBER M JOIN ACCOUNT A ON M.ID = A.MEMBER_ID WHERE M.ID = #{key}</select>"
                +"<delete id=\"remove\">DELETE FROM MEMBER WHERE ID = #{key}</delete></mapper>";
            write(root,"Mapper.xml",xml);Map<String,Row> r=analyze(root);check(r.size()==16,"API count");
            Row insert=r.get("/insert"),read=r.get("/read"),update=r.get("/update"),dynamic=r.get("/dynamic");
            check(insert.get("DB_MAPPING").contains("요청 phoneNo (String) → sample.Mapper.save @Param(number) → MEMBER.PHONE"),"wire alias across service to DB field");
            check(insert.get("DB_WRITE").contains("분류 PI=Y")&&insert.get("DATA_FLOW").contains("MEMBER.PHONE")&&insert.get("DB_USED").equals("Y"),"write projection and static access flag");
            check(insert.get("DB_CLEAR").equals("U")&&insert.get("DB_MAPPING").contains("실제 DB 저장·조회 및 보호 미확인"),"no runtime plaintext assertion");
            check(read.get("DB_READ").contains("요청 customerId (int)")&&read.get("DB_MAPPING").contains("MEMBER.ID / 조건")&&!read.get("DB_WRITE").contains("요청 customerId"),"query predicate not write");
            check(update.get("DB_WRITE").contains("@Param(number) → MEMBER.PHONE / 수정")&&update.get("DB_READ").contains("@Param(key) → MEMBER.ID / 조건"),"update assignment versus predicate");
            check(dynamic.get("DB_WRITE").contains("Java 조건 IF")&&dynamic.get("DB_WRITE").contains("SQL 조건 [동적 형태"),"both Java and SQL condition evidence");
            check(r.get("/encoded").get("DB_WRITE").contains("ENCODED")&&!r.get("/encoded").get("DB_WRITE").contains("ENCRYPTED"),"encoding state preserved");
            for(String path:Arrays.asList("/fixed","/mismatch","/noParam","/dupAlias"))check(!r.get(path).get("DB_MAPPING").contains("요청 phoneNo"),"negative "+path);
            check(r.get("/anno").get("DB_WRITE").contains("@Param(number) → MEMBER.PHONE"),"annotated SQL");
            check(r.get("/join").get("DB_READ").contains("@Param(key) → MEMBER.ID / WHERE 조건"),"join alias and bound predicate");
            check(r.get("/delete").get("DB_MAPPING").contains("MEMBER.ID / 삭제 조건")&&!r.get("/delete").get("DB_WRITE").contains("요청 customerId"),"delete predicate not plaintext storage");
            check(r.get("/log").get("LOG_PRIV").equals("Y"),"log inclusion with known origin");
            check(r.get("/httpBody").get("EXT_PRIV").equals("Y")&&r.get("/httpBody").get("EXT_CLEAR").equals("U")&&r.get("/httpBody").get("EXT_OUT").contains("HTTP 본문 인자 후보 #2"),"known body inclusion not runtime cleartext");
            check(r.get("/httpDest").get("EXT_PRIV").equals("U")&&r.get("/httpDest").get("EXT_OUT").contains("HTTP 목적지 인자 후보 #1"),"destination is not body");
            check(r.get("/noSink").get("LOG_PRIV").equals("U"),"absence not safe N");
            write(root,"Duplicate.xml","<mapper namespace=\"sample.Mapper\"><insert id=\"save\">INSERT INTO OTHER (PHONE) VALUES (#{number})</insert></mapper>");
            r=analyze(root);check(!r.get("/insert").get("DB_MAPPING").contains("요청 phoneNo")&&r.get("/insert").get("DIAGNOSTICS").contains("복수 Mapper SQL 후보"),"ambiguous mapper cannot bind");
            // 별도 이름 공간에서 치환·바인딩·미해결을 구분한다. 대상 코드는 실행하지 않는다.
            String raw="package raw; import org.springframework.web.bind.annotation.*; import org.apache.ibatis.annotations.*; "
                +"@RestController class RawApi { RawMapper mapper; "
                +"@GetMapping(\"/raw\") void raw(@RequestParam String sort){mapper.raw(sort); } "
                +"@GetMapping(\"/rawBranch\") void branch(@RequestParam String sort,@RequestParam boolean flag){if(flag)mapper.branch(sort); } "
                +"@GetMapping(\"/rawFixed\") void fixed(@RequestParam String sort){mapper.raw(\"fixed\"); } "
                +"@GetMapping(\"/rawBound\") void bound(@RequestParam String sort){mapper.bound(sort); } "
                +"@GetMapping(\"/rawComplex\") void complex(@RequestParam String sort){mapper.complex(sort); } "
                +"@GetMapping(\"/rawEscaped\") void escaped(@RequestParam String sort){mapper.escaped(sort); } "
                +"@GetMapping(\"/rawAnno\") void anno(@RequestParam String sort){mapper.anno(sort); } "
                +"@GetMapping(\"/rawShadow\") void shadow(@RequestParam String sort){mapper.shadow(sort); } "
                +"@GetMapping(\"/rawOther\") void other(@RequestParam String sort){mapper.other(sort); } } "
                +"interface RawMapper {void raw(@Param(\"order\") String s);void branch(@Param(\"order\") String s);void bound(@Param(\"order\") String s);void complex(@Param(\"order\") String s);void escaped(@Param(\"order\") String s);void shadow(@Param(\"order\") String s);void other(@Param(\"different\") String s);@Select(\"SELECT ID FROM MEMBER ORDER BY ${order}\") void anno(@Param(\"order\") String s);}";
            write(root,"Raw.java",raw);
            write(root,"Raw.xml","<mapper namespace=\"raw.RawMapper\">"
                +"<sql id=\"ordering\">ORDER BY ${order}</sql>"
                +"<select id=\"raw\">SELECT ID FROM MEMBER ORDER BY ${order}</select>"
                +"<select id=\"branch\">SELECT ID FROM MEMBER <if test=\"order != null\"><include refid=\"ordering\"/></if></select>"
                +"<select id=\"bound\">SELECT ID FROM MEMBER WHERE NAME = #{order}</select>"
                +"<select id=\"complex\">SELECT ID FROM MEMBER ORDER BY ${order.toString()}</select>"
                +"<select id=\"escaped\">SELECT ID FROM MEMBER ORDER BY \\${order}</select>"
                +"<select id=\"shadow\"><bind name=\"order\" value=\"'fixed'\"/>SELECT ID FROM MEMBER ORDER BY ${order}</select>"
                +"<select id=\"other\">SELECT ID FROM MEMBER ORDER BY ${order}</select></mapper>");
            r=analyze(root);
            for(String name:Arrays.asList("/raw","/rawBranch","/rawAnno")){
                Row hit=r.get(name);check(hit.get("ISSUES").contains("SQL_DYNAMIC")&&hit.get("ISSUES").contains("SQL_INPUT"),"raw SQL distinct flow finding "+name);
                check(hit.get("DATA_FLOW").contains("요청 sort (String)")&&hit.get("DATA_FLOW").contains("SQL 텍스트 / 문자열 치환"),"raw SQL actual request source "+name);
                check(!hit.get("DB_WRITE").contains("문자열 치환"),"raw SQL is not database storage "+name);
                check(hit.issueRecords.values().stream().anyMatch(v->v.issueRule.equals("SQL_INPUT")&&!v.confirmedIssue&&v.finding.scope.file.startsWith("Raw")),"original declaration scope and candidate "+name);
            }
            check(r.get("/rawBranch").get("DATA_FLOW").contains("Java 조건 IF")&&r.get("/rawBranch").get("DATA_FLOW").contains("SQL 조건 [동적 형태"),"conditional include scope");
            for(String name:Arrays.asList("/rawFixed","/rawBound","/rawComplex","/rawEscaped","/rawShadow","/rawOther"))check(!r.get(name).get("ISSUES").contains("SQL_INPUT")&&!r.get(name).get("DATA_FLOW").contains("SQL 텍스트 / 문자열 치환"),"no inferred raw origin "+name);
            check(!r.get("/rawBound").get("ISSUES").contains("SQL_DYNAMIC")&&r.get("/rawBound").get("DB_READ").contains("MEMBER.NAME"),"bound parameter safe for raw rule");
            check(!r.get("/rawEscaped").get("ISSUES").contains("SQL_DYNAMIC"),"escaped token is not substitution");
            check(r.get("/rawComplex").get("ISSUES").contains("SQL_DYNAMIC")&&r.get("/rawShadow").get("ISSUES").contains("SQL_DYNAMIC"),"unsupported OGNL and bind remain candidates");
            write(root,"RawDuplicate.xml","<mapper namespace=\"raw.RawMapper\"><select id=\"raw\">SELECT ID FROM OTHER ORDER BY ${order}</select></mapper>");
            r=analyze(root);check(!r.get("/raw").get("ISSUES").contains("SQL_INPUT")&&r.get("/raw").get("DIAGNOSTICS").contains("복수 Mapper SQL 후보"),"ambiguous raw SQL cannot link");
            // 동일 XML의 중복 statement가 동일 ID로 접혀 보고서/보안 이슈를 잃는 결함을 재현한다.
            Files.delete(root.resolve("RawDuplicate.xml"));
            write(root,"SameFile.xml","<mapper namespace=\"raw.RawMapper\"><select id=\"raw\" databaseId=\"a\">SELECT ID FROM MEMBER ORDER BY ${order}</select><select id=\"raw\" databaseId=\"b\">SELECT ID FROM OTHER ORDER BY ${order}</select></mapper>");
            Inventory duplicateInventory=new SourceScanner().scan(root);
            SqlSourceAnalyzer duplicateAnalyzer=new SqlSourceAnalyzer();
            List<Row> duplicates=duplicateAnalyzer.analyze(duplicateInventory,new ArrayList<>());
            List<Row> sameFile=new ArrayList<>();for(Row candidate:duplicates)if(candidate.get("EVIDENCE").startsWith("SameFile.xml /"))sameFile.add(candidate);
            check(sameFile.size()==2,"both database variants retained");
            check(!sameFile.get(0).get("ENTRY_ID").equals(sameFile.get(1).get("ENTRY_ID")),"unique statement identity");
            check(!sameFile.get(0).issueRecords.keySet().equals(sameFile.get(1).issueRecords.keySet()),"unique finding identity");
            check(sameFile.stream().allMatch(row->row.get("DIAGNOSTICS").contains("databaseId")),"variant condition diagnostic");
            r=analyze(root);check(!r.get("/raw").get("ISSUES").contains("SQL_INPUT")&&r.get("/raw").get("DIAGNOSTICS").contains("복수 Mapper SQL 후보"),"ambiguous variants cannot bind");
            // 동일한 이름의 SQL fragment와 resultMap은 독립적으로 관리한다.
            String seed="SECRET_TEST_1234567890123456789012345678901234567890";
            write(root,"Names.xml","<mapper namespace=\"safe.Mapper\"><sql id=\"shared\">SELECT ID FROM MEMBER</sql><sql id=\"shared\">SELECT ID FROM OTHER</sql><resultMap id=\"shared\"><result column=\"ID\" property=\"id\"/><result column=\"ID\" property=\""+seed+"\"/></resultMap><select id=\"safe\" resultMap=\"shared\">SELECT ID FROM MEMBER</select><select id=\""+seed+"\">SELECT ID FROM MEMBER</select><select xmlns=\"urn:foreign\" id=\"foreign\">SELECT ID FROM MEMBER</select></mapper>");
            write(root,"Unsafe.xml","<mapper namespace=\""+seed+"\"><select id=\"read\">SELECT ID FROM MEMBER</select></mapper>");
            List<Row> named=new SqlSourceAnalyzer().analyze(new SourceScanner().scan(root),new ArrayList<>());
            check(named.stream().anyMatch(row->row.get("SQL").startsWith("safe.Mapper.safe / ")&&row.get("DB_MAPPING").contains("ID → id")),"fragment collision must not remove resultMap");
            check(named.stream().noneMatch(row->row.cells.toString().contains(seed)),"unsafe mapper attributes never emitted");
            check(named.stream().noneMatch(row->row.get("SQL").startsWith("safe.Mapper.foreign / ")),"foreign XML namespace not a mapper statement");
            check(named.stream().filter(row->row.get("EVIDENCE").startsWith("Unsafe.xml / ")).allMatch(row->row.get("DIAGNOSTICS").contains("보호값")),"unsafe namespace diagnosed");
            System.out.println("Mapper flow checks: "+checks+" passed");
        }finally{try(java.util.stream.Stream<Path> walk=Files.walk(root)){for(Path p:walk.sorted(Comparator.reverseOrder()).toArray(Path[]::new))Files.deleteIfExists(p);}}
    }
}
