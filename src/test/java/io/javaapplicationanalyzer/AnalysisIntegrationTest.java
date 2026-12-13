package io.javaapplicationanalyzer;

import io.javaapplicationanalyzer.analysis.*;
import io.javaapplicationanalyzer.analysis.JavaSourceAnalyzer.Row;
import io.javaapplicationanalyzer.discovery.SourceScanner;
import io.javaapplicationanalyzer.model.*;
import io.javaapplicationanalyzer.cli.JaaCli;
import java.io.*;
import java.nio.charset.StandardCharsets;
import java.nio.file.*;
import java.util.*;
import java.util.zip.ZipFile;

/** 실제 합성 소스의 정답과 CLI 출력 계약을 대조하는 통합 회귀 검사. */
public final class AnalysisIntegrationTest {
    private static int checks;
    /** 기대와 다르면 즉시 실패시켜 정상 빌드로 간주하지 않는다. */
    private static void check(boolean ok,String name){checks++;if(!ok)throw new AssertionError(name);}
    /** 실행 코드와 같은 분석 엔진 및 CLI를 사용한다. */
    public static void main(String[] args)throws Exception{
        Path fixture=Paths.get("src/test/fixtures/member");Inventory inventory=new SourceScanner().scan(fixture.toRealPath());
        JavaSourceAnalyzer.Result j=new JavaSourceAnalyzer().analyze(inventory,"http://localhost:8080");
        SqlSourceAnalyzer sql=new SqlSourceAnalyzer();List<Row> ss=sql.analyze(inventory,j.diagnostics);sql.link(j.rows,ss);
        check(j.parsed==2&&j.failed==0,"Java parse exact");check(j.rows.size()==2,"route count");check(ss.size()==2,"SQL count");
        Row get=j.rows.stream().filter(r->r.get("METHOD").equals("GET")).findFirst().get();Row post=j.rows.stream().filter(r->r.get("METHOD").equals("POST")).findFirst().get();
        check(get.get("PATH").equals("/api/members/{id}"),"GET route");check(post.get("PATH").equals("/api/members"),"POST route");check(get.get("NAME_KO").equals("회원 상세 조회"),"Javadoc name");check(get.get("RES_PI").equals("Y")&&get.get("REQ_PI").equals("U"),"classification unknown");check(post.get("REQ_PI").equals("Y")&&post.get("CLASS_REASON").contains("PI-CONTACT"),"request PI candidate");
        check(get.get("DB_TABLES").contains("TB_MEMBER / R")&&!get.get("DB_TABLES").contains(" / C"),"GET mapper relation");check(post.get("DB_TABLES").contains("TB_MEMBER / C")&&!post.get("DB_TABLES").contains(" / R"),"POST mapper relation");check(get.get("DB_READ").contains("TB_MEMBER.PHONE")&&get.get("DB_READ").contains("TB_MEMBER.ID / 조건"),"column roles");check(post.get("DB_MAPPING").contains("TB_MEMBER.PHONE ← #{phone}"),"bind mapping");
        check(get.get("RES_CLEAR").equals("U")&&get.get("AUTHZ").equals("U"),"unknown not safe");check(j.requests.size()==2,"Postman sample count");check(post.get("CURL").contains("curl.exe")&&post.get("CURL").contains("-request.json"),"PowerShell body file");
        Path temp=Files.createTempDirectory("jaa-integration-");try{
            Path root=temp.resolve("source");Files.createDirectories(root);Files.write(root.resolve("Bad.java"),"class Bad {".getBytes(StandardCharsets.UTF_8));
            Files.write(root.resolve("Rule.java"),("import java.security.MessageDigest; class Rule { void weak() throws Exception { MessageDigest.getInstance(\"MD5\"); } void strong() throws Exception { MessageDigest.getInstance(\"SHA-256\"); } String password=\"SEEDED_SECRET_0123456789\"; }").getBytes(StandardCharsets.UTF_8));
            Files.write(root.resolve("Mapper.xml"),("<!DOCTYPE mapper PUBLIC \"-//mybatis.org//DTD Mapper 3.0//EN\" \"https://mybatis.org/dtd/mybatis-3-mapper.dtd\"><mapper namespace=\"x.Mapper\"><select id=\"danger\">SELECT * FROM T WHERE X = ${x}</select><select id=\"ok\">SELECT X FROM T WHERE X = #{x}</select></mapper>").getBytes(StandardCharsets.UTF_8));
            Files.write(root.resolve("evil.xml"),("<!DOCTYPE x [<!ENTITY ext SYSTEM 'file:///etc/passwd'>]><mapper>&ext;</mapper>").getBytes(StandardCharsets.UTF_8));
            Inventory inv=new SourceScanner().scan(root);JavaSourceAnalyzer.Result jr=new JavaSourceAnalyzer().analyze(inv,null);List<Row> sr=sql.analyze(inv,jr.diagnostics);
            check(jr.failed==1,"syntax failure");check(jr.rows.stream().filter(r->r.get("ISSUES").contains("WEAK_DIGEST")).count()==1,"weak versus strong digest");check(jr.rows.stream().filter(r->r.get("ISSUES").contains("SECRET_HARDCODE")).count()==1,"secret rule");check(sr.size()==2,"known mapper DTD only");check(sr.stream().filter(r->r.get("ISSUES").contains("SQL_DYNAMIC")).count()==1,"unsafe substitution candidate");check(jr.diagnostics.stream().anyMatch(d->d.code.equals("SQL_XML_PARTIAL")&&d.path.equals("evil.xml")),"XXE blocked");
            Path output=temp.resolve("out");int code=JaaCli.run(new String[]{"--source",fixture.toString(),"--output",output.toString(),"--base-url","http://localhost:8080"},new PrintWriter(new StringWriter()),new PrintWriter(new StringWriter()));check(code==3,"incomplete exit status");
            check(Files.notExists(output.resolve(post.get("API_ID")+"-request.json")),"unknown access does not publish an executable request body");
            String unresolved=new String(Files.readAllBytes(output.resolve("postman-unresolved.json")),StandardCharsets.UTF_8);
            check(unresolved.contains(post.get("API_ID")),"unresolved access retains the API and reason");
            check(Files.isRegularFile(output.resolve("postman_collection.json")),"collection exists");
            try(ZipFile z=new ZipFile(output.resolve("01-API-Analysis.xlsx").toFile())){check(z.getEntry("xl/worksheets/sheet1.xml")!=null&&z.getEntry("xl/worksheets/sheet2.xml")==null,"master sheet count");}
            check(Files.notExists(output.resolve("02-Analysis-Details.xlsx")),"details published through JSON");
            Path out2=temp.resolve("out2");check(JaaCli.run(new String[]{"--source",root.toString(),"--output",out2.toString()},new PrintWriter(new StringWriter()),new PrintWriter(new StringWriter()))==3,"bad file partial");String json=new String(Files.readAllBytes(out2.resolve("analysis-result.json")),StandardCharsets.UTF_8);check(!json.contains("SEEDED_SECRET_0123456789")&&!json.contains("root:x:"),"seeded secret and external entity not output");
        }finally{try(java.util.stream.Stream<Path> stream=Files.walk(temp)){for(Path path:stream.sorted(Comparator.reverseOrder()).toArray(Path[]::new))Files.deleteIfExists(path);}}
        System.out.println("Analysis integration checks: "+checks+" passed");
    }
}
