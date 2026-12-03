package io.javaapplicationanalyzer;

import io.javaapplicationanalyzer.cli.JaaCli;
import io.javaapplicationanalyzer.model.*;
import io.javaapplicationanalyzer.analysis.*;
import io.javaapplicationanalyzer.discovery.SourceScanner;
import io.javaapplicationanalyzer.report.Json;
import io.javaapplicationanalyzer.report.CellText;
import io.javaapplicationanalyzer.report.CellLayout;
import io.javaapplicationanalyzer.request.RequestSample;
import io.javaapplicationanalyzer.request.PostmanSamples;
import io.javaapplicationanalyzer.report.ReportProjection;
import io.javaapplicationanalyzer.report.XlsxWriter;
import java.util.zip.ZipFile;
import javax.xml.parsers.DocumentBuilderFactory;
import org.w3c.dom.*;
import java.io.*;
import java.nio.charset.StandardCharsets;
import java.nio.file.*;
import java.util.*;

/** 외부 의존성 없이 실행하는 기반 회귀 테스트. 실제 분석 정확도 시험과 별개이다. */
public final class BootstrapTest {
    private static int checks;
    /** 실패한 검증은 즉시 오류를 발생시켜 빌드 성공으로 처리되지 않게 한다. */
    static void check(boolean condition,String name) { checks++; if(!condition)throw new AssertionError(name); }
    /** 격리된 합성 파일을 UTF-8로 생성한다. */
    static void put(Path p,String s) throws IOException { Files.createDirectories(p.getParent()); Files.write(p,s.getBytes(StandardCharsets.UTF_8)); }
    /** JVM 종료를 호출하지 않는 CLI 경로를 사용한다. */
    static int run(String... args) { return JaaCli.run(args,new PrintWriter(new StringWriter()),new PrintWriter(new StringWriter())); }
    /** 탐색·안전 파싱·관계·문자열 처리·CLI 출력 계약을 확인한다. */
    public static void main(String[] args) throws Exception {
        Path temp=Files.createTempDirectory("jaa-test-");
        try {
            Path root=temp.resolve("한글 프로젝트"); Files.createDirectories(root);
            put(root.resolve("src/main/A.java"),"class A {}\n"); put(root.resolve("src/test/T.java"),"class T {}\n");
            put(root.resolve("target/generated.java"),"class G {}\n"); put(root.resolve("config/mapper.xml"),"<mapper>\n<select id='a'>SELECT SECRET_MARKER</select>\n<insert id='b'>INSERT</insert>\n</mapper>");
            put(root.resolve("bad.xml"),"<!DOCTYPE x [<!ENTITY x SYSTEM 'file:///etc/passwd'>]><mapper>&x;</mapper>");
            put(root.resolve("broken.xml"),"<mapper><select>broken");
            boolean link=false; try { Files.createSymbolicLink(root.resolve("external"),temp); link=true; } catch(IOException|UnsupportedOperationException|SecurityException e) { }
            // 탐색 결과와 일부 선언만 지원하는 현재 구현의 기대값을 대조한다.
            Inventory i=new SourceScanner().scan(root); check(i.files.size()==4,"discovery/exclusion");
            if(link)check(i.diagnostics.stream().anyMatch(d->d.code.equals("SCAN_LINK")),"symlink blocked");
            AnalysisResult r=new AnalysisEngine().analyze(i); check(r.declarations.size()==2,"XML declarations");
            check(r.diagnostics.stream().filter(d->d.code.equals("XML_PARTIAL")).count()==2,"DTD and malformed XML rejected");
            // 미해결 상태가 음성으로 집계되지 않는지 확인한다.
            check(TriState.evaluate(true,false,true)==TriState.Y,"positive wins"); check(TriState.evaluate(false,true,false)==TriState.N,"complete negative"); check(TriState.evaluate(false,false,false)==TriState.U,"partial unknown"); check(TriState.evaluate(false,true,true)==TriState.U,"candidate unknown");
            check(!StableId.of("API","ab","c").equals(StableId.of("API","a","bc")),"unambiguous identity");
            check(StableId.of("API","a").equals(StableId.of("API","a")),"deterministic ID");
            RelationIndex.Edge e=new RelationIndex.Edge("A","B","CALL","E",Confidence.CONFIRMED); RelationIndex g=new RelationIndex(Arrays.asList(e,e));
            check(g.outgoing("A").size()==1&&g.incoming("B").size()==1,"edge de-dup and reverse lookup");
            StringWriter json=new StringWriter(); Json.write(json,"a\n\"\\b"); check(json.toString().equals("\"a\\n\\\"\\\\b\""),"JSON escaping");
            // 줄바꿈과 보조 평면 문자 분할에서 원문 손실이 없는지 확인한다.
            String longText="abcdefghij\n😀1234567890\n끝";
            List<String> parts=CellText.split(longText,12);
            check(String.join("",parts).equals(longText),"lossless cell split");
            check(parts.stream().allMatch(part->part.length()<=12),"cell length bound");
            check(parts.stream().noneMatch(part->!part.isEmpty()&&Character.isHighSurrogate(part.charAt(part.length()-1))),"surrogate boundary");
            check(CellText.split("",32767).equals(Collections.singletonList("")),"empty cell split");
            // 한글·장문·CRLF·보조 평면 문자를 포함하는 셀 배치에서도 원문을 잃지 않는다.
            StringBuilder visibleText = new StringBuilder();
            for (int n = 0; n < 100; n++) visibleText.append("회원정보😀 및 SQL 근거 ").append(n).append("\r\n");
            List<CellLayout.Chunk> chunks = CellLayout.plan(visibleText.toString(), 24);
            StringBuilder restored = new StringBuilder();
            for (CellLayout.Chunk c : chunks) restored.append(c.text);
            check(chunks.size() > 1, "visible height split");
            check(restored.toString().equals(visibleText.toString()), "visible split lossless");
            check(chunks.stream().allMatch(c -> c.heightPt <= 390 && c.estimatedLines <= 18 && c.text.length() <= 32767), "visible bounds");
            check(chunks.stream().noneMatch(c -> c.text.endsWith("\r")), "CRLF intact");
            check(CellLayout.plan("", 24).get(0).heightPt >= 34, "empty height");
            // 경로와 쿼리 인코딩, 미해결 변수 및 셸 인용을 확인한다.
            Map<String,String> pathValues=Collections.singletonMap("id","한글 / 1");
            Map<String,List<String>> query=Collections.singletonMap("q",Arrays.asList("a&b", "x+y"));
            RequestSample.Url url=RequestSample.buildUrl("http://localhost:8080/", "/members/{id}", pathValues, query);
            check(url.value.equals("http://localhost:8080/members/%ED%95%9C%EA%B8%80%20%2F%201?q=a%26b&q=x%2By"),"URL encoding");
            check(url.unresolved.isEmpty(),"URL variables resolved");
            RequestSample.Url template=RequestSample.buildUrl(null,"/members/{id}",Collections.emptyMap(),Collections.emptyMap());
            check(template.value.equals("{{baseUrl}}/members/{{id}}")&&template.unresolved.size()==2,"URL template");
            check(RequestSample.curl("POST",url,"{\"name\":\"O'Reilly\"}").contains("O'\\''Reilly"),"POSIX quote");
            try { RequestSample.curl("GET",template,null); throw new AssertionError("unresolved curl"); } catch(IllegalArgumentException expected) { check(true,"unresolved curl blocked"); }
            try { RequestSample.buildUrl("https://user:pass@example.com","/x",Collections.emptyMap(),Collections.emptyMap()); throw new AssertionError("URL userinfo"); } catch(IllegalArgumentException expected) { check(true,"URL userinfo blocked"); }
            try { RequestSample.buildUrl(null,"/x/{id:.*}",Collections.emptyMap(),Collections.emptyMap()); throw new AssertionError("complex mapping"); } catch(IllegalArgumentException expected) { check(true,"complex mapping rejected"); }
            // Windows PowerShell은 JSON 파일 참조 방식으로 네이티브 인용 오류를 줄인다.
            check(RequestSample.curlPowerShell("POST",url,"API-001-request.json").contains("--data-binary '@API-001-request.json'"),"PowerShell body file");
            check(RequestSample.curlPowerShell("GET",url,null).startsWith("curl.exe -q --globoff"),"PowerShell curl executable");
            try { RequestSample.curlPowerShell("POST",url,"../secret.json"); throw new AssertionError("body path"); } catch(IllegalArgumentException expected) { check(true,"body path blocked"); }
            try { RequestSample.curlPowerShell("GET",template,null); throw new AssertionError("unresolved PowerShell"); } catch(IllegalArgumentException expected) { check(true,"unresolved PowerShell blocked"); }
            // Postman은 테스트 주소 및 인증정보를 채우지 않은 정적 JSON 구조만 생성한다.
            PostmanSamples.Request pm=new PostmanSamples.Request("API-001","회원 조회","GET",template,null);
            PostmanSamples.Result postman=PostmanSamples.build(Collections.singletonList(pm));
            StringWriter pmJson=new StringWriter();Json.write(pmJson,postman.collection);
            check(pmJson.toString().contains("collection/v2.1.0/collection.json")&&pmJson.toString().contains("{{baseUrl}}/members/{{id}}"),"Postman collection structure");
            check(!pmJson.toString().contains("\"event\"")&&!pmJson.toString().contains("localhost"),"Postman no scripts or default host");
            StringWriter pmEnv=new StringWriter();Json.write(pmEnv,postman.environment);
            check(pmEnv.toString().contains("\"key\":\"baseUrl\",\"value\":\"\"")&&pmEnv.toString().contains("\"key\":\"id\",\"value\":\"\""),"Postman empty variables");
            try { PostmanSamples.build(Arrays.asList(pm,pm)); throw new AssertionError("Postman duplicate"); } catch(IllegalArgumentException expected) { check(true,"Postman duplicate blocked"); }
            try { new PostmanSamples.Request("API-002","회원 조회","GET",url,null); throw new AssertionError("Postman fixed host"); } catch(IllegalArgumentException expected) { check(true,"Postman fixed host blocked"); }
            // API별로 모든 상세 필드와 비API 진단을 보존하는 투영 기반을 확인한다.
            ReportProjection.Record record=new ReportProjection.Record("API-1","F1","API 상세",Arrays.asList(new ReportProjection.Field("필드","phone\n마스킹","RESPONSE","TRANSFORMS"),new ReportProjection.Field("근거","A.java:3","EVIDENCE")));
            ReportProjection.Record global=new ReportProjection.Record("PROJECT","D1","분석 진단",Collections.singletonList(new ReportProjection.Field("원인","미지원","DIAGNOSTICS")));
            Map<String,Map<String,List<ReportProjection.Entry>>> projected=ReportProjection.project(Arrays.asList(record,global),Arrays.asList("RESPONSE","TRANSFORMS","EVIDENCE","DIAGNOSTICS"));
            check(projected.get("API-1").get("RESPONSE").get(0).value.equals("phone\n마스킹"),"projection retains multiline");
            check(projected.get("API-1").get("TRANSFORMS").get(0).recordId.equals("F1"),"projection multi target");
            check(projected.get("PROJECT").get("DIAGNOSTICS").get(0).value.equals("미지원"),"projection global scope");
            try { ReportProjection.project(Arrays.asList(record,record),Arrays.asList("RESPONSE","TRANSFORMS","EVIDENCE")); throw new AssertionError("duplicate"); } catch(IllegalArgumentException expected) { check(true,"duplicate record blocked"); }
            try { ReportProjection.project(Collections.singletonList(record),Collections.singletonList("RESPONSE")); throw new AssertionError("missing mapping"); } catch(IllegalArgumentException expected) { check(true,"missing mapping blocked"); }
            // 실제 Java XLSX 출력물을 다시 읽어 장문 복원, 수식 주입 방지 및 레이아웃을 검증한다.
            Path workbook=temp.resolve("layout.xlsx");
            List<XlsxWriter.Column> columns=Arrays.asList(new XlsxWriter.Column("API ID",24,0),new XlsxWriter.Column("응답 데이터",42,1),new XlsxWriter.Column("보안 근거",64,1),new XlsxWriter.Column("건수",14,0),new XlsxWriter.Column("HTTP Method",14,0),new XlsxWriter.Column("API 경로",24,0));
            List<List<Object>> excelRows=Arrays.asList(Arrays.asList("API-001",visibleText.toString(),"=HYPERLINK(\"https://example.invalid\")",2,"GET","/alpha"),Arrays.asList("API-002","전화번호: 미확인","< & > \r\n한글😀",0,"POST","/beta"));
            new XlsxWriter().write(workbook,Collections.singletonList(new XlsxWriter.Sheet("API 통합 현황","JAA 레이아웃 시험","합성 데이터 — 분석 결과 아님",columns,excelRows,1)));
            check(Files.size(workbook)>0,"XLSX written");
            try(ZipFile zip=new ZipFile(workbook.toFile())) {
                check(zip.getEntry("xl/styles.xml")!=null,"XLSX styles");
                DocumentBuilderFactory factory=DocumentBuilderFactory.newInstance();factory.setNamespaceAware(true);
                factory.setFeature("http://apache.org/xml/features/disallow-doctype-decl",true);
                Document doc=factory.newDocumentBuilder().parse(zip.getInputStream(zip.getEntry("xl/worksheets/sheet1.xml")));
                String ns="http://schemas.openxmlformats.org/spreadsheetml/2006/main";
                NodeList sheetRows=doc.getElementsByTagNameNS(ns,"row");
                StringBuilder replay=new StringBuilder(); boolean literal=false; boolean special=false; boolean heightOk=true; int physical=0,methods=0,paths=0,numeric=0;
                for(int k=3;k<sheetRows.getLength();k++) {
                    Element er=(Element)sheetRows.item(k); heightOk &= Integer.parseInt(er.getAttribute("ht"))<=390;
                    NodeList cells=er.getElementsByTagNameNS(ns,"c"); boolean first=false;
                    for(int j=0;j<cells.getLength();j++) {
                        Element ec=(Element)cells.item(j); String ref=ec.getAttribute("r"); String v=ec.getTextContent();
                        if(ref.startsWith("A")) first=v.equals("API-001");
                        if(first&&ref.startsWith("A"))physical++;
                        if(first&&ref.startsWith("D"))numeric++;
                        if(first&&ref.startsWith("E")&&v.equals("GET"))methods++;
                        if(first&&ref.startsWith("F")&&v.equals("/alpha"))paths++;
                        if(ref.startsWith("B")&&first) replay.append(v);
                        if(v.startsWith("=HYPERLINK")) literal="inlineStr".equals(ec.getAttribute("t"));
                        if(v.equals("< & > \r\n한글😀")) special=true;
                    }
                }
                check(replay.toString().equals(visibleText.toString()),"XLSX exact long text roundtrip");
                check(physical>1&&methods==physical&&paths==physical&&numeric==1,"method and path filters retain continuation and numeric totals stay logical");
                check(literal&&doc.getElementsByTagNameNS(ns,"f").getLength()==0,"XLSX formula injection blocked");
                check(special,"XLSX XML escaping roundtrip");
                check(heightOk,"XLSX row height bound");
                check(doc.getElementsByTagNameNS(ns,"pane").getLength()==1&&doc.getElementsByTagNameNS(ns,"autoFilter").getLength()==1,"XLSX freeze and filter");
            }
            try { new XlsxWriter().write(workbook,Collections.singletonList(new XlsxWriter.Sheet("시험","제목","안내",columns,excelRows,1))); throw new AssertionError("XLSX overwrite"); } catch(FileAlreadyExistsException expected) { check(true,"XLSX no overwrite"); }
            // 미리보기와 실제 출력의 부작용 및 실패 종료 코드를 검증한다.
            Path dry=temp.resolve("dry"); check(run("--source",root.toString(),"--output",dry.toString(),"--dry-run")== (link?3:0),"dry-run exit"); check(!Files.exists(dry),"dry-run no output");
            Path dest=temp.resolve("output"); check(run("--source",root.toString(),"--output",dest.toString())==3,"partial exit");
            String result=new String(Files.readAllBytes(dest.resolve("analysis-result.json")),StandardCharsets.UTF_8);
            check(!result.contains("SECRET_MARKER")&&!result.contains("root:x:"),"source literal not leaked"); check(result.contains("PARTIAL"),"partial state");
            check(Files.exists(dest.resolve("manifest.json"))&&Files.exists(dest.resolve("01-API-Analysis.xlsx")),"partial report and manifest");
            check(run("--source",root.toString(),"--output",dest.toString())==2,"no overwrite"); check(run("--source",root.toString(),"--output",root.resolve("inside").toString())==2,"no input writes");
            check(run("--source",root.toString(),"--config","x")==2,"unsupported option fails"); check(run("--source")==2,"missing value");
            check(run("--help")==0&&run("--version")==0,"help and version");
            System.out.println("Bootstrap checks: "+checks+" passed");
        } finally { try(java.util.stream.Stream<Path> stream=Files.walk(temp)) { Path[] paths=stream.sorted(Comparator.reverseOrder()).toArray(Path[]::new); for(Path path:paths)Files.deleteIfExists(path); } }
    }
}
