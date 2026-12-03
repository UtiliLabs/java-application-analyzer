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
    private static List<List<String>> sheet(Path file,int index)throws Exception{
        List<List<String>> out=new ArrayList<>();try(ZipFile zip=new ZipFile(file.toFile())){DocumentBuilderFactory f=DocumentBuilderFactory.newInstance();f.setNamespaceAware(true);f.setFeature("http://apache.org/xml/features/disallow-doctype-decl",true);Document doc=f.newDocumentBuilder().parse(zip.getInputStream(zip.getEntry("xl/worksheets/sheet"+index+".xml")));
            String ns="http://schemas.openxmlformats.org/spreadsheetml/2006/main";NodeList rows=doc.getElementsByTagNameNS(ns,"row");int cols=doc.getElementsByTagNameNS(ns,"col").getLength();for(int r=2;r<rows.getLength();r++){Element row=(Element)rows.item(r);List<String> cells=new ArrayList<>(Collections.nCopies(cols,""));NodeList nodes=row.getElementsByTagNameNS(ns,"c");for(int i=0;i<nodes.getLength();i++){Element c=(Element)nodes.item(i);int col=0;for(char ch:c.getAttribute("r").toCharArray()){if(ch<'A'||ch>'Z')break;col=col*26+ch-'A'+1;}cells.set(col-1,c.getTextContent());}out.add(cells);}
        }return out;
    }
    /** 전체 분석 결과를 다시 읽고 마스터와 상세의 실제 항목·ID·값을 확인한다. */
    public static void main(String[] args)throws Exception{
        Path temp=Files.createTempDirectory("jaa-report-contract-");try{
            sourceSets(temp);
            Path root=Files.createDirectory(temp.resolve("source"));
            write(root.resolve("Api.java"),"package example; import org.springframework.web.bind.annotation.*; import javax.validation.constraints.Size; import javax.net.ssl.HostnameVerifier; import javax.net.ssl.SSLSession; import javax.net.ssl.X509TrustManager; import java.security.cert.X509Certificate; import org.slf4j.Logger; @RestController class Api { Logger log; @PostMapping(\"/score\") Score score(@RequestBody Request req){return null;} @GetMapping(\"/decimal\") Decimal decimal(@RequestParam double amount){return null;} @GetMapping(\"/log\") String log(@RequestParam String phoneNo){log.info(phoneNo);return phoneNo;} } class Request { @Size(min=3,max=10) public String phoneNo; public int creditScore; } class Score { public double creditScore; public String accountNo; } class Decimal { public double amount; } class BadHost implements HostnameVerifier {public boolean verify(String host,SSLSession session){return true;}} class GoodHost implements HostnameVerifier {public boolean verify(String host,SSLSession session){return false;}} class BadTrust implements X509TrustManager {public void checkServerTrusted(X509Certificate[] chain,String authType){} public void checkClientTrusted(X509Certificate[] chain,String authType){throw new SecurityException();} public X509Certificate[] getAcceptedIssuers(){return null;}} class FakeHost {public boolean verify(String host,SSLSession session){return true;}} ");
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
                boolean collapsed=false;
                for(int i=0;i<columns.getLength();i++)collapsed|=((Element)columns.item(i)).hasAttribute("hidden");
                check(columns.getLength()==86&&collapsed,"master retains all columns and its collapsed outline through publication");
                NodeList rows=sheet.getElementsByTagNameNS("http://schemas.openxmlformats.org/spreadsheetml/2006/main","row");
                boolean continuation=false,summary=false;
                for(int i=3;i<rows.getLength();i++){
                    Element row=(Element)rows.item(i);
                    int height=Integer.parseInt(row.getAttribute("ht"));
                    continuation|="1".equals(row.getAttribute("hidden"))&&"1".equals(row.getAttribute("outlineLevel"));
                    summary|="1".equals(row.getAttribute("collapsed"));
                    NodeList texts=row.getElementsByTagNameNS("http://schemas.openxmlformats.org/spreadsheetml/2006/main","t");
                    for(int j=0;j<texts.getLength();j++){
                        long lines=1+texts.item(j).getTextContent().chars().filter(ch->ch=='\n').count();
                        if(height>390||height<lines*19+12)throw new AssertionError("visible lines fit generated row height");
                    }
                }
                check(continuation&&summary,"published master collapses detail continuations under summary rows");
            }
            Map<String,Object> manifest=map(JsonReader.parse(read(out.resolve("manifest.json"))));check(Boolean.TRUE.equals(manifest.get("policyFailed")),"manifest records known policy breach");check(map(manifest.get("physicalSheets")).size()==2,"physical sheets recorded");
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
            List<List<String>> master=sheet(out.resolve("01-API-Analysis.xlsx"),1),apiDetails=sheet(out.resolve("02-Analysis-Details.xlsx"),1),securityDetails=sheet(out.resolve("02-Analysis-Details.xlsx"),4);
            check(master.get(0).size()==86,"unchanged master headers");
            check(apiDetails.stream().anyMatch(r->r.get(7).startsWith("필드 선언 / FIELD-")&&r.get(13).contains("phoneNo")&&r.get(14).contains("String")&&r.get(16).contains("Size")),"actual Excel typed field row");
            check(securityDetails.stream().anyMatch(r->r.get(7).startsWith("보안 이슈 / SEC-")&&r.get(8).contains("TLS_HOSTNAME_ACCEPT_ALL")&&r.get(11).contains("항상 true")&&r.get(13).contains("기본 호스트")),"actual Excel issue linked guidance");
            // 실제 행 상한보다 작은 시험 상한으로 논리 레코드의 경계를 검증한다.
            List<XlsxWriter.Column> cols=Arrays.asList(new XlsxWriter.Column("ID",20,0),new XlsxWriter.Column("내용",20,0));List<List<Object>> rows=new ArrayList<>();for(int i=0;i<9;i++)rows.add(Arrays.asList("ID-"+i,"한글 데이터 "+i));Path split=temp.resolve("split.xlsx");List<String> names=new XlsxWriter(7).write(split,Collections.singletonList(new XlsxWriter.Sheet("상한 시험","상한 시험","합성 데이터",cols,rows,1)));check(names.equals(Arrays.asList("상한 시험","상한 시험 (2)","상한 시험 (3)")),"physical sheet split");List<String> recovered=new ArrayList<>();for(int i=1;i<=names.size();i++){List<List<String>> data=sheet(split,i);check(data.size()<=5,"physical sheet capacity");for(int j=1;j<data.size();j++)recovered.add(data.get(j).get(0));}check(recovered.equals(Arrays.asList("ID-0","ID-1","ID-2","ID-3","ID-4","ID-5","ID-6","ID-7","ID-8")),"sheet split preserves every record");
            // 사용자 계약의 통합 파일 단일 시트를 지키며 물리 한도를 파일 파트로 넘긴다.
            Path fileParts=temp.resolve("parts.xlsx");Map<String,List<String>> physical=new XlsxWriter(7).writeParts(fileParts,Collections.singletonList(new XlsxWriter.Sheet("통합","통합","합성 데이터",cols,rows,1)));check(physical.keySet().equals(new LinkedHashSet<>(Arrays.asList("parts.xlsx","parts-part002.xlsx","parts-part003.xlsx"))),"physical file split recorded");recovered.clear();for(Map.Entry<String,List<String>> part:physical.entrySet()){check(part.getValue().equals(Collections.singletonList("통합")),"single sheet per master part");Path file=temp.resolve(part.getKey());try(ZipFile book=new ZipFile(file.toFile())){check(book.getEntry("xl/worksheets/sheet2.xml")==null,"no extra master sheet");}List<List<String>> data=sheet(file,1);for(int j=1;j<data.size();j++)recovered.add(data.get(j).get(0));}check(recovered.equals(Arrays.asList("ID-0","ID-1","ID-2","ID-3","ID-4","ID-5","ID-6","ID-7","ID-8")),"file parts preserve every record");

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
            check(sheet(enDir.resolve("01-API-Analysis.xlsx"),1).get(0).contains("Continuation number"),"English actual XLSX header");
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
