package io.javaapplicationanalyzer.analysis;

import io.javaapplicationanalyzer.analysis.JavaSourceAnalyzer.Row;
import io.javaapplicationanalyzer.config.Settings;
import io.javaapplicationanalyzer.discovery.SourceScanner;
import io.javaapplicationanalyzer.model.*;
import java.util.*;
import java.nio.file.*;
import java.nio.charset.StandardCharsets;

public final class EngineScopeTest {
    static int checks;
    static void check(boolean v,String name){if(!v)throw new AssertionError(name);checks++;}
    static RuleEvaluationFact rule(AnalysisSnapshot snapshot,String id){
        return snapshot.projectRows().stream().filter(r->r.get("ENTRY_ID").equals("PROJECT")).findFirst().get().ruleEvaluations.stream().filter(r->r.ruleId.equals(id)).findFirst().get();
    }
    static void write(Path root,String name,String content)throws Exception{Files.write(root.resolve(name),content.getBytes(StandardCharsets.UTF_8));}
    static AnalysisSnapshot run(Path root,Settings settings)throws Exception{return AnalysisPipeline.analyzeForPublication(new SourceScanner().scan(root),settings,(x,y)->{});}
    public static void main(String[] args)throws Exception{
        Path root=Files.createTempDirectory("jaa-scope");
        try{
            write(root,"application.properties","debug=false\nspring.jpa.show-sql=true\nserver.servlet.session.cookie.secure=true\nserver.error.include-message=${MODE}\n");
            Settings settings=Settings.defaults();
            AnalysisSnapshot snap=run(root,settings);
            RuleEvaluationFact debug=rule(snap,"CONFIG_DEBUG"),cookie=rule(snap,"SESSION_COOKIE"),actuator=rule(snap,"CONFIG_ACTUATOR"),secret=rule(snap,"SECRET_HARDCODE");
            check(debug.expectedSites!=null&&debug.expectedSites==3,"target enumeration independent of value");
            check(debug.evaluatedSites==2&&debug.unresolvedSites==1,"unresolved placeholder");
            check(debug.coverage==RuleEvaluationFact.Coverage.INCOMPLETE,"incomplete target");
            check(debug.outcomes.contains(RuleEvaluationFact.Outcome.SUSPECTED),"positive preserved");
            check(cookie.expectedSites==1&&cookie.evaluatedSites==1&&cookie.coverage==RuleEvaluationFact.Coverage.COMPLETE,"resolved supported scope");
            check(cookie.outcomes.contains(RuleEvaluationFact.Outcome.NOT_DETECTED),"static negative not runtime safety");
            check(actuator.expectedSites==0&&actuator.coverage==RuleEvaluationFact.Coverage.COMPLETE&&actuator.applicability==RuleEvaluationFact.Applicability.NOT_APPLICABLE,"zero scope");
            check(secret.expectedSites!=null&&secret.expectedSites==0&&secret.coverage==RuleEvaluationFact.Coverage.COMPLETE,"mixed scope independently enumerated zero");
            check(!snap.ledger.wholeScopeProof(),"incomplete overall scope");
            write(root,"application.properties","debug=true\ndebug=false\n");
            snap=run(root,Settings.defaults());debug=rule(snap,"CONFIG_DEBUG");
            check(debug.expectedSites==2&&debug.evaluatedSites==2&&debug.knownSites==2,"duplicate declarations distinct target IDs");
            check(debug.findingIds.size()==1,"no duplicate finding");
            write(root,"application.yml","debug: [true\n");
            snap=run(root,Settings.defaults());
            check(rule(snap,"CONFIG_DEBUG").expectedSites==null,"invalid config cannot prove denominator");
            check(rule(snap,"CONFIG_DEBUG").coverage!=RuleEvaluationFact.Coverage.COMPLETE,"invalid config not complete");
            // A separate execution must not inherit prior scope.
            Files.delete(root.resolve("application.yml"));Files.delete(root.resolve("application.properties"));
            snap=run(root,Settings.defaults());
            check(rule(snap,"CONFIG_DEBUG").expectedSites==0&&rule(snap,"CONFIG_DEBUG").knownSites==0,"execution isolation");
            write(root,"application.properties","management.endpoints.web.exposure.include=*,${EXTRA}\n");
            snap=run(root,Settings.defaults());RuleEvaluationFact wildcard=rule(snap,"CONFIG_ACTUATOR");
            check(wildcard.expectedSites==1&&wildcard.unresolvedSites==1&&wildcard.coverage==RuleEvaluationFact.Coverage.INCOMPLETE,"wildcard with unresolved value");
            check(wildcard.outcomes.contains(RuleEvaluationFact.Outcome.SUSPECTED),"known wildcard evidence retained");
            Files.delete(root.resolve("application.properties"));
            verifyConfigurationShapes(root);
            write(root,"Api.java","import org.springframework.web.bind.annotation.*;import org.slf4j.Logger;@RestController class Api{Logger log;static class Box{public String value;}String read(Box b){return b.value;}@GetMapping(\"/reuse\") void reuse(@RequestParam String phoneNo){Box b=new Box();b.value=phoneNo;log.info(read(b));\nlog.info(read(b));\nb.value=null;\nlog.info(read(b));}}");
            JavaSourceAnalyzer analyzer=new JavaSourceAnalyzer(Settings.defaults());
            JavaSourceAnalyzer.Result analyzed=analyzer.analyze(new SourceScanner().scan(root),null);
            Row api=analyzed.rows.stream().filter(r->r.get("PATH").equals("/reuse")).findFirst().get();
            check(analyzer.reusedCallSummaries()>0,"production read-only cache hit");
            check(api.flowFacts.stream().filter(x->x.destination.equals("로그 인자")&&x.source.equals("phoneNo")).count()==2,"heap replacement invalidates cached origin");
            analyzer.analyze(new SourceScanner().scan(root),null);
            check(analyzer.reusedCallSummaries()>0,"new run independently populated cache");
            write(root,"Api.java","import org.springframework.web.bind.annotation.*;import org.slf4j.Logger;@RestController class Api{Logger log;static class Box{public String value;}void write(Box b,String value){b.value=value;}String choose(boolean flag,String value){if(flag)return value;return value;}@GetMapping(\"/writeReuse\") void reuse(@RequestParam String phoneNo,@RequestParam String email,@RequestParam boolean flag){Box b=new Box();write(b,phoneNo);\nwrite(b,phoneNo);\nwrite(b,phoneNo);\nlog.info(b.value);\nwrite(b,email);\nlog.info(b.value);\nlog.info(choose(flag,phoneNo));\nlog.info(choose(flag,phoneNo));}} ");
            analyzed=analyzer.analyze(new SourceScanner().scan(root),null);
            api=analyzed.rows.stream().filter(r->r.get("PATH").equals("/writeReuse")).findFirst().get();
            check(analyzer.reusedWriteSummaries()>0,"actual cached write effect replay");
            check(api.flowFacts.stream().filter(x->x.destination.equals("로그 인자")&&x.source.equals("phoneNo")).map(x->x.evidence).distinct().count()==3,"write replay and multi-return provenance");
            check(api.flowFacts.stream().filter(x->x.destination.equals("로그 인자")&&x.source.equals("email")).count()==1,"different heap/input cannot reuse old summary");
            ControlFlowExecutor<Integer,Integer> flow=new ControlFlowExecutor<>();
            ControlFlowExecutor.Plan<Integer> plan=new ControlFlowExecutor.Plan<>(Arrays.asList(1,2,3));
            List<Integer> result=flow.execute(plan,Collections.singletonList(0),v->v==2,v->true,(op,v)->op==1?Arrays.asList(1,2):Collections.singletonList(v+op));
            check(result.equals(Arrays.asList(6,2)),"terminal edge and deterministic frontier");
            int[] budget={1};
            result=flow.execute(plan,Collections.singletonList(0),v->false,v->budget[0]-->0,(op,v)->Collections.singletonList(v+op));
            check(result.equals(Collections.singletonList(1)),"shared budget blocks later edges");
            ControlFlowExecutor.Plan<Integer> graph=new ControlFlowExecutor.Plan<>(Arrays.asList(1,4),op->op==1?ControlFlowExecutor.Edges.branch(new ControlFlowExecutor.Region<>(Collections.singletonList(2)),new ControlFlowExecutor.Region<>(Collections.singletonList(3))):ControlFlowExecutor.Edges.transfer());
            List<Integer> selected=flow.executeGraph(graph,Collections.singletonList(0),v->v==9,v->true,new ControlFlowExecutor.GraphTransfer<Integer,Integer>(){
                public void prepare(Integer op,Integer value){}
                public List<Integer> apply(Integer op,Integer value){return Collections.singletonList(value+op);}
                public List<ControlFlowExecutor.Choice<Integer>> choose(Integer op,Integer value){return Arrays.asList(new ControlFlowExecutor.Choice<>(value,true),new ControlFlowExecutor.Choice<>(value,false),new ControlFlowExecutor.Choice<>(9,true));}
                public List<Integer> scope(ControlFlowExecutor.Region<Integer> region,Integer value){return flow.execute(new ControlFlowExecutor.Plan<>(region.statements),Collections.singletonList(value),v->v==9,v->true,this::apply);}
                public void finishBranch(Integer op,Integer input,List<Integer> exits){}
                public List<Integer> structured(ControlFlowExecutor.Kind kind,Integer op,Integer value){throw new AssertionError();}
            });
            check(selected.equals(Arrays.asList(6,7,9)),"explicit true/false edges and terminal bypass");
            ControlFlowExecutor.FixedPoint<Integer> point=new ControlFlowExecutor.FixedPoint<>(2,Integer::equals,v->v);
            point.offer(1);check(point.pending()&&point.take()==1&&!point.pending(),"fixed point deterministic queue");
            point.remember(1);check(point.contains(1)&&!point.contains(2)&&!point.full(),"fixed point state equivalence");
            point.remember(2);check(point.full(),"fixed point bounded states");
            Files.delete(root.resolve("Api.java"));
            write(root,"Standard.java","import java.security.MessageDigest;import javax.crypto.Cipher;import javax.net.ssl.SSLContext;import java.util.Random;class Standard {void inspect(String value)throws Exception{MessageDigest.getInstance(\"SHA-256\");MessageDigest.getInstance(\"MD5\");Cipher.getInstance(value);new Random();SSLContext.getInstance(\"TLSv1.3\");}}");
            AnalysisSnapshot standard=run(root,Settings.defaults());
            RuleEvaluationFact digest=rule(standard,"WEAK_DIGEST"),cipher=rule(standard,"WEAK_CIPHER"),random=rule(standard,"RANDOM_WEAK"),protocol=rule(standard,"TLS_LEGACY_PROTOCOL");
            check(digest.expectedSites!=null&&digest.expectedSites==2&&digest.evaluatedSites==2&&digest.coverage==RuleEvaluationFact.Coverage.COMPLETE,"factory scope independently enumerated");
            check(digest.outcomes.contains(RuleEvaluationFact.Outcome.SUSPECTED)&&digest.outcomes.contains(RuleEvaluationFact.Outcome.CONTROL_OBSERVED),"risk and control separate");
            check(cipher.expectedSites!=null&&cipher.expectedSites==1&&cipher.unresolvedSites==1&&cipher.coverage==RuleEvaluationFact.Coverage.INCOMPLETE,"dynamic algorithm is evaluated unresolved");
            check(random.expectedSites!=null&&random.expectedSites==1&&random.evaluatedSites==1&&random.coverage==RuleEvaluationFact.Coverage.COMPLETE,"constructor target");
            check(protocol.expectedSites!=null&&protocol.expectedSites==1&&protocol.coverage==RuleEvaluationFact.Coverage.COMPLETE,"TLS declaration scope");
            check(rule(standard,"DESERIALIZATION").expectedSites==0&&rule(standard,"DESERIALIZATION").outcomes.contains(RuleEvaluationFact.Outcome.NOT_APPLICABLE),"zero enumerated constructors");
            // A source context not evaluated by the method engine cannot be a complete zero.
            write(root,"Standard.java","import java.security.MessageDigest;class Standard{Object field=MessageDigest.getInstance(\"SHA-256\");}");
            standard=run(root,Settings.defaults());
            check(rule(standard,"WEAK_DIGEST").expectedSites==null&&rule(standard,"WEAK_DIGEST").coverage!=RuleEvaluationFact.Coverage.COMPLETE,"unexamined initializer blocks scope proof");
            write(root,"Standard.java","import static java.security.MessageDigest.getInstance;class Standard{void m()throws Exception{getInstance(\"MD5\");}}");
            standard=run(root,Settings.defaults());
            check(rule(standard,"WEAK_DIGEST").expectedSites==null,"unclassified static import blocks denominator");
            write(root,"Standard.java","import java.io.FileInputStream;class Standard{String password=\"fixture-secret-1\";void m(String x)throws Exception{String secret=\"fixture-secret-2\";String apiKey=x;String accessToken=\"\";FileInputStream f=new FileInputStream(\"fixture\");f.close();}void leak()throws Exception{FileInputStream f=new FileInputStream(\"fixture\");}void resource()throws Exception{try(FileInputStream f=new FileInputStream(\"fixture\")) {}}}");
            write(root,"application.properties","spring.datasource.password=fixture-secret-3\n");
            standard=run(root,Settings.defaults());
            RuleEvaluationFact secrets=rule(standard,"SECRET_HARDCODE"),resources=rule(standard,"RESOURCE_LEAK");
            check(secrets.expectedSites!=null&&secrets.expectedSites==5&&secrets.knownSites==5&&secrets.evaluatedSites==4&&secrets.unresolvedSites==1,"Java field/local/config independent secret sites: "+secrets.expectedSites+"/"+secrets.knownSites+"/"+secrets.evaluatedSites+"/"+secrets.unresolvedSites);
            check(resources.expectedSites!=null&&resources.expectedSites==3&&resources.evaluatedSites==2&&resources.unresolvedSites==1,"resource lifetime scope including unsupported try: "+resources.expectedSites+"/"+resources.evaluatedSites+"/"+resources.unresolvedSites);
            Files.delete(root.resolve("application.properties"));
            write(root,"Standard.java","import javax.net.ssl.HostnameVerifier;import javax.net.ssl.SSLSession;class Standard implements HostnameVerifier{public boolean verify(String name,SSLSession session){return true;}} class Other implements HostnameVerifier{public boolean verify(String name,SSLSession session){return false;}}");
            standard=run(root,Settings.defaults());RuleEvaluationFact host=rule(standard,"TLS_HOSTNAME_ACCEPT_ALL");
            check(host.expectedSites!=null&&host.expectedSites==2&&host.evaluatedSites==2&&host.coverage==RuleEvaluationFact.Coverage.COMPLETE,"direct verifier independent targets: "+host.expectedSites+"/"+host.evaluatedSites);
            check(host.outcomes.contains(RuleEvaluationFact.Outcome.FINDING),"accept-all positive");
            write(root,"Standard.java","import javax.xml.XMLConstants;import javax.xml.parsers.DocumentBuilderFactory;import org.springframework.web.multipart.MultipartFile;class Standard{void m(DocumentBuilderFactory db,MultipartFile f,String x)throws Exception{db.setAttribute(XMLConstants.ACCESS_EXTERNAL_DTD,\"all\");db.setAttribute(XMLConstants.ACCESS_EXTERNAL_DTD,\"\");db.setAttribute(XMLConstants.ACCESS_EXTERNAL_DTD,x);f.transferTo(new java.io.File(\"fixed\"));}}");
            standard=run(root,Settings.defaults());RuleEvaluationFact xml=rule(standard,"XML_EXTERNAL"),upload=rule(standard,"FILE_UPLOAD");
            check(xml.expectedSites!=null&&xml.expectedSites==3&&xml.evaluatedSites==2&&xml.unresolvedSites==1,"XML declaration denominator with dynamic control");
            check(xml.findingIds.size()==1&&xml.coverage==RuleEvaluationFact.Coverage.INCOMPLETE,"XML unsafe only, dynamic unresolved");
            check(upload.expectedSites!=null&&upload.expectedSites==1&&upload.evaluatedSites==1&&upload.findingIds.size()==1,"multipart declaration independent denominator");
            write(root,"Standard.java","import javax.xml.parsers.DocumentBuilderFactory;class Standard{Object field;{((DocumentBuilderFactory)field).setAttribute(\"unknown\",\"all\");}void m(Object x){unknown.setFeature(x,true);}}");
            standard=run(root,Settings.defaults());check(rule(standard,"XML_EXTERNAL").expectedSites==null,"unclassified XML declaration blocks denominator");
            write(root,"Standard.java","import java.util.Random;import org.springframework.web.multipart.MultipartFile;class Standard{class Random{Random(){}}void member(){new Random();}<MultipartFile> void generic(MultipartFile file){file.transferTo(null);}void local(){class Random{} new Random();}void real(){new java.util.Random();}}");
            standard=run(root,Settings.defaults());check(rule(standard,"RANDOM_WEAK").findingIds.size()==1,"local/member type does not masquerade as java.util.Random");
            check(rule(standard,"FILE_UPLOAD").findingIds.isEmpty()&&rule(standard,"FILE_UPLOAD").expectedSites==null,"generic receiver does not resolve imported standard type");
            System.out.println("Engine scope checks: "+checks+" passed");
        }finally{try(java.util.stream.Stream<Path> stream=Files.walk(root)){for(Path file:stream.sorted(Comparator.reverseOrder()).toArray(Path[]::new))Files.deleteIfExists(file);}}
    }

    private static void verifyConfigurationShapes(Path root)throws Exception {
        write(root,"application.yml","ordinary:\n  strings: [alpha, beta]\n  numbers: [1, 2]\n"
                +"  nil: null\n  tilde: ~\n  empty:\n  emptyList: []\n  emptyMap: {}\n"
                +"  child:\n    values: [sample, 1, false, null]\n"
                +"debug:\n  setting: true\nserver:\n  port: [8080, 8081]\n"
                +"  servlet:\n    context-path:\n      base: '/invalid'\n"
                +"management:\n  endpoints:\n    web:\n      exposure:\n        include: ['*', '${EXTRA}', 7]\n");
        write(root,"application-local.yml","server:\n  port:\n    fallback: 8080\n  context-path: '${APP_PATH}'\n");
        write(root,"application-dev.yml","server:\n  port: 65536\n  context-path: wrong\n");
        write(root,"application-prod.yml","server:\n  port: 443.0\n  context-path: []\n");
        write(root,"application.properties","server.port=8443\nserver.servlet.context-path=/app\ndebug=true\n");
        List<Diagnostic> diagnostics=new ArrayList<>();
        ConfigRiskAnalyzer.Scan config=new ConfigRiskAnalyzer(Settings.defaults()).scanSemantic(new SourceScanner().scan(root),diagnostics);
        check(diagnostics.size()==8&&diagnostics.stream().allMatch(d->d.code.equals("CONFIG_ENDPOINT_UNRESOLVED")),
                "supported YAML parsed; only ambiguous endpoint declarations diagnosed");
        check(config.coverage.state==AnalysisCoverage.State.PARTIAL,"unresolved declarations reconcile to partial coverage");
        for(String path:Arrays.asList("application.yml","application-local.yml","application-dev.yml","application-prod.yml")){
            List<String> endpoints=config.endpoints.get(path);
            check(endpoints.size()==2&&endpoints.stream().allMatch(e->e.contains("=미확정")),"typed endpoint failure evidence "+path);
        }
        check(config.endpoints.get("application.properties").get(0).contains("server.port=8443"),"properties port retained");
        check(config.endpoints.get("application.properties").get(1).contains("context-path=/app"),"properties context path retained");
        check(config.sites.stream().anyMatch(s->s.ruleId.equals("CONFIG_DEBUG")&&s.state==RuleSiteFact.State.UNRESOLVED),"object debug unresolved");
        check(config.sites.stream().anyMatch(s->s.ruleId.equals("CONFIG_DEBUG")&&s.state==RuleSiteFact.State.EVALUATED),"scalar debug evaluated");
        check(config.sites.stream().anyMatch(s->s.ruleId.equals("CONFIG_ACTUATOR")&&s.state==RuleSiteFact.State.UNRESOLVED)
                &&config.entries.stream().anyMatch(e->e.issueRule.equals("CONFIG_ACTUATOR")),"mixed actuator list retains wildcard and unresolved evidence");
        for(String name:config.endpoints.keySet())Files.delete(root.resolve(name));
    }
}
