package io.javaapplicationanalyzer.analysis;

import io.javaapplicationanalyzer.config.Settings;
import io.javaapplicationanalyzer.discovery.SourceScanner;
import io.javaapplicationanalyzer.model.*;
import java.util.*;
import java.nio.file.*;
import java.nio.charset.StandardCharsets;

/** Completion must follow independent stage and rule evidence, not the absence of diagnostics. */
public final class AnalysisCompletionProofTest {
    private static int checks;
    private static void check(boolean v,String message){if(!v)throw new AssertionError(message);checks++;}
    private static AnalysisCoverage.Entry entry(AnalysisCoverage.Stage s,AnalysisCoverage.State state,Long expected,long observed,long unresolved){return new AnalysisCoverage.Entry(s,state,expected,observed,unresolved,"testUnits","TEST_EVIDENCE");}
    private static List<AnalysisCoverage.Entry> complete(){List<AnalysisCoverage.Entry> result=new ArrayList<>();for(AnalysisCoverage.Stage s:AnalysisCoverage.Stage.values())result.add(entry(s,s==AnalysisCoverage.Stage.PUBLICATION?AnalysisCoverage.State.NOT_RUN:AnalysisCoverage.State.COMPLETE,s==AnalysisCoverage.Stage.PUBLICATION?null:2L,s==AnalysisCoverage.Stage.PUBLICATION?0:2,0));return result;}
    private static AnalysisCoverage ledger(List<AnalysisCoverage.Entry> stages){return new AnalysisCoverage(2,0,2,0,2,0,0,0,stages);}
    public static void main(String[] args)throws Exception{
        check(ledger(complete()).wholeScopeProof(),"all independent stages proven, publication pending");
        for(AnalysisCoverage.Stage s:AnalysisCoverage.Stage.values()){
            if(s==AnalysisCoverage.Stage.PUBLICATION)continue;
            List<AnalysisCoverage.Entry> missing=complete();missing.removeIf(e->e.stage==s);check(!ledger(missing).wholeScopeProof(),"missing "+s);
            List<AnalysisCoverage.Entry> duplicate=complete();duplicate.add(entry(s,AnalysisCoverage.State.PARTIAL,2L,1,1));check(!ledger(duplicate).wholeScopeProof(),"contradictory duplicate "+s);
            List<AnalysisCoverage.Entry> same=complete();same.add(entry(s,AnalysisCoverage.State.COMPLETE,2L,2,0));check(!ledger(same).wholeScopeProof(),"duplicate complete "+s);
            for(AnalysisCoverage.Entry invalid:Arrays.asList(entry(s,AnalysisCoverage.State.COMPLETE,null,2,0),entry(s,AnalysisCoverage.State.COMPLETE,3L,2,0),entry(s,AnalysisCoverage.State.COMPLETE,2L,2,1),entry(s,AnalysisCoverage.State.NOT_PROVEN,2L,2,0))){List<AnalysisCoverage.Entry> changed=complete();changed.set(s.ordinal(),invalid);check(!ledger(changed).wholeScopeProof(),"invalid proof "+s+"/"+invalid.state);}
        }
        check(!new AnalysisCoverage(2,0,1,1,2,0,0,0,complete()).wholeScopeProof(),"parse failure blocks even complete entries");
        check(!new AnalysisCoverage(2,0,2,0,2,1,0,0,complete()).wholeScopeProof(),"body failure blocks");
        Path root=Files.createTempDirectory("jaa-proof");
        try{
            Files.write(root.resolve("Empty.java"),"class Empty {}".getBytes(StandardCharsets.UTF_8));
            Settings settings=Settings.defaults();
            AnalysisSnapshot snapshot=AnalysisPipeline.analyzeForPublication(new SourceScanner().scan(root),settings,(s,c)->{});
            check(snapshot.ledger.wholeScopeProof()&&snapshot.outcome==AnalysisOutcome.COMPLETE,"independently proven empty semantic scope completes");
            Files.write(root.resolve("Empty.java"),"class Empty extends Missing {}".getBytes(StandardCharsets.UTF_8));
            AnalysisSnapshot unresolved=AnalysisPipeline.analyzeForPublication(new SourceScanner().scan(root),settings,(s,c)->{});
            check(!unresolved.ledger.wholeScopeProof()&&unresolved.outcome==AnalysisOutcome.PARTIAL,"unresolved supertype is not empty semantics");
            String[] supported={"class Empty { int value(int n){if(n>0)return n+1;else return 0;} }", "class Empty { void f(){} }", "import javax.net.ssl.*; class Empty implements HostnameVerifier { public boolean verify(String name, SSLSession session){return true;} }",
                    "class Empty { int shift(short value,long distance){return value << distance;} }",
                    "class Empty { double ratio(float numerator,double denominator){return numerator/denominator;} }",
                    "class Empty { int ratio(int denominator){return 1/denominator;} }",
                    "import java.util.List; class Empty { static int run(int x){return x+1;} }",
                    "class Empty { static final int FACTOR=1+2; static int run(int x){return x*Empty.FACTOR;} }",
                    "final class Empty { static final int N=7; private static int get(){return N;} static int run(int x){return get()+x;} }",
                    "final class Empty { static final int N=7; private static int get(){return Empty.N+1;} private static int next(){return get();} static int run(int x){return next()+x;} }",
                    "final class Empty { static final int N=7; private static int get(){return Empty.N;} private static int next(){return Empty.get()+1;} static int run(int x){return next()+x;} }",
                    "final class Empty { static final int N=7; private static int get(){int N=11; return N;} static int run(int x){return get()+x;} }",
                    "class Empty { int field=1; int value(){return field;} }",
                    "class Empty { int field=3; static int run(){return new Empty().field;} }",
                    "interface Empty { default int run(int x){return x+1;} }",
                    "class Parent { protected int value(int x){return x+1;} } final class Empty extends Parent { int run(int x){return value(x);} }",
                    "import java.util.*; class Empty { static String run(){List<String> values=new ArrayList<>();values.add(\"value\");return values.get(0);} }",
                    "import java.util.*; class Empty { static String run(){Map<String,String> values=new HashMap<>();values.put(\"name\",\"value\");return values.get(\"name\");} }",
                    "import java.util.List; import java.util.ArrayList; final class Empty { static String run(String input){List<String> values=new ArrayList<>();values.add(input);return values.get(0);} }",
                    "import java.util.*; final class Empty { static String run(String input){List<String> values=new ArrayList<String>();List<String> alias=values;values.add(\"initial\");alias.set(0,input);return values.get(0);} }",
                    "final class Empty { static java.lang.String run(java.lang.String input){java.util.Map<java.lang.String,java.lang.String> values=new java.util.HashMap<>();values.put(\"name\",input);return values.get(\"name\");} }",
                    "import java.util.*; final class Empty { static String run(String input){List<String> values=new ArrayList<>(); values.add(input); return lookup(values.get(0));} private static String lookup(String input){Map<String,String> values=new HashMap<String,String>();values.put(\"name\",input);return values.get(\"name\");} }",
                    "import java.util.*; final class Empty { static String run(String input){List<String> values=new ArrayList<>();values.add(input);String saved=values.get(0);values.add(saved);if(values.size()!=2)return \"missing\";return values.get(1);} }",
                    "class Empty { void receive(String... values){} }",
                    "class Empty { static <T> T echo(T value){return value;} static String run(String value){return echo(value);} }",
                    "class Empty { static int adjust(boolean flag,int value){value += flag ? 2 : 4; return value;} static int run(int n){return adjust(n>0,n);} }",
                    "class Empty { static int sum(int n){int total=0; for(int i=0;i<n;i++)total+=i; return total;} static int run(int n){return sum(n);} }",
                    "class Empty { static int pick(int n){return n;} static long pick(long n){return n+1;} static long run(int n){return pick(n)+pick(2L);} }",
                    "class Empty { int field; Empty(int n){this.field=n;} static int use(int n){Empty obj=new Empty(n);Empty alias=obj;alias.field+=1;return obj.field;} }",
                    "record Empty(int value) { static int run(Object o){return o instanceof Empty(var n) ? n : 0;} }",
                    "record Empty(int value) { static int run(){Object o=new Empty(7);return o instanceof Empty(int n) ? n : 0;} }"};
            for(String source:supported){
                Files.write(root.resolve("Empty.java"),source.getBytes(StandardCharsets.UTF_8));
                AnalysisSnapshot s=AnalysisPipeline.analyzeForPublication(new SourceScanner().scan(root),settings,(x,y)->{});
                check(s.ledger.wholeScopeProof()&&s.outcome==AnalysisOutcome.COMPLETE,"closed static scope "+source+" / "+
                        s.ledger.stages.stream().filter(e->e.state!=AnalysisCoverage.State.COMPLETE)
                                .map(e->e.stage+" "+e.reason).collect(java.util.stream.Collectors.toList()));
            }
            Files.write(root.resolve("Empty.java"),supported[0].getBytes(StandardCharsets.UTF_8));
            Path limitedConfig=root.resolve("jaa.yml");
            try{
                Files.write(limitedConfig,"schemaVersion: 1\nanalysis:\n  maxPathsPerEntry: 1\n".getBytes(StandardCharsets.UTF_8));
                Settings limited=Settings.load(root,java.util.Collections.emptyMap());
                AnalysisSnapshot s=AnalysisPipeline.analyzeForPublication(new SourceScanner().scan(root,limited),limited,(x,y)->{});
                check(s.outcome==AnalysisOutcome.PARTIAL&&s.ledger.stages.stream().anyMatch(e->e.stage==AnalysisCoverage.Stage.FLOW&&e.reason.equals("FLOW_LIMIT")),
                        "independent scalar proof requires actual engine exits within the configured budget");
            }finally{Files.deleteIfExists(limitedConfig);}
            Path explicitConfig=root.resolve("policy.yml");
            Path nested=Files.createDirectory(root.resolve("nested"));
            Path unrelatedConfig=nested.resolve("jaa.yml");
            try{
                Files.write(limitedConfig,"schemaVersion: 1\n".getBytes(StandardCharsets.UTF_8));
                Files.write(explicitConfig,"report:\n  formats: [json]\n".getBytes(StandardCharsets.UTF_8));
                Settings loaded=Settings.load(root,Collections.singletonMap("--config",explicitConfig.toString()));
                Inventory inventory=new SourceScanner().scan(root,loaded);
                AnalysisSnapshot configured=AnalysisPipeline.analyzeForPublication(inventory,loaded,(x,y)->{});
                check(inventory.files.stream().filter(f->SourceScanner.ANALYZER_CONFIG.equals(f.kind)).count()==2
                                &&configured.outcome==AnalysisOutcome.COMPLETE&&configured.ledger.wholeScopeProof(),
                        "validated analyzer settings are not pending application configuration");
                Files.write(unrelatedConfig,"applicationSetting: true\n".getBytes(StandardCharsets.UTF_8));
                AnalysisSnapshot unrelated=AnalysisPipeline.analyzeForPublication(new SourceScanner().scan(root,loaded),loaded,(x,y)->{});
                check(unrelated.outcome==AnalysisOutcome.PARTIAL&&unrelated.diagnostics.stream().anyMatch(d->d.path.equals("nested/jaa.yml")),
                        "an unrelated file is not excluded by sharing the settings basename");
            }finally{
                Files.deleteIfExists(unrelatedConfig);Files.deleteIfExists(nested);
                Files.deleteIfExists(explicitConfig);Files.deleteIfExists(limitedConfig);
            }
            String[] unsupported={"class Empty { int value(){return unknown();} }", "class Empty { static int raw=missing(); }", "class Empty { static { System.nanoTime(); } }", "class Empty implements Missing {}", "class Empty { class Nested {} }", "class Empty { void f(){} void f(){} }", "import missing.Type; class Empty {}", "import javax.net.ssl.*; class Empty implements HostnameVerifier {}",
                    "final class Empty { static final int N=unknown(); private static int get(){return N;} static int run(int x){return get()+x;} }",
                    "import java.util.List; class Empty { String value(List<String> values){return values.get(0);} }",
                    "import java.util.*; final class Empty { static String run(String input,int index){List<String> values=new ArrayList<>();values.add(input);return values.get(index);} }",
                    "import java.util.*; final class Empty { static String run(String input,String key){Map<String,String> values=new HashMap<>();values.put(key,input);return values.get(key);} }",
                    "import java.util.*; final class Empty { static String run(String input){List<String> values=new ArrayList<>();values.add(input);values.remove(0);return input;} }",
                    "import java.util.*; final class Empty { static String run(String input){List<String> values=new ArrayList<>();values.add(input);Unknown.modify(values);return values.get(0);} }",
                    "record Empty(int n) { public int n(){return missing();} static int run(Object o){return o instanceof Empty(var n) ? n : 0;} }",
                    "class Empty { static void spin(boolean enabled){while(enabled){}} }",
                    "class Empty { int shift(int value,float illegal){return value << illegal;} }",
                    "class Empty { int shift(long value,long distance){return value << distance;} }"};
            for(String source:unsupported){
                Files.write(root.resolve("Empty.java"),source.getBytes(StandardCharsets.UTF_8));
                AnalysisSnapshot s=AnalysisPipeline.analyzeForPublication(new SourceScanner().scan(root),settings,(x,y)->{});
                check(!s.ledger.wholeScopeProof()&&s.outcome==AnalysisOutcome.PARTIAL,"unproven scope remains partial "+source);
            }
            // One unresolved owner must not discard independent proof from a different owner.
            // The whole-project gate still requires every producer, so neither case is COMPLETE.
            Files.write(root.resolve("Empty.java"),"class Empty { int value(int n){return n+1;} }".getBytes(StandardCharsets.UTF_8));
            Path other=root.resolve("Other.java");
            Files.write(other,"class Other { int value(){return unknown();} }".getBytes(StandardCharsets.UTF_8));
            try{
                AnalysisSnapshot mixed=AnalysisPipeline.analyzeForPublication(new SourceScanner().scan(root),settings,(x,y)->{});
                AnalysisCoverage.Entry flow=mixed.ledger.stages.stream().filter(e->e.stage==AnalysisCoverage.Stage.FLOW).findFirst().get();
                check(mixed.outcome==AnalysisOutcome.PARTIAL&&flow.expected==2L&&flow.observed==1&&flow.unresolved==1,"independent owner certificate retained without whole-scope promotion");
                Files.write(other,"class Empty { int different(){return 1;} }".getBytes(StandardCharsets.UTF_8));
                AnalysisSnapshot duplicate=AnalysisPipeline.analyzeForPublication(new SourceScanner().scan(root),settings,(x,y)->{});
                AnalysisCoverage.Entry duplicateFlow=duplicate.ledger.stages.stream().filter(e->e.stage==AnalysisCoverage.Stage.FLOW).findFirst().get();
                check(duplicate.outcome==AnalysisOutcome.PARTIAL&&duplicateFlow.observed==0,"duplicate owner cannot certify no external flow");
            }finally{Files.deleteIfExists(other);}
            Files.write(root.resolve("Empty.java"),"class Empty { static int known(int n){return n+1;} static int unresolved(){return unknown();} }".getBytes(StandardCharsets.UTF_8));
            AnalysisSnapshot mixed=AnalysisPipeline.analyzeForPublication(new SourceScanner().scan(root,settings),settings,(x,y)->{});
            AnalysisCoverage.Entry flow=mixed.ledger.stages.stream().filter(e->e.stage==AnalysisCoverage.Stage.FLOW).findFirst().get();
            check(mixed.outcome==AnalysisOutcome.PARTIAL&&flow.expected==2L&&flow.observed==1&&flow.unresolved==1,
                    "independent witnesses remain available when a sibling declaration is unresolved");
            Files.write(root.resolve("Empty.java"),("import org.springframework.web.bind.annotation.*; "
                    +"@RestController final class Empty { @GetMapping(\"/echo\") int echo(@RequestParam int n){return n+1;} }").getBytes(StandardCharsets.UTF_8));
            AnalysisSnapshot annotated=AnalysisPipeline.analyzeForPublication(new SourceScanner().scan(root,settings),settings,(x,y)->{});
            check(annotated.bodyCoverage.stream().anyMatch(f->f.declaration==BodyCoverageFact.State.RESOLVED
                    &&f.body==BodyCoverageFact.State.RESOLVED),"annotated scalar declaration and body retain independent proof");
            check(annotated.outcome==AnalysisOutcome.PARTIAL&&annotated.diagnostics.stream().anyMatch(d->d.code.equals("JAVA_FRAMEWORK_EFFECT_UNRESOLVED")),
                    "framework activation remains an independent runtime limitation");
            AnalysisCoverage.Entry rule=snapshot.ledger.stages.stream().filter(e->e.stage==AnalysisCoverage.Stage.RULE).findFirst().get();
            check(rule.expected!=null&&rule.expected==42L&&rule.observed==42&&rule.unresolved==0&&rule.state==AnalysisCoverage.State.COMPLETE,"42 independent rule evaluations on empty supported Java scope");
            Set<String> catalog=SecurityRules.catalogIds(settings);
            check(catalog.size()==42&&catalog.contains("RATE_LIMIT"),"independent built-in catalog includes required rate-limit verification");
        }finally{Files.deleteIfExists(root.resolve("Empty.java"));Files.deleteIfExists(root);}
        System.out.println("Analysis completion proof checks: "+checks+" passed");
    }
}
